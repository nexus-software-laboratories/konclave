mod support;

use std::collections::HashSet;
use std::time::Duration;

use KonclaveLocalServiceTransport::{LocalServiceClientStream, LocalServiceErrorCode};
use serde_json::json;
use tokio::time::timeout;

use support::installation::{Installation, await_text, claim, finish_delivery_event, send};
use support::shared_service::{complete_pairing, identity, rpc, try_rpc};
use support::{join_conversation, pair_with_capability};

async fn await_history(client: &mut LocalServiceClientStream, conversation: &str, text: &str) {
    timeout(Duration::from_secs(15), async {
        loop {
            rpc(
                client,
                "sync_messages",
                json!({"conversation_id":conversation}),
            )
            .await;
            let history = rpc(
                client,
                "read_messages",
                json!({"conversation_id":conversation,"limit":100}),
            )
            .await;
            if history["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["text"] == text)
            {
                return;
            }
        }
    })
    .await
    .expect("message did not reach durable history");
}

async fn receive_exact(
    client: &mut LocalServiceClientStream,
    conversation: &str,
    sender: &str,
    id: u8,
    text: &str,
) {
    let event = await_text(client, text).await;
    assert!(event["conversation"] == conversation);
    assert!(event["sender"] == sender);
    assert!(event["payload"]["messageId"] == format!("{id:02x}").repeat(16));
    finish_delivery_event(client, &event).await;
}

#[tokio::test]
async fn compact_pairing_delivers_to_an_idle_isolated_endpoint_and_recovers_offline_work() {
    let (sender, relay) = Installation::new(1).await;
    let receiver = Installation::on_relay(1, &relay);
    assert!(sender.endpoint != receiver.endpoint);
    assert!(sender.profile_root != receiver.profile_root);
    assert!(sender.service_identity.public_key() != receiver.service_identity.public_key());
    assert!(sender.adapter_identity.public_key() != receiver.adapter_identity.public_key());
    let sending_service = sender.start();
    let receiving_service = receiver.start();
    assert_ne!(sending_service.id(), receiving_service.id());

    // Identical profile names must still resolve to independent devices.
    let mut alice = sender.session(0).await;
    let mut bob = receiver.session(0).await;
    let alice_id = identity(&mut alice).await;
    let bob_id = identity(&mut bob).await;
    assert!(alice_id != bob_id);
    assert_eq!(relay.active_principals(), 2);
    let (_, conversation) = complete_pairing(&mut bob, &mut alice).await;
    assert!(claim(&mut bob, 1, 0).await.is_empty());

    let live = "isolated endpoint live delivery";
    send(&mut alice, &conversation, 1, live).await;
    receive_exact(&mut bob, &conversation, &alice_id, 1, live).await;
    drop(bob);
    receiving_service.shutdown().await;

    let offline = "isolated endpoint offline delivery";
    send(&mut alice, &conversation, 2, offline).await;
    let restarted = receiver.start();
    let mut bob = receiver.session(0).await;
    assert!(identity(&mut bob).await == bob_id);
    receive_exact(&mut bob, &conversation, &alice_id, 2, offline).await;
    assert!(claim(&mut bob, 1, 0).await.is_empty());
    assert_eq!(relay.active_principals(), 2);
    drop((alice, bob));
    restarted.shutdown().await;
    sending_service.shutdown().await;
    relay.assert_opaque(&[live.as_bytes(), offline.as_bytes()]);
    relay.stop().await;
}

#[tokio::test]
async fn pairing_enables_bidirectional_automatic_delivery_without_manual_sync() {
    let (installation, relay) = Installation::new(2).await;
    let service = installation.start();
    let mut alice = installation.session(0).await;
    let mut bob = installation.session(1).await;
    let (conversation, capability) = pair_with_capability(&mut alice, &mut bob).await;
    let change = "the response now returns a nullable cursor";
    let reply = "the client will treat null as unchanged";
    send(&mut alice, &conversation, 10, change).await;
    let event = await_text(&mut bob, change).await;
    finish_delivery_event(&mut bob, &event).await;
    send(&mut bob, &conversation, 11, reply).await;
    await_text(&mut alice, reply).await;
    drop((alice, bob));
    service.shutdown().await;
    assert!(!installation.diagnostics().contains(capability.as_str()));
    relay.assert_opaque(&[capability.as_bytes(), change.as_bytes(), reply.as_bytes()]);
    relay.stop().await;
}

#[tokio::test]
async fn bounded_batches_drain_without_duplicate_sequences() {
    let (installation, relay) = Installation::new(2).await;
    let service = installation.start();
    let mut alice = installation.session(0).await;
    let mut bob = installation.session(1).await;
    let conversation = join_conversation(&mut alice, &mut bob).await;
    for index in 1..=6 {
        send(&mut alice, &conversation, index, &format!("burst {index}")).await;
    }
    await_history(&mut bob, &conversation, "burst 6").await;
    let mut sequences = HashSet::new();
    let mut messages = HashSet::new();
    loop {
        let batch = claim(&mut bob, 2, 0).await;
        if batch.is_empty() {
            break;
        }
        assert_eq!(batch.len(), 2);
        for event in batch {
            assert!(sequences.insert(event["sequence"].as_u64().unwrap()));
            assert!(messages.insert(event["payload"]["text"].as_str().unwrap().to_owned()));
            finish_delivery_event(&mut bob, &event).await;
        }
    }
    assert_eq!(messages, (1..=6).map(|i| format!("burst {i}")).collect());
    drop((alice, bob));
    service.shutdown().await;
    relay.stop().await;
}

#[tokio::test]
async fn session_disconnect_releases_only_its_lease_and_preserves_the_running_service() {
    let (installation, relay) = Installation::new(2).await;
    let service = installation.start();
    let mut alice = installation.session(0).await;
    let mut bob = installation.session(1).await;
    let conversation = join_conversation(&mut alice, &mut bob).await;
    send(&mut alice, &conversation, 12, "unsettled").await;
    let original = await_text(&mut bob, "unsettled").await;
    let mut replacement = installation.session(1).await;
    let request = json!({"maxEvents":1,"waitMilliseconds":0});
    assert_eq!(
        try_rpc(&mut replacement, "delivery.claim", request.clone()).await,
        Err(LocalServiceErrorCode::ProfileUnavailable)
    );
    drop(bob);
    let batch = timeout(Duration::from_secs(5), async {
        loop {
            match try_rpc(&mut replacement, "delivery.claim", request.clone()).await {
                Err(LocalServiceErrorCode::ProfileUnavailable) => tokio::task::yield_now().await,
                result => return result.unwrap(),
            }
        }
    })
    .await
    .unwrap();
    let repeated = &batch["events"][0];
    assert_eq!(repeated["notificationId"], original["notificationId"]);
    assert_eq!(repeated["payload"]["text"], "unsettled");
    assert_ne!(repeated["leaseGeneration"], original["leaseGeneration"]);
    finish_delivery_event(&mut replacement, repeated).await;
    finish_delivery_event(&mut replacement, repeated).await;
    assert!(claim(&mut replacement, 1, 0).await.is_empty());
    send(&mut alice, &conversation, 13, "still live").await;
    await_text(&mut replacement, "still live").await;
    drop((alice, replacement));
    service.shutdown().await;
    relay.stop().await;
}

#[tokio::test]
async fn restart_recovers_the_consumer_and_redelivers_only_unacknowledged_events() {
    let (installation, relay) = Installation::new(2).await;
    let service = installation.start();
    let mut alice = installation.session(0).await;
    let mut bob = installation.session(1).await;
    let conversation = join_conversation(&mut alice, &mut bob).await;
    send(&mut alice, &conversation, 14, "settled").await;
    let settled = await_text(&mut bob, "settled").await;
    finish_delivery_event(&mut bob, &settled).await;
    send(&mut alice, &conversation, 15, "pending").await;
    let pending = await_text(&mut bob, "pending").await;
    service.crash().await;
    drop((alice, bob));
    let restarted = installation.start();
    let mut bob = installation.session(1).await;
    let repeated = await_text(&mut bob, "pending").await;
    assert_eq!(repeated["notificationId"], pending["notificationId"]);
    finish_delivery_event(&mut bob, &repeated).await;
    let history = rpc(
        &mut bob,
        "read_messages",
        json!({"conversation_id":conversation,"limit":50}),
    )
    .await;
    for text in ["settled", "pending"] {
        assert_eq!(
            history["messages"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|m| m["text"] == text)
                .count(),
            1
        );
    }
    assert!(claim(&mut bob, 8, 0).await.is_empty());
    drop(bob);
    restarted.shutdown().await;
    relay.stop().await;
}

#[tokio::test]
async fn muting_changes_delivery_not_history_or_global_status() {
    let (installation, relay) = Installation::new(2).await;
    let service = installation.start();
    let mut alice = installation.session(0).await;
    let mut bob = installation.session(1).await;
    let conversation = join_conversation(&mut alice, &mut bob).await;
    let status = rpc(
        &mut bob,
        "delivery_status",
        json!({"conversation_id":conversation}),
    )
    .await;
    assert_eq!(status["auto_delivery_enabled"], true);
    assert!(status["watched_conversations"].is_u64());
    assert!(rpc(&mut bob, "delivery_status", json!({})).await["auto_delivery_enabled"].is_null());
    for enabled in [false, true] {
        let result = rpc(
            &mut bob,
            "set_auto_delivery",
            json!({"conversation_id":conversation,"enabled":enabled}),
        )
        .await;
        assert_eq!(result["auto_delivery_enabled"], enabled);
        if !enabled {
            send(&mut alice, &conversation, 16, "muted").await;
            await_history(&mut bob, &conversation, "muted").await;
            assert!(claim(&mut bob, 4, 0).await.is_empty());
        }
    }
    send(&mut alice, &conversation, 17, "unmuted").await;
    await_text(&mut bob, "unmuted").await;
    drop((alice, bob));
    service.shutdown().await;
    relay.stop().await;
}

#[tokio::test]
async fn grant_outside_the_registered_profile_namespace_is_denied() {
    let (installation, relay) = Installation::new(1).await;
    let service = installation.start();
    assert!(matches!(
        installation.try_session("foreign-profile", 1).await,
        Err(LocalServiceErrorCode::NotAuthorized)
    ));
    assert!(!installation.profile_root.join("foreign-profile").exists());
    let mut client = installation.session(0).await;
    identity(&mut client).await;
    drop(client);
    service.shutdown().await;
    relay.stop().await;
}

#[tokio::test]
async fn members_exchange_reconnect_replay_and_lose_access_after_removal() {
    let (installation, relay) = Installation::new(1).await;
    let peer = Installation::on_relay(1, &relay);
    let service = installation.start();
    let peer_service = peer.start();
    let mut alice = installation.session(0).await;
    let mut bob = peer.session(0).await;
    let device = identity(&mut bob).await;
    let conversation = join_conversation(&mut alice, &mut bob).await;
    let sync = json!({"conversation_id":conversation});
    rpc(&mut alice, "sync_messages", sync.clone()).await;
    assert_eq!(
        send(&mut alice, &conversation, 1, "hello from alice").await["cursor"],
        2
    );
    await_history(&mut bob, &conversation, "hello from alice").await;
    assert_eq!(
        send(&mut bob, &conversation, 2, "hello from bob").await["cursor"],
        3
    );
    await_history(&mut alice, &conversation, "hello from bob").await;
    drop(bob);
    peer_service.shutdown().await;
    send(&mut alice, &conversation, 3, "missed while offline").await;
    let restarted = peer.start();
    let mut bob = peer.session(0).await;
    assert_eq!(identity(&mut bob).await, device);
    await_history(&mut bob, &conversation, "missed while offline").await;
    assert!(
        rpc(&mut bob, "sync_messages", sync.clone()).await["messages"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let removed = rpc(
        &mut alice,
        "remove_member",
        json!({"conversation_id":conversation,"device_id":device}),
    )
    .await;
    assert_eq!(removed["cursor"], 5);
    rpc(&mut bob, "sync_messages", sync.clone()).await;
    rpc(&mut alice, "sync_messages", sync.clone()).await;
    assert_eq!(
        send(&mut alice, &conversation, 4, "post-removal secret").await["cursor"],
        6
    );
    assert!(try_rpc(&mut bob, "sync_messages", sync).await.is_err());
    let denied = try_rpc(
        &mut bob,
        "send_message",
        json!({
            "conversation_id": conversation,
            "message_id": "05".repeat(16),
            "text": "must be denied"
        }),
    )
    .await;
    assert!(denied.is_err());
    drop((alice, bob));
    restarted.shutdown().await;
    service.shutdown().await;
    relay.assert_opaque(&[
        b"hello from alice",
        b"hello from bob",
        b"missed while offline",
        b"post-removal secret",
    ]);
    relay.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_during_profile_open_drains_the_shared_service() {
    let (installation, relay) = Installation::new(1).await;
    let service = installation.start();
    let lock = installation
        .profile_root
        .join("session-load-00")
        .join("profile.lock");
    timeout(Duration::from_secs(10), async {
        tokio::select! {
            _ = async {
                let mut client = installation.session(0).await;
                identity(&mut client).await
            } => assert!(lock.exists()),
            () = async {while !lock.exists() {tokio::task::yield_now().await;}} => {}
        }
    })
    .await
    .unwrap();
    service.shutdown().await;
    relay.stop().await;
}
