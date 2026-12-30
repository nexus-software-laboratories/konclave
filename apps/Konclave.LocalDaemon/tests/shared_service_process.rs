#![cfg(unix)]

mod support;

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use KonclaveCryptographicCore::LocalServiceIdentity;
use support::installation::{Installation, adapter_key_id, adapter_key_version};
use support::shared_service::{
    SessionConnectionRequest, SharedServiceProcess, complete_pairing, connect,
    connect_with_session_identity, identity, rpc, rpc_with_request_id,
};
use tokio::time::timeout;

const CLIENT_COUNT: u8 = 20;

fn process_children(process_id: u32) -> String {
    std::fs::read_to_string(format!("/proc/{process_id}/task/{process_id}/children"))
        .unwrap_or_default()
}

fn process_resident_kibibytes(process_id: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{process_id}/status")).unwrap();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_clients_share_one_process_and_recover_after_restart() {
    let (installation, relay) = Installation::new(CLIENT_COUNT).await;
    let Installation {
        endpoint,
        service_identity,
        adapter_identity,
        profile_root,
        config,
        ..
    } = &installation;
    let service = installation.start();
    let process_id = service.id();
    let mut clients = Vec::new();
    let mut delivery_clients = Vec::new();
    let mut identities = Vec::new();
    for index in 0..CLIENT_COUNT {
        let profile = format!("session-load-{index:02}");
        let mut client = connect(
            endpoint,
            service_identity.public_key(),
            adapter_identity,
            adapter_key_id(),
            adapter_key_version(),
            &profile,
            index.saturating_add(1),
        )
        .await;
        identities.push(identity(&mut client).await);
        clients.push(client);
        let mut delivery = connect(
            endpoint,
            service_identity.public_key(),
            adapter_identity,
            adapter_key_id(),
            adapter_key_version(),
            &profile,
            index.saturating_add(101),
        )
        .await;
        let claimed = rpc(
            &mut delivery,
            "delivery.claim",
            serde_json::json!({"maxEvents": 16, "waitMilliseconds": 0}),
        )
        .await;
        assert_eq!(claimed["events"].as_array().unwrap().len(), 0);
        delivery_clients.push(delivery);
    }

    assert_eq!(clients.len(), usize::from(CLIENT_COUNT));
    assert_eq!(delivery_clients.len(), usize::from(CLIENT_COUNT));
    assert_eq!(
        identities.iter().collect::<HashSet<_>>().len(),
        usize::from(CLIENT_COUNT)
    );
    assert!(process_children(process_id).trim().is_empty());
    assert!(
        std::fs::read_dir(format!("/proc/{process_id}/fd"))
            .unwrap()
            .count()
            < 256
    );
    assert!(process_resident_kibibytes(process_id) < 512 * 1024);
    assert_eq!(
        std::fs::read_dir(profile_root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().join("profile.sqlite").is_file())
            .count(),
        usize::from(CLIENT_COUNT)
    );

    let (first_two, _) = clients.split_at_mut(2);
    let (first_slice, second_slice) = first_two.split_at_mut(1);
    let (_pairing_id, conversation_id) =
        complete_pairing(&mut first_slice[0], &mut second_slice[0]).await;
    drop(clients.remove(1));
    drop(delivery_clients.remove(1));
    let first_text = "shared service offline delivery";
    rpc(
        &mut clients[0],
        "send_message",
        serde_json::json!({
            "conversation_id": conversation_id,
            "message_id": "11".repeat(16),
            "text": first_text
        }),
    )
    .await;
    let mut second = connect(
        endpoint,
        service_identity.public_key(),
        adapter_identity,
        adapter_key_id(),
        adapter_key_version(),
        "session-load-01",
        99,
    )
    .await;
    timeout(Duration::from_secs(10), async {
        loop {
            rpc(
                &mut second,
                "sync_messages",
                serde_json::json!({"conversation_id": conversation_id}),
            )
            .await;
            let history = rpc(
                &mut second,
                "read_messages",
                serde_json::json!({"conversation_id": conversation_id, "limit": 100}),
            )
            .await;
            if history["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|message| message["text"] == first_text)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("offline message was not replayed");
    let reply_text = "shared service exact reply";
    rpc(
        &mut second,
        "send_message",
        serde_json::json!({
            "conversation_id": conversation_id,
            "message_id": "22".repeat(16),
            "reply_to_message_id": "11".repeat(16),
            "text": reply_text
        }),
    )
    .await;
    timeout(Duration::from_secs(10), async {
        loop {
            rpc(
                &mut clients[0],
                "sync_messages",
                serde_json::json!({"conversation_id": conversation_id}),
            )
            .await;
            let history = rpc(
                &mut clients[0],
                "read_messages",
                serde_json::json!({"conversation_id": conversation_id, "limit": 100}),
            )
            .await;
            if history["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|message| message["text"] == reply_text)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("reply did not reach the first profile");
    relay.assert_opaque(&[first_text.as_bytes(), reply_text.as_bytes()]);
    clients.push(second);

    drop(clients.remove(0));
    drop(delivery_clients.remove(0));
    let mut reconnected = connect(
        endpoint,
        service_identity.public_key(),
        adapter_identity,
        adapter_key_id(),
        adapter_key_version(),
        "session-load-00",
        100,
    )
    .await;
    assert_eq!(identity(&mut reconnected).await, identities[0]);
    clients.push(reconnected);
    let recovery_session_identity = LocalServiceIdentity::generate().unwrap();
    let recovery_request_id = [0x5a; 16];
    let mut durable_request = connect_with_session_identity(SessionConnectionRequest {
        endpoint,
        service_key: service_identity.public_key(),
        issuer_identity: adapter_identity,
        issuer_key_id: adapter_key_id(),
        issuer_key_version: adapter_key_version(),
        profile: "session-load-00",
        instance: 102,
        session_identity: &recovery_session_identity,
    })
    .await;
    let created_before_restart = rpc_with_request_id(
        &mut durable_request,
        recovery_request_id,
        "create_conversation",
        serde_json::json!({}),
    )
    .await;
    drop(durable_request);
    drop(clients);
    drop(delivery_clients);
    service.shutdown().await;

    let restarted = SharedServiceProcess::start(
        Path::new(env!("CARGO_BIN_EXE_KonclaveLocalService")),
        config,
    );
    let mut recovered = connect_with_session_identity(SessionConnectionRequest {
        endpoint,
        service_key: service_identity.public_key(),
        issuer_identity: adapter_identity,
        issuer_key_id: adapter_key_id(),
        issuer_key_version: adapter_key_version(),
        profile: "session-load-00",
        instance: 103,
        session_identity: &recovery_session_identity,
    })
    .await;
    assert_eq!(identity(&mut recovered).await, identities[0]);
    let recovered_outcome = rpc_with_request_id(
        &mut recovered,
        recovery_request_id,
        "create_conversation",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(recovered_outcome, created_before_restart);
    drop(recovered);
    restarted.shutdown().await;
    relay.stop().await;
}
