//! Shared fixtures for the daemon's integration tests.
//!
//! This module is compiled into several test binaries and no single binary uses all
//! of it, so unused items here are expected rather than dead code.
#![allow(
    dead_code,
    unused_imports,
    reason = "shared support module is built into several test binaries"
)]

pub mod installation;
pub mod shared_service;

use KonclaveClientLibrary::RelayEnrollmentAuthorityId;
use KonclaveCommunityRelay::access::StaticRelayAccess;
use KonclaveCommunityRelay::application::RelayApplication;
use KonclaveCommunityRelay::http::{HttpState, router};
use KonclaveLocalServiceTransport::LocalServiceClientStream;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Duration, timeout};

use shared_service::rpc;

pub fn active_relay_principals(database: &std::path::Path) -> i64 {
    rusqlite::Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM relay_dynamic_principal WHERE status = 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// A Community Relay instance backed by a real database and served over loopback.
///
/// Tests drive the service against this rather than a stub so that relay behaviour under
/// test is the shipped behaviour, including what the database is allowed to contain.
pub struct TestRelay {
    directory: TempDir,
    endpoint: String,
    shutdown: watch::Sender<bool>,
    server: JoinHandle<()>,
}

impl TestRelay {
    /// Starts a relay whose control plane enrolls bounded per-profile principals.
    pub async fn start_enrollment(
        token: [u8; RelayEnrollmentAuthorityId::LENGTH],
        service: &str,
    ) -> Self {
        let authority = RelayEnrollmentAuthorityId::from_enrollment_token(&token);
        Self::start_with_access(
            json!({
                "version": 2,
                "principals": [],
                "enrollment": {
                    "authority": URL_SAFE_NO_PAD.encode(authority.as_bytes())
                }
            }),
            service,
        )
        .await
    }

    async fn start_with_access(access_document: serde_json::Value, service: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let access_path = directory.path().join("access.json");
        std::fs::write(&access_path, serde_json::to_vec(&access_document).unwrap()).unwrap();
        let access = StaticRelayAccess::load(&access_path).unwrap();
        let application =
            RelayApplication::connect(&directory.path().join("relay.sqlite"), access.clone())
                .await
                .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, mut shutdown_rx) = watch::channel(false);
        let service = service.to_string();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router(
                    HttpState::new(&service, application),
                    access,
                    shutdown_rx.clone(),
                ),
            )
            .with_graceful_shutdown(async move {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .unwrap();
        });
        Self {
            directory,
            endpoint: format!("http://{address}"),
            shutdown,
            server,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn active_principals(&self) -> i64 {
        active_relay_principals(&self.directory.path().join("relay.sqlite"))
    }

    pub async fn stop(self) {
        self.shutdown.send(true).unwrap();
        timeout(Duration::from_secs(5), self.server)
            .await
            .unwrap()
            .unwrap();
    }

    /// Fails when any relay database file contains a sentinel byte sequence.
    ///
    /// The write-ahead log and shared-memory files are included, because plaintext
    /// that only ever reached the log would still have left the device.
    pub fn assert_opaque(&self, sentinels: &[&[u8]]) {
        for entry in std::fs::read_dir(self.directory.path()).unwrap() {
            let path = entry.unwrap().path();
            if !path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("relay.sqlite"))
            {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            for sentinel in sentinels {
                assert!(
                    !bytes
                        .windows(sentinel.len())
                        .any(|window| window == *sentinel),
                    "relay file {} contains application plaintext",
                    path.display()
                );
            }
        }
    }
}

/// Puts two profiles in one conversation and returns its identifier.
pub async fn join_conversation(
    inviter: &mut LocalServiceClientStream,
    joiner: &mut LocalServiceClientStream,
) -> String {
    let joiner_identity = rpc(joiner, "get_identity", json!({})).await;
    let created = rpc(inviter, "create_conversation", json!({})).await;
    let conversation_id = created["conversation_id"].as_str().unwrap().to_string();
    let invitation = rpc(
        inviter,
        "create_invitation",
        json!({
            "conversation_id": conversation_id,
            "expected_device_id": joiner_identity["device_id"],
            "role": "member"
        }),
    )
    .await;
    let proof = rpc(
        joiner,
        "create_join_proof",
        json!({
            "invitation": invitation["invitation"],
            "routing_id": invitation["routing_id"],
            "issuer_public_key": invitation["issuer_public_key"],
            "peer_bindings": invitation["peer_bindings"]
        }),
    )
    .await;
    let added = rpc(
        inviter,
        "add_member",
        json!({
            "conversation_id": conversation_id,
            "join_proof": proof["join_proof"]
        }),
    )
    .await;
    let joined = rpc(
        joiner,
        "accept_welcome",
        json!({
            "conversation_id": conversation_id,
            "welcome": added["welcome"],
            "cursor": added["cursor"]
        }),
    )
    .await;
    assert_eq!(joined["epoch"], 1);
    conversation_id
}

/// Pairs two profiles through one capability and returns the created conversation.
pub async fn pair_with_capability(
    inviter: &mut LocalServiceClientStream,
    joiner: &mut LocalServiceClientStream,
) -> (String, zeroize::Zeroizing<String>) {
    const POLL_ATTEMPTS: usize = 80;
    const POLL_INTERVAL: Duration = Duration::from_millis(250);

    async fn await_phase(
        client: &mut LocalServiceClientStream,
        pairing_id: &str,
        expected_phase: &str,
    ) -> serde_json::Value {
        for _ in 0..POLL_ATTEMPTS {
            let status = rpc(
                client,
                "get_pairing_status",
                json!({"pairing_id": pairing_id}),
            )
            .await;
            if status["phase"] == expected_phase {
                return status;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
        panic!("pairing never reached {expected_phase}");
    }

    fn assert_high_level(value: &serde_json::Value) {
        for forbidden in [
            "invitation",
            "join_proof",
            "welcome",
            "cursor",
            "routing_id",
            "peer_bindings",
            "issuer_public_key",
        ] {
            assert!(
                value.get(forbidden).is_none(),
                "pairing result exposed raw field {forbidden}"
            );
        }
    }

    let inviter_identity = rpc(inviter, "get_identity", json!({})).await;
    let joiner_identity = rpc(joiner, "get_identity", json!({})).await;
    let created = rpc(
        joiner,
        "create_pairing_capability",
        json!({"requested_role": "member"}),
    )
    .await;
    let pairing_id = created["pairing"]["pairing_id"]
        .as_str()
        .unwrap()
        .to_string();
    let capability = zeroize::Zeroizing::new(created["capability"].as_str().unwrap().to_string());
    assert_high_level(&created["pairing"]);

    let redeemed = rpc(
        inviter,
        "redeem_pairing_capability",
        json!({"capability": capability.as_str()}),
    )
    .await;
    assert_eq!(redeemed["pairing_id"], pairing_id);
    assert_eq!(redeemed["joiner_device_id"], joiner_identity["device_id"]);
    assert_eq!(redeemed["requested_role"], "member");
    assert_high_level(&redeemed);

    let conversation = rpc(inviter, "create_conversation", json!({})).await;
    let conversation_id = conversation["conversation_id"]
        .as_str()
        .unwrap()
        .to_string();
    rpc(
        inviter,
        "authorize_pairing_joiner",
        json!({
            "pairing_id": pairing_id,
            "conversation_id": conversation_id,
            "granted_role": "member"
        }),
    )
    .await;

    let awaiting = await_phase(joiner, &pairing_id, "joiner_awaiting_inviter_authorization").await;
    assert_eq!(awaiting["inviter_device_id"], inviter_identity["device_id"]);
    assert_eq!(awaiting["conversation_id"], conversation_id);
    assert_eq!(awaiting["granted_role"], "member");
    assert_high_level(&awaiting);
    rpc(
        joiner,
        "authorize_pairing_inviter",
        json!({
            "pairing_id": pairing_id,
            "inviter_device_id": awaiting["inviter_device_id"],
            "conversation_id": awaiting["conversation_id"],
            "granted_role": awaiting["granted_role"]
        }),
    )
    .await;

    let joiner_completed = await_phase(joiner, &pairing_id, "completed").await;
    let inviter_completed = await_phase(inviter, &pairing_id, "completed").await;
    assert_eq!(joiner_completed["conversation_id"], conversation_id);
    assert_eq!(inviter_completed["conversation_id"], conversation_id);
    (conversation_id, capability)
}
