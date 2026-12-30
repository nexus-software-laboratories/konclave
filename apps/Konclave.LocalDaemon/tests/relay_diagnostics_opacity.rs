//! Proves an exchange leaves no application plaintext in diagnostics or storage.
//!
//! The relay is untrusted infrastructure and the daemon legitimately holds plaintext,
//! so both are checked: the relay must never be able to see a message, and the daemon
//! must never write one where an operator or log shipper would collect it.
//!
//! This suite installs a process-global tracing subscriber, so it lives in its own
//! test binary rather than sharing one with the other end-to-end suites.

#![cfg(unix)]

mod support;

use std::sync::{Arc, Mutex};

use KonclaveLocalServiceTransport::LocalServiceErrorCode;
use serde_json::json;
use support::{
    installation::{Installation, await_text, send},
    join_conversation,
    shared_service::try_rpc,
};
use tracing_subscriber::layer::{Layer as _, SubscriberExt as _};
use tracing_subscriber::util::SubscriberInitExt as _;

/// Text that must never appear anywhere except inside sealed storage.
const FIRST_SECRET: &str = "konclave-plaintext-sentinel-alpha";
const SECOND_SECRET: &str = "konclave-plaintext-sentinel-beta";

/// A tracing writer that keeps everything the relay emits in memory.
#[derive(Clone, Default)]
struct CapturedDiagnostics(Arc<Mutex<Vec<u8>>>);

impl CapturedDiagnostics {
    fn contents(&self) -> String {
        self.0
            .lock()
            .map(|captured| String::from_utf8_lossy(&captured).into_owned())
            .unwrap_or_default()
    }
}

impl std::io::Write for CapturedDiagnostics {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut captured) = self.0.lock() {
            captured.extend_from_slice(buffer);
        }
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for CapturedDiagnostics {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn an_exchange_leaves_no_plaintext_in_diagnostics_or_storage() {
    let captured = CapturedDiagnostics::default();
    // Only the relay and the server stack it runs on are in scope. This process also
    // hosts the sending MCP client, which holds plaintext legitimately, so capturing
    // everything would assert something untrue about the relay.
    //
    // TRACE keeps the assertion honest: a field that only appears at a verbose level
    // is still a field that a deployment can be configured to emit.
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(captured.clone())
                .with_ansi(false)
                .with_filter(
                    tracing_subscriber::filter::Targets::new()
                        .with_target("KonclaveCommunityRelay", tracing::Level::TRACE)
                        .with_target("KonclaveRelayCore", tracing::Level::TRACE)
                        .with_target("axum", tracing::Level::TRACE)
                        .with_target("hyper", tracing::Level::TRACE)
                        .with_target("hyper_util", tracing::Level::TRACE)
                        .with_target("tower", tracing::Level::TRACE)
                        .with_target("tower_http", tracing::Level::TRACE)
                        .with_target("tungstenite", tracing::Level::TRACE)
                        .with_target("tokio_tungstenite", tracing::Level::TRACE),
                ),
        )
        .init();

    let (installation, relay) = Installation::new(2).await;
    let service = installation.start();
    let mut alice = installation.session(0).await;
    let mut bob = installation.session(1).await;
    let conversation_id = join_conversation(&mut alice, &mut bob).await;
    send(&mut alice, &conversation_id, 42, FIRST_SECRET).await;
    await_text(&mut bob, FIRST_SECRET).await;
    send(&mut bob, &conversation_id, 43, SECOND_SECRET).await;
    await_text(&mut alice, SECOND_SECRET).await;
    // Successful traffic can be silent. Force a real, classified lease refusal.
    let mut competing = installation.session(1).await;
    assert_eq!(
        try_rpc(
            &mut competing,
            "delivery.claim",
            json!({"maxEvents": 1, "waitMilliseconds": 0}),
        )
        .await,
        Err(LocalServiceErrorCode::ProfileUnavailable)
    );
    drop((alice, bob, competing));
    service.shutdown().await;
    let diagnostics = installation.diagnostics();
    let failure_log = std::fs::read_to_string(
        installation
            .config
            .with_file_name("konclave-local-diagnostics.log"),
    )
    .unwrap();
    assert!(failure_log.contains("adapter_consumer_active"));
    let relay_diagnostics = captured.contents();
    assert!(
        !relay_diagnostics.is_empty(),
        "the relay must have emitted something, or this asserts nothing"
    );

    for (source, text) in [
        ("relay tracing", relay_diagnostics),
        ("service diagnostics", diagnostics),
        ("service failure log", failure_log),
    ] {
        for secret in [FIRST_SECRET, SECOND_SECRET] {
            assert!(
                !text.contains(secret),
                "{source} disclosed application plaintext"
            );
        }
        assert!(
            !text.contains(&conversation_id),
            "{source} disclosed a conversation identifier"
        );
    }

    relay.assert_opaque(&[FIRST_SECRET.as_bytes(), SECOND_SECRET.as_bytes()]);
    relay.stop().await;
}
