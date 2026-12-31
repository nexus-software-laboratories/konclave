use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use KonclaveClientLibrary::{
    RELAY_INSTALLATION_CONFIG_FILE, RelayEndpoint, RelayEnrollmentCredential,
    RelayEnrollmentSourceConfig, RelayInstallationConfig,
};
use KonclaveCryptographicCore::{LocalServiceIdentity, LocalServiceSigningSeed};
use KonclaveLocalAuthorizationStore::{LocalAuthorizationStore, installation_fingerprint};
use KonclaveLocalServiceTransport::{
    AdapterKeyId, AdapterKeyVersion, AdapterRegistration, HarnessKind,
    LOCAL_SERVICE_INSTALLATION_FILE, LocalServiceClientStream, LocalServiceEndpoint,
    LocalServiceErrorCode, LocalServiceIdentitySource, LocalServiceInstallation,
    LocalServiceProfileCustody, ProfileAuthorization, ServiceProfileId,
};
use KonclaveSecretStorage::{
    create_or_verify_owner_protected_file, ensure_owner_protected_directory,
};
use serde_json::{Value, json};
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::{
    TestRelay,
    shared_service::{SessionConnectionRequest, SharedServiceProcess, rpc, try_connect},
};

pub fn adapter_key_id() -> AdapterKeyId {
    AdapterKeyId::from_bytes([7_u8; AdapterKeyId::LENGTH])
}

pub fn adapter_key_version() -> AdapterKeyVersion {
    AdapterKeyVersion::new(1).unwrap()
}

fn write_seed(path: &Path, seed: &LocalServiceSigningSeed) {
    let mut bytes = Zeroizing::new(Vec::new());
    seed.write_to(&mut *bytes).unwrap();
    create_or_verify_owner_protected_file(path, bytes.as_slice()).unwrap();
}

pub struct Installation {
    _root: tempfile::TempDir,
    pub profile_root: PathBuf,
    pub endpoint: LocalServiceEndpoint,
    pub service_identity: LocalServiceIdentity,
    pub adapter_identity: LocalServiceIdentity,
    pub config: PathBuf,
}

impl Installation {
    const ENROLLMENT_TOKEN: [u8; RelayEnrollmentCredential::LENGTH] =
        [11; RelayEnrollmentCredential::LENGTH];

    pub async fn new(count: u8) -> (Self, TestRelay) {
        let relay =
            TestRelay::start_enrollment(Self::ENROLLMENT_TOKEN, "shared-service-process").await;
        (Self::on_relay(count, &relay), relay)
    }

    pub fn on_relay(count: u8, relay: &TestRelay) -> Self {
        let root = tempfile::tempdir().unwrap();
        let service_root = root.path().join("service");
        let profile_root = root.path().join("profiles");
        let key_root = root.path().join("profile-keys");
        for directory in [&service_root, &profile_root, &key_root] {
            ensure_owner_protected_directory(directory).unwrap();
        }
        let enrollment_source = service_root.join("enrollment.credential");
        let relay_installation = RelayInstallationConfig::new(
            RelayEndpoint::parse(relay.endpoint()).unwrap(),
            RelayEnrollmentSourceConfig::ExternalFile {
                path: enrollment_source,
            },
        )
        .unwrap();
        relay_installation
            .create_external_credential(&RelayEnrollmentCredential::from_bytes(
                Self::ENROLLMENT_TOKEN,
            ))
            .unwrap();
        create_or_verify_owner_protected_file(
            &profile_root.join(RELAY_INSTALLATION_CONFIG_FILE),
            &relay_installation.encode().unwrap(),
        )
        .unwrap();

        let service_seed = LocalServiceSigningSeed::generate().unwrap();
        let service_identity = LocalServiceIdentity::from_signing_seed(&service_seed).unwrap();
        let service_seed_path = service_root.join("service.key");
        write_seed(&service_seed_path, &service_seed);
        let adapter_seed = LocalServiceSigningSeed::generate().unwrap();
        let adapter_identity = LocalServiceIdentity::from_signing_seed(&adapter_seed).unwrap();
        #[cfg(unix)]
        let endpoint =
            LocalServiceEndpoint::parse(service_root.join("service.sock").to_str().unwrap())
                .unwrap();

        #[cfg(windows)]
        let endpoint = LocalServiceEndpoint::parse(&format!(
            r"\\.\pipe\konclave-test-{}",
            root.path().file_name().unwrap().to_str().unwrap()
        ))
        .unwrap();
        for index in 0..count {
            let profile = format!("session-load-{index:02}");
            let mut key = Zeroizing::new([0_u8; 32]);
            KonclaveCryptographicCore::fill_random(key.as_mut()).unwrap();
            create_or_verify_owner_protected_file(
                &key_root.join(format!("{profile}.key")),
                key.as_slice(),
            )
            .unwrap();
        }
        let installation = LocalServiceInstallation::new(
            endpoint.clone(),
            profile_root.clone(),
            service_identity.public_key(),
            LocalServiceIdentitySource::ExternalFile(service_seed_path),
            LocalServiceProfileCustody::ExternalDirectory(key_root),
            KonclaveLocalServiceTransport::AuthorizationPolicy::account_trusted(),
            vec![
                KonclaveLocalServiceTransport::InstalledIssuerRegistration::new(
                    adapter_key_id(),
                    adapter_key_version(),
                    AdapterRegistration::new(
                        adapter_identity.public_key(),
                        HarnessKind::Copilot,
                        ProfileAuthorization::Namespace(
                            ServiceProfileId::parse("session").unwrap(),
                        ),
                    ),
                ),
            ],
        )
        .unwrap();
        let mut encoded = Vec::new();
        installation.write_to(&mut encoded).unwrap();
        let config = service_root.join(LOCAL_SERVICE_INSTALLATION_FILE);
        drop(
            LocalAuthorizationStore::bootstrap(
                &config,
                installation_fingerprint(&installation).unwrap(),
                installation.authorization_policy(),
                installation.issuers(),
                1,
            )
            .unwrap(),
        );
        create_or_verify_owner_protected_file(&config, &encoded).unwrap();

        Self {
            _root: root,
            profile_root,
            endpoint,
            service_identity,
            adapter_identity,
            config,
        }
    }

    pub fn start(&self) -> SharedServiceProcess {
        let log = std::fs::File::create(self.config.with_file_name("service.stderr")).unwrap();
        SharedServiceProcess::start_with_stderr(
            Path::new(env!("CARGO_BIN_EXE_KonclaveLocalService")),
            &self.config,
            Stdio::from(log),
        )
    }

    pub fn diagnostics(&self) -> String {
        std::fs::read_to_string(self.config.with_file_name("service.stderr")).unwrap()
    }

    pub async fn try_session(
        &self,
        profile: &str,
        instance: u8,
    ) -> Result<LocalServiceClientStream, LocalServiceErrorCode> {
        let session_identity = LocalServiceIdentity::generate().unwrap();
        try_connect(SessionConnectionRequest {
            endpoint: &self.endpoint,
            service_key: self.service_identity.public_key(),
            issuer_identity: &self.adapter_identity,
            issuer_key_id: adapter_key_id(),
            issuer_key_version: adapter_key_version(),
            profile,
            instance,
            session_identity: &session_identity,
        })
        .await
    }

    pub async fn session(&self, index: u8) -> LocalServiceClientStream {
        self.try_session(&format!("session-load-{index:02}"), index + 1)
            .await
            .unwrap()
    }
}

pub async fn send(
    client: &mut LocalServiceClientStream,
    conversation: &str,
    id: u8,
    text: &str,
) -> Value {
    rpc(
        client,
        "send_message",
        json!({
            "conversation_id": conversation,
            "message_id": format!("{id:02x}").repeat(16),
            "text": text
        }),
    )
    .await
}

pub async fn claim(client: &mut LocalServiceClientStream, max: u16, wait: u32) -> Vec<Value> {
    let mut batch = rpc(
        client,
        "delivery.claim",
        json!({"maxEvents":max,"waitMilliseconds":wait}),
    )
    .await;
    serde_json::from_value(batch["events"].take()).unwrap()
}

pub async fn await_text(client: &mut LocalServiceClientStream, expected: &str) -> Value {
    timeout(Duration::from_secs(15), async {
        loop {
            let events = claim(client, 1, 1000).await;
            for event in events {
                if event["payload"]["kind"] == "application_text" {
                    assert!(
                        event["payload"]["text"] == expected,
                        "unexpected delivery text"
                    );
                    return event;
                }
                finish_delivery_event(client, &event).await;
            }
        }
    })
    .await
    .expect("application text did not reach the delivery lane")
}

pub async fn finish_delivery_event(delivery: &mut LocalServiceClientStream, event: &Value) {
    rpc(
        delivery,
        "delivery.acknowledge",
        json!({
            "notificationId": event["notificationId"],
            "leaseGeneration": event["leaseGeneration"]
        }),
    )
    .await;
}
