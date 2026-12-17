//! Shared-service state for ADR 0036 same-installation session discovery.
//!
//! The roster spans every profile the shared service serves, so it lives beside the
//! request ledger rather than in any one profile. Settings come from an optional
//! owner-written `local-discovery.json` next to the installation document; a missing
//! or invalid file leaves discovery off, which is the state of every installation that
//! has not run the discovery setup step.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use KonclaveCryptographicCore::fill_random;
use KonclaveDomainCore::DeviceId;
use KonclaveLocalDiscovery::{
    AutoAcceptPolicy, AutoAcceptScope, DiscoveryError, EffectivePolicy, OfferDecision, OfferError,
    OfferId, OfferSecret, OfferSummary, Roster, RosterEntry, RosterError, RosterHandle, RosterView,
    SessionLabel, SessionState, Timestamp, WorkspaceKey, authorize_discovery, decide_offer,
};
use KonclaveLocalServiceTransport::{
    AuthorizationEvidenceKind, AuthorizationEvidenceSet, AuthorizationPolicy, HarnessKind,
    decode_lowercase_hex,
};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::mcp::{StdioServer, encode_hex};
use crate::profile_runtime::ProfileServices;

pub(crate) const SETTINGS_FILE_NAME: &str = "local-discovery.json";
const SETTINGS_SCHEMA_VERSION: u32 = 1;
const MAX_SETTINGS_BYTES: u64 = 16 * 1024;
const MAX_SCOPE_VALUES: usize = 32;

/// The installation's discovery switch and `local-auto-accept` policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DiscoverySettings {
    pub(crate) enabled: bool,
    pub(crate) auto_accept: AutoAcceptPolicy,
}

impl DiscoverySettings {
    const fn disabled() -> Self {
        Self {
            enabled: false,
            auto_accept: AutoAcceptPolicy {
                enabled: false,
                scope: AutoAcceptScope::All,
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SettingsDocument {
    schema_version: u32,
    enabled: bool,
    auto_accept: AutoAcceptDocument,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AutoAcceptDocument {
    enabled: bool,
    scope: String,
    #[serde(default)]
    values: Vec<String>,
}

/// Parses a settings document, rejecting anything not exactly understood.
pub(crate) fn parse_settings(bytes: &[u8]) -> Option<DiscoverySettings> {
    let document: SettingsDocument = serde_json::from_slice(bytes).ok()?;
    if document.schema_version != SETTINGS_SCHEMA_VERSION
        || document.auto_accept.values.len() > MAX_SCOPE_VALUES
    {
        return None;
    }
    let values = document.auto_accept.values;
    let scope = match document.auto_accept.scope.as_str() {
        "all" if values.is_empty() => AutoAcceptScope::All,
        "harnesses" if !values.is_empty() => AutoAcceptScope::Harnesses(
            values
                .iter()
                .map(|value| parse_harness(value))
                .collect::<Option<BTreeSet<_>>>()?,
        ),
        "workspaces" if !values.is_empty() => AutoAcceptScope::Workspaces(
            values
                .iter()
                .map(|value| WorkspaceKey::new(value).ok())
                .collect::<Option<BTreeSet<_>>>()?,
        ),
        _ => return None,
    };
    Some(DiscoverySettings {
        enabled: document.enabled,
        auto_accept: AutoAcceptPolicy {
            enabled: document.auto_accept.enabled,
            scope,
        },
    })
}

pub(crate) fn parse_harness(value: &str) -> Option<HarnessKind> {
    match value {
        "copilot" => Some(HarnessKind::Copilot),
        "claude-code" => Some(HarnessKind::ClaudeCode),
        "codex" => Some(HarnessKind::Codex),
        _ => None,
    }
}

pub(crate) const fn harness_name(harness: HarnessKind) -> &'static str {
    match harness {
        HarnessKind::Copilot => "copilot",
        HarnessKind::ClaudeCode => "claude-code",
        HarnessKind::Codex => "codex",
        _ => "other",
    }
}

fn read_settings(path: &Path) -> DiscoverySettings {
    let Ok(file) = File::open(path) else {
        return DiscoverySettings::disabled();
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_SETTINGS_BYTES
    {
        return DiscoverySettings::disabled();
    }
    parse_settings(&bytes).unwrap_or_else(DiscoverySettings::disabled)
}

/// Maps the installation's authorization policy onto the discovery trust boundary.
pub(crate) fn effective_policy(policy: &AuthorizationPolicy) -> EffectivePolicy {
    let account_trusted =
        AuthorizationEvidenceSet::new([AuthorizationEvidenceKind::AccountTrusted]);
    if account_trusted.is_ok_and(|evidence| policy.accepts(evidence)) {
        EffectivePolicy::AccountTrusted
    } else {
        EffectivePolicy::Stronger
    }
}

/// Stable error codes returned to adapters.
pub(crate) fn discovery_error_code(error: DiscoveryError) -> &'static str {
    match error {
        DiscoveryError::PolicyNotAccountTrusted => "discovery_requires_account_trusted",
        DiscoveryError::Disabled => "discovery_disabled",
        DiscoveryError::HarnessNotDiscoverable => "discovery_harness_not_supported",
    }
}

pub(crate) fn roster_error_code(error: RosterError) -> &'static str {
    match error {
        RosterError::InvalidLabel => "invalid_session_label",
        RosterError::InvalidWorkspace => "invalid_session_workspace",
        RosterError::HarnessNotDiscoverable => "discovery_harness_not_supported",
        RosterError::Full => "discovery_roster_full",
        RosterError::DuplicateHandle => "internal",
        RosterError::UnknownSession => "discovery_not_registered",
        RosterError::LabelNotFound => "discovery_label_not_found",
        RosterError::LabelAmbiguous => "discovery_label_ambiguous",
    }
}

pub(crate) fn offer_error_code(error: OfferError) -> &'static str {
    match error {
        OfferError::InvalidSecret => "internal",
        OfferError::UnknownSession => "discovery_not_registered",
        OfferError::SelfOffer => "discovery_self_offer",
        OfferError::AlreadyPending => "discovery_offer_pending",
        OfferError::TooManyOffers => "discovery_too_many_offers",
        OfferError::DuplicateOffer => "internal",
        OfferError::NotFound => "discovery_offer_not_found",
        OfferError::Expired => "discovery_offer_expired",
    }
}

struct DiscoveryState {
    roster: Roster,
    devices: HashMap<RosterHandle, DeviceId>,
}

/// The roster shared by every connection to the local service.
pub(crate) struct LocalDiscovery {
    state: Mutex<DiscoveryState>,
    settings_path: Option<PathBuf>,
    epoch: Instant,
}

impl LocalDiscovery {
    pub(crate) fn new(settings_path: Option<PathBuf>) -> Self {
        Self {
            state: Mutex::new(DiscoveryState {
                roster: Roster::new(),
                devices: HashMap::new(),
            }),
            settings_path,
            epoch: Instant::now(),
        }
    }

    pub(crate) fn settings(&self) -> DiscoverySettings {
        self.settings_path
            .as_deref()
            .map_or_else(DiscoverySettings::disabled, read_settings)
    }

    pub(crate) fn now(&self) -> Timestamp {
        Timestamp(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    fn lock(&self) -> MutexGuard<'_, DiscoveryState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds the caller and returns a guard that removes it when the connection ends.
    /// Returns whether the session is already listed with exactly this label and
    /// workspace, so a repeated registration can keep its handle and pending offers.
    pub(crate) fn is_registered_as(
        &self,
        handle: RosterHandle,
        label: &str,
        workspace: Option<&str>,
    ) -> bool {
        let (Ok(label), Ok(workspace)) = (
            SessionLabel::new(label),
            workspace.map(WorkspaceKey::new).transpose(),
        ) else {
            return false;
        };
        self.lock()
            .roster
            .entry(handle)
            .is_some_and(|entry| entry.label == label && entry.workspace == workspace)
    }

    pub(crate) fn register(
        self: &Arc<Self>,
        harness: HarnessKind,
        device: DeviceId,
        label: &str,
        workspace: Option<&str>,
    ) -> Result<DiscoveryRegistration, &'static str> {
        let label = SessionLabel::new(label).map_err(roster_error_code)?;
        let workspace = workspace
            .map(WorkspaceKey::new)
            .transpose()
            .map_err(roster_error_code)?;
        let mut bytes = [0_u8; 16];
        fill_random(&mut bytes).map_err(|_| "internal")?;
        let handle = RosterHandle::from_bytes(bytes);
        let entry = RosterEntry {
            handle,
            harness,
            label,
            state: SessionState::Idle,
            workspace,
            registered_at: self.now(),
        };
        let mut state = self.lock();
        state.roster.register(entry).map_err(roster_error_code)?;
        state.devices.insert(handle, device);
        Ok(DiscoveryRegistration {
            discovery: Arc::clone(self),
            handle,
        })
    }

    pub(crate) fn set_state(
        &self,
        handle: RosterHandle,
        session_state: SessionState,
    ) -> Result<(), &'static str> {
        self.lock()
            .roster
            .set_state(handle, session_state)
            .map_err(roster_error_code)
    }

    pub(crate) fn list(&self, handle: RosterHandle) -> Result<Vec<RosterView>, &'static str> {
        self.lock().roster.list(handle).map_err(roster_error_code)
    }

    /// Resolves a label to its session and that session's device, which never leaves
    /// the service.
    pub(crate) fn resolve(
        &self,
        handle: RosterHandle,
        label: &str,
    ) -> Result<(RosterView, DeviceId), &'static str> {
        let state = self.lock();
        let target = state
            .roster
            .resolve_label(handle, label)
            .map_err(roster_error_code)?;
        let view = state
            .roster
            .list(handle)
            .map_err(roster_error_code)?
            .into_iter()
            .find(|view| view.handle == target)
            .ok_or("internal")?;
        let device = *state.devices.get(&target).ok_or("internal")?;
        // Sessions sharing one profile share its device, so they cannot pair with each other.
        if state.devices.get(&handle) == Some(&device) {
            return Err("discovery_self_offer");
        }
        Ok((view, device))
    }

    pub(crate) fn offer(
        &self,
        from: RosterHandle,
        to: RosterHandle,
        capability: Vec<u8>,
    ) -> Result<OfferSummary, &'static str> {
        let secret = OfferSecret::new(capability).map_err(offer_error_code)?;
        let mut bytes = [0_u8; 16];
        fill_random(&mut bytes).map_err(|_| "internal")?;
        let now = self.now();
        let mut state = self.lock();
        if let Some(device) = state.devices.get(&from)
            && state.devices.get(&to) == Some(device)
        {
            return Err("discovery_self_offer");
        }
        state
            .roster
            .offer(OfferId::from_bytes(bytes), from, to, secret, now)
            .map_err(offer_error_code)
    }

    /// Lists offers pending to the caller with the policy decision for each.
    pub(crate) fn offers(
        &self,
        handle: RosterHandle,
        settings: &DiscoverySettings,
        effective: EffectivePolicy,
    ) -> Vec<(OfferSummary, OfferDecision)> {
        let now = self.now();
        let mut state = self.lock();
        let pending = state.roster.pending_for(handle, now);
        pending
            .into_iter()
            .map(|summary| {
                let decision = state
                    .roster
                    .entry(summary.from.handle)
                    .map_or(OfferDecision::Prompt, |sender| {
                        decide_offer(&settings.auto_accept, effective, sender)
                    });
                (summary, decision)
            })
            .collect()
    }

    /// Takes an offer addressed to the caller, returning the offering device and the
    /// capability to redeem.
    pub(crate) fn take(
        &self,
        handle: RosterHandle,
        offer: OfferId,
    ) -> Result<(DeviceId, OfferSecret), &'static str> {
        let now = self.now();
        let mut state = self.lock();
        let (from, secret) = state
            .roster
            .take(handle, offer, now)
            .map_err(offer_error_code)?;
        let device = *state
            .devices
            .get(&from)
            .ok_or("discovery_offer_not_found")?;
        Ok((device, secret))
    }

    pub(crate) fn decline(&self, handle: RosterHandle, offer: OfferId) -> Result<(), &'static str> {
        self.lock()
            .roster
            .decline(handle, offer)
            .map_err(offer_error_code)
    }

    fn remove(&self, handle: RosterHandle) {
        let mut state = self.lock();
        state.roster.remove(handle);
        state.devices.remove(&handle);
    }
}

/// Keeps one connection on the roster; dropping it removes the session and its offers.
pub(crate) struct DiscoveryRegistration {
    discovery: Arc<LocalDiscovery>,
    handle: RosterHandle,
}

impl DiscoveryRegistration {
    pub(crate) const fn handle(&self) -> RosterHandle {
        self.handle
    }
}

impl Drop for DiscoveryRegistration {
    fn drop(&mut self) {
        self.discovery.remove(self.handle);
    }
}

/// Authorizes a discovery operation for a connection.
pub(crate) fn authorize(
    settings: &DiscoverySettings,
    effective: EffectivePolicy,
    harness: HarnessKind,
) -> Result<(), &'static str> {
    authorize_discovery(effective, settings.enabled, harness).map_err(discovery_error_code)
}

/// What one discovery request runs against: the shared roster plus the caller's own
/// profile and grant-bound handler.
pub(crate) struct DiscoveryContext<'a> {
    pub(crate) discovery: &'a Arc<LocalDiscovery>,
    pub(crate) harness: HarnessKind,
    pub(crate) effective: EffectivePolicy,
    pub(crate) services: &'a ProfileServices,
    pub(crate) handler: &'a StdioServer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RegisterRequest {
    label: String,
    workspace: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StateRequest {
    state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LabelRequest {
    label: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OfferRequest {
    offer_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyRequest {}

#[derive(Deserialize)]
struct CreatedCapability {
    pairing: serde_json::Value,
    capability: String,
}

#[derive(Deserialize)]
struct RedeemedPairing {
    pairing_id: String,
    joiner_device_id: String,
}

fn parse<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, String> {
    serde_json::from_slice(if payload.is_empty() { b"{}" } else { payload })
        .map_err(|_| "invalid_request".to_string())
}

fn encode(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|_| "response_encoding_failed".to_string())
}

fn view_json(view: &RosterView, now: Timestamp) -> serde_json::Value {
    json!({
        "handle": view.handle.to_hex(),
        "harness": harness_name(view.harness),
        "label": view.label.as_str(),
        "state": match view.state {
            SessionState::Busy => "busy",
            SessionState::Idle => "idle",
        },
        "registeredMillisecondsAgo": now.0.saturating_sub(view.registered_at.0),
    })
}

fn parse_offer_id(value: &str) -> Result<OfferId, String> {
    decode_lowercase_hex::<16>(value)
        .map(OfferId::from_bytes)
        .ok_or_else(|| "invalid_request".to_string())
}

const fn decision_name(decision: OfferDecision) -> &'static str {
    match decision {
        OfferDecision::Accept => "accept",
        OfferDecision::Prompt => "prompt",
    }
}

/// Runs one `discovery.*` operation for the calling connection.
pub(crate) async fn dispatch(
    context: DiscoveryContext<'_>,
    registration: &mut Option<DiscoveryRegistration>,
    operation: &str,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let settings = context.discovery.settings();
    authorize(&settings, context.effective, context.harness).map_err(str::to_string)?;
    if operation == "discovery.register" {
        let request: RegisterRequest = parse(payload)?;
        if let Some(existing) = registration.as_ref()
            && context.discovery.is_registered_as(
                existing.handle(),
                &request.label,
                request.workspace.as_deref(),
            )
        {
            return encode(&json!({ "handle": existing.handle().to_hex() }));
        }
        let device = context
            .services
            .conversations()
            .device_id()
            .map_err(|_| "internal".to_string())?;
        *registration = None;
        let registered = context
            .discovery
            .register(
                context.harness,
                device,
                &request.label,
                request.workspace.as_deref(),
            )
            .map_err(str::to_string)?;
        let handle = registered.handle().to_hex();
        *registration = Some(registered);
        return encode(&json!({ "handle": handle }));
    }
    if operation == "discovery.unregister" {
        parse::<EmptyRequest>(payload)?;
        *registration = None;
        return encode(&json!({}));
    }
    let handle = registration
        .as_ref()
        .map(DiscoveryRegistration::handle)
        .ok_or_else(|| "discovery_not_registered".to_string())?;
    let discovery = context.discovery;
    match operation {
        "discovery.state" => {
            let request: StateRequest = parse(payload)?;
            let state = match request.state.as_str() {
                "busy" => SessionState::Busy,
                "idle" => SessionState::Idle,
                _ => return Err("invalid_request".to_string()),
            };
            discovery.set_state(handle, state).map_err(str::to_string)?;
            encode(&json!({}))
        }
        "discovery.list" => {
            parse::<EmptyRequest>(payload)?;
            let now = discovery.now();
            let sessions = discovery
                .list(handle)
                .map_err(str::to_string)?
                .iter()
                .map(|view| view_json(view, now))
                .collect::<Vec<_>>();
            encode(&json!({ "sessions": sessions }))
        }
        "discovery.connect" => connect(&context, handle, parse(payload)?).await,
        "discovery.offers" => {
            parse::<EmptyRequest>(payload)?;
            let now = discovery.now();
            let offers = discovery
                .offers(handle, &settings, context.effective)
                .into_iter()
                .map(|(summary, decision)| {
                    json!({
                        "offerId": summary.id.to_hex(),
                        "from": view_json(&summary.from, now),
                        "expiresInMilliseconds": summary.expires_at.0.saturating_sub(now.0),
                        "decision": decision_name(decision),
                    })
                })
                .collect::<Vec<_>>();
            encode(&json!({ "offers": offers }))
        }
        "discovery.accept" => {
            let request: OfferRequest = parse(payload)?;
            accept(&context, handle, parse_offer_id(&request.offer_id)?).await
        }
        "discovery.decline" => {
            let request: OfferRequest = parse(payload)?;
            discovery
                .decline(handle, parse_offer_id(&request.offer_id)?)
                .map_err(str::to_string)?;
            encode(&json!({}))
        }
        _ => Err("unknown_operation".to_string()),
    }
}

async fn connect(
    context: &DiscoveryContext<'_>,
    handle: RosterHandle,
    request: LabelRequest,
) -> Result<Vec<u8>, String> {
    let now = context.discovery.now();
    let (target, target_device) = match context.discovery.resolve(handle, &request.label) {
        Ok(resolved) => resolved,
        Err(code @ ("discovery_label_not_found" | "discovery_label_ambiguous")) => {
            let sessions = context
                .discovery
                .list(handle)
                .map_err(str::to_string)?
                .iter()
                .map(|view| view_json(view, now))
                .collect::<Vec<_>>();
            return encode(&json!({
                "status": "unresolved",
                "reason": if code == "discovery_label_ambiguous" { "ambiguous" } else { "not_found" },
                "sessions": sessions,
            }));
        }
        Err(code) => return Err(code.to_string()),
    };
    // Relay routes are a bounded tenant resource, so an existing shared conversation is
    // reused instead of pairing again.
    if let Some(conversation_id) = context
        .services
        .conversations()
        .shared_conversation_with(target_device)
        .map_err(|_| "internal".to_string())?
    {
        return encode(&json!({
            "status": "existing",
            "conversationId": encode_hex(conversation_id.as_bytes()),
            "to": view_json(&target, now),
        }));
    }
    let created = Zeroizing::new(
        context
            .handler
            .dispatch_json(
                "create_pairing_capability",
                br#"{"requested_role":"member"}"#,
            )
            .await?,
    );
    let CreatedCapability {
        pairing,
        capability,
    } = serde_json::from_slice(&created).map_err(|_| "internal".to_string())?;
    let capability = Zeroizing::new(capability);
    match context
        .discovery
        .offer(handle, target.handle, capability.as_bytes().to_vec())
    {
        Ok(summary) => encode(&json!({
            "status": "offered",
            "offerId": summary.id.to_hex(),
            "expiresInMilliseconds": summary.expires_at.0.saturating_sub(now.0),
            "to": view_json(&target, now),
            "pairing": pairing,
        })),
        Err(code) => {
            cancel_pairing(context.handler, &pairing["pairing_id"]).await;
            Err(code.to_string())
        }
    }
}

async fn accept(
    context: &DiscoveryContext<'_>,
    handle: RosterHandle,
    offer: OfferId,
) -> Result<Vec<u8>, String> {
    let (offering_device, secret) = context
        .discovery
        .take(handle, offer)
        .map_err(str::to_string)?;
    let capability = std::str::from_utf8(secret.expose()).map_err(|_| "internal".to_string())?;
    let request = Zeroizing::new(
        serde_json::to_vec(&json!({ "capability": capability }))
            .map_err(|_| "internal".to_string())?,
    );
    let redeemed = context
        .handler
        .dispatch_json("redeem_pairing_capability", &request)
        .await?;
    let status: RedeemedPairing =
        serde_json::from_slice(&redeemed).map_err(|_| "internal".to_string())?;
    // The capability came from the offering session's own profile; anything else means
    // the offer does not lead to the session that made it.
    if status.joiner_device_id != encode_hex(offering_device.as_bytes()) {
        cancel_pairing(context.handler, &json!(status.pairing_id)).await;
        return Err("discovery_offer_binding_mismatch".to_string());
    }
    Ok(redeemed)
}

async fn cancel_pairing(handler: &StdioServer, pairing_id: &serde_json::Value) {
    if let Ok(payload) = serde_json::to_vec(&json!({ "pairing_id": pairing_id })) {
        let _ = handler.dispatch_json("cancel_pairing", &payload).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(byte: u8) -> DeviceId {
        DeviceId::from_bytes([byte; 32])
    }

    #[test]
    fn settings_documents_parse_exactly() {
        let all =
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"all"}}"#;
        assert_eq!(
            parse_settings(all),
            Some(DiscoverySettings {
                enabled: true,
                auto_accept: AutoAcceptPolicy::default(),
            })
        );
        let harnesses = br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"harnesses","values":["claude-code"]}}"#;
        assert_eq!(
            parse_settings(harnesses).unwrap().auto_accept.scope,
            AutoAcceptScope::Harnesses(BTreeSet::from([HarnessKind::ClaudeCode]))
        );
        let workspaces = br#"{"schemaVersion":1,"enabled":false,"autoAccept":{"enabled":false,"scope":"workspaces","values":["/work"]}}"#;
        assert!(!parse_settings(workspaces).unwrap().enabled);
        for invalid in [
            &br#"{"schemaVersion":2,"enabled":true,"autoAccept":{"enabled":true,"scope":"all"}}"#[..],
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"all","values":["copilot"]}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"harnesses"}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"harnesses","values":["generic"]}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"other"}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"all"},"extra":1}"#,
            br#"{"schemaVersion":1,"enabled":true}"#,
            b"not json",
        ] {
            assert_eq!(parse_settings(invalid), None, "{}", String::from_utf8_lossy(invalid));
        }
    }

    #[test]
    fn missing_settings_leave_discovery_off() {
        let discovery = LocalDiscovery::new(None);
        assert!(!discovery.settings().enabled);
        let absent = LocalDiscovery::new(Some(PathBuf::from("/nonexistent/local-discovery.json")));
        assert!(!absent.settings().enabled);
        assert!(!absent.settings().auto_accept.enabled);
    }

    #[test]
    fn effective_policy_requires_an_account_trusted_clause() {
        assert_eq!(
            effective_policy(&AuthorizationPolicy::account_trusted()),
            EffectivePolicy::AccountTrusted
        );
    }

    #[test]
    fn connections_leave_the_roster_and_their_offers_when_dropped() {
        let discovery = Arc::new(LocalDiscovery::new(None));
        let first = discovery
            .register(HarnessKind::Copilot, device(1), "api", Some("/work/a"))
            .unwrap();
        let second = discovery
            .register(HarnessKind::ClaudeCode, device(2), "docs", None)
            .unwrap();
        let (target, target_device) = discovery.resolve(first.handle(), "DOCS").unwrap();
        assert_eq!(target.handle, second.handle());
        assert_eq!(target_device, device(2));
        let summary = discovery
            .offer(first.handle(), second.handle(), b"capability".to_vec())
            .unwrap();
        let settings = DiscoverySettings {
            enabled: true,
            auto_accept: AutoAcceptPolicy::default(),
        };
        let pending = discovery.offers(second.handle(), &settings, EffectivePolicy::AccountTrusted);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].1, OfferDecision::Accept);
        assert_eq!(
            discovery.offers(second.handle(), &settings, EffectivePolicy::Stronger)[0].1,
            OfferDecision::Prompt
        );
        assert_eq!(
            discovery.take(first.handle(), summary.id).err(),
            Some("discovery_offer_not_found")
        );
        drop(first);
        assert!(discovery.list(second.handle()).unwrap().is_empty());
        assert!(
            discovery
                .offers(second.handle(), &settings, EffectivePolicy::AccountTrusted)
                .is_empty()
        );
    }

    #[test]
    fn taking_an_offer_returns_the_offering_device_once() {
        let discovery = Arc::new(LocalDiscovery::new(None));
        let first = discovery
            .register(HarnessKind::Copilot, device(1), "api", None)
            .unwrap();
        let second = discovery
            .register(HarnessKind::Codex, device(2), "docs", None)
            .unwrap();
        let summary = discovery
            .offer(first.handle(), second.handle(), b"capability".to_vec())
            .unwrap();
        let (offering_device, secret) = discovery.take(second.handle(), summary.id).unwrap();
        assert_eq!(offering_device, device(1));
        assert_eq!(secret.expose(), b"capability");
        assert_eq!(
            discovery.take(second.handle(), summary.id).err(),
            Some("discovery_offer_not_found")
        );
    }

    #[test]
    fn generic_and_gateway_harnesses_cannot_register_or_use_discovery() {
        let discovery = Arc::new(LocalDiscovery::new(None));
        for harness in [HarnessKind::Generic, HarnessKind::A2AGateway] {
            assert_eq!(
                discovery.register(harness, device(1), "x", None).err(),
                Some("discovery_harness_not_supported")
            );
        }
        let enabled = DiscoverySettings {
            enabled: true,
            auto_accept: AutoAcceptPolicy::default(),
        };
        assert_eq!(
            authorize(
                &enabled,
                EffectivePolicy::AccountTrusted,
                HarnessKind::Generic
            ),
            Err("discovery_harness_not_supported")
        );
        assert_eq!(
            authorize(&enabled, EffectivePolicy::Stronger, HarnessKind::Copilot),
            Err("discovery_requires_account_trusted")
        );
        assert_eq!(
            authorize(
                &DiscoverySettings::disabled(),
                EffectivePolicy::AccountTrusted,
                HarnessKind::Copilot
            ),
            Err("discovery_disabled")
        );
    }
}
