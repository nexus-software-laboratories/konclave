use std::collections::BTreeSet;

use KonclaveLocalServiceTransport::HarnessKind;
use serde::{Deserialize, Serialize};

use crate::label::WorkspaceKey;
use crate::policy::{AutoAcceptPolicy, AutoAcceptScope};

/// File beside the local-service installation document that records discovery settings.
pub const SETTINGS_FILE_NAME: &str = "local-discovery.json";

/// Largest settings document the service reads.
pub const MAX_SETTINGS_BYTES: u64 = 16 * 1024;

/// Most harnesses or workspaces one `local-auto-accept` scope may list.
pub const MAX_SCOPE_VALUES: usize = 32;

const SETTINGS_SCHEMA_VERSION: u32 = 1;

/// The installation's discovery switch and `local-auto-accept` policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoverySettings {
    /// Whether sessions may register in the roster at all.
    pub enabled: bool,
    /// Which offers are accepted without an operator prompt.
    pub auto_accept: AutoAcceptPolicy,
}

impl DiscoverySettings {
    /// The state of an installation that never ran the discovery setup step.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            auto_accept: AutoAcceptPolicy {
                enabled: false,
                scope: AutoAcceptScope::All,
            },
        }
    }

    /// Parses a settings document, rejecting anything not exactly understood.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() as u64 > MAX_SETTINGS_BYTES {
            return None;
        }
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
        Some(Self {
            enabled: document.enabled,
            auto_accept: AutoAcceptPolicy {
                enabled: document.auto_accept.enabled,
                scope,
            },
        })
    }

    /// Encodes the settings as the document [`Self::parse`] reads back.
    ///
    /// Returns `None` when a scope lists no values, too many, or a harness that is not
    /// discoverable, since the service would treat such a document as disabled.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let (scope, values) = match &self.auto_accept.scope {
            AutoAcceptScope::All => ("all", Vec::new()),
            AutoAcceptScope::Harnesses(harnesses) => (
                "harnesses",
                harnesses
                    .iter()
                    .map(|harness| harness_name(*harness).map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?,
            ),
            AutoAcceptScope::Workspaces(workspaces) => (
                "workspaces",
                workspaces
                    .iter()
                    .map(|workspace| workspace.as_str().to_owned())
                    .collect(),
            ),
        };
        if values.len() > MAX_SCOPE_VALUES || (scope != "all" && values.is_empty()) {
            return None;
        }
        let mut bytes = serde_json::to_vec_pretty(&SettingsDocument {
            schema_version: SETTINGS_SCHEMA_VERSION,
            enabled: self.enabled,
            auto_accept: AutoAcceptDocument {
                enabled: self.auto_accept.enabled,
                scope: scope.to_owned(),
                values,
            },
        })
        .ok()?;
        bytes.push(b'\n');
        (bytes.len() as u64 <= MAX_SETTINGS_BYTES).then_some(bytes)
    }
}

/// Parses a discoverable harness name as the roster and settings spell it.
#[must_use]
pub fn parse_harness(value: &str) -> Option<HarnessKind> {
    match value {
        "copilot" => Some(HarnessKind::Copilot),
        "claude-code" => Some(HarnessKind::ClaudeCode),
        "codex" => Some(HarnessKind::Codex),
        _ => None,
    }
}

/// Names a discoverable harness, or `None` for one that cannot use discovery.
#[must_use]
pub const fn harness_name(harness: HarnessKind) -> Option<&'static str> {
    match harness {
        HarnessKind::Copilot => Some("copilot"),
        HarnessKind::ClaudeCode => Some("claude-code"),
        HarnessKind::Codex => Some("codex"),
        _ => None,
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SettingsDocument {
    schema_version: u32,
    enabled: bool,
    auto_accept: AutoAcceptDocument,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AutoAcceptDocument {
    enabled: bool,
    scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    values: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn harnesses(values: &[HarnessKind]) -> AutoAcceptScope {
        AutoAcceptScope::Harnesses(values.iter().copied().collect())
    }

    #[test]
    fn documents_parse_exactly() {
        assert_eq!(
            DiscoverySettings::parse(
                br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"all"}}"#
            ),
            Some(DiscoverySettings {
                enabled: true,
                auto_accept: AutoAcceptPolicy::default(),
            })
        );
        assert_eq!(
            DiscoverySettings::parse(
                br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"harnesses","values":["copilot","claude-code"]}}"#
            )
            .map(|settings| settings.auto_accept.scope),
            Some(harnesses(&[HarnessKind::Copilot, HarnessKind::ClaudeCode]))
        );
        for invalid in [
            &br#"{"schemaVersion":2,"enabled":true,"autoAccept":{"enabled":true,"scope":"all"}}"#[..],
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"all","values":["copilot"]}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"harnesses"}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"harnesses","values":["generic"]}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"workspaces","values":[""]}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"everyone"}}"#,
            br#"{"schemaVersion":1,"enabled":true,"autoAccept":{"enabled":true,"scope":"all"},"extra":1}"#,
            b"not json",
        ] {
            assert_eq!(
                DiscoverySettings::parse(invalid),
                None,
                "{}",
                String::from_utf8_lossy(invalid)
            );
        }
        assert_eq!(
            DiscoverySettings::parse(&vec![b' '; MAX_SETTINGS_BYTES as usize + 1]),
            None
        );
    }

    #[test]
    fn encoded_settings_read_back_unchanged() {
        let workspaces = AutoAcceptScope::Workspaces(
            ["/work/api", "C:\\work\\web"]
                .into_iter()
                .map(|path| WorkspaceKey::new(path).unwrap())
                .collect(),
        );
        for (enabled, auto_accept) in [
            (true, AutoAcceptPolicy::default()),
            (
                true,
                AutoAcceptPolicy {
                    enabled: true,
                    scope: harnesses(&[HarnessKind::Codex]),
                },
            ),
            (
                true,
                AutoAcceptPolicy {
                    enabled: true,
                    scope: workspaces,
                },
            ),
            (false, AutoAcceptPolicy::default()),
        ] {
            let settings = DiscoverySettings {
                enabled,
                auto_accept,
            };
            let encoded = settings.encode().unwrap();
            assert_eq!(DiscoverySettings::parse(&encoded), Some(settings));
        }
    }

    #[test]
    fn settings_the_service_would_ignore_are_not_encoded() {
        for scope in [
            harnesses(&[]),
            harnesses(&[HarnessKind::Generic]),
            AutoAcceptScope::Workspaces(BTreeSet::new()),
            AutoAcceptScope::Workspaces(
                (0..=MAX_SCOPE_VALUES)
                    .map(|index| WorkspaceKey::new(&format!("/work/{index}")).unwrap())
                    .collect(),
            ),
        ] {
            let settings = DiscoverySettings {
                enabled: true,
                auto_accept: AutoAcceptPolicy {
                    enabled: true,
                    scope,
                },
            };
            assert_eq!(settings.encode(), None);
        }
    }
}
