use std::collections::BTreeSet;

use KonclaveLocalServiceTransport::HarnessKind;
use thiserror::Error;

use crate::label::WorkspaceKey;
use crate::roster::{RosterEntry, harness_is_discoverable};

/// The installation's effective local authorization policy, as the service resolved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectivePolicy {
    /// Every process under the operating-system account is trusted.
    AccountTrusted,
    /// The installation requires evidence stronger than account membership.
    Stronger,
}

/// Why a caller may not use discovery.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DiscoveryError {
    /// The installation requires evidence stronger than account membership.
    #[error("local discovery requires the AccountTrusted policy")]
    PolicyNotAccountTrusted,
    /// The installation turned local discovery off.
    #[error("local discovery is disabled")]
    Disabled,
    /// The caller's harness has no paved lifecycle adapter.
    #[error("harness cannot use local discovery")]
    HarnessNotDiscoverable,
}

/// Decides whether a connection bound to `harness` may read the roster, register, or
/// exchange offers.
///
/// # Errors
///
/// Returns the first applicable [`DiscoveryError`], checking policy before the
/// installation switch and the harness.
pub const fn authorize_discovery(
    policy: EffectivePolicy,
    discovery_enabled: bool,
    harness: HarnessKind,
) -> Result<(), DiscoveryError> {
    if !matches!(policy, EffectivePolicy::AccountTrusted) {
        return Err(DiscoveryError::PolicyNotAccountTrusted);
    }
    if !discovery_enabled {
        return Err(DiscoveryError::Disabled);
    }
    if !harness_is_discoverable(harness) {
        return Err(DiscoveryError::HarnessNotDiscoverable);
    }
    Ok(())
}

/// Which offering sessions `local-auto-accept` accepts without a prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoAcceptScope {
    /// Every discoverable session of the installation.
    All,
    /// Sessions of the listed harnesses.
    Harnesses(BTreeSet<HarnessKind>),
    /// Sessions whose working directory is one of the listed directories.
    Workspaces(BTreeSet<WorkspaceKey>),
}

/// The installation's recorded `local-auto-accept` policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoAcceptPolicy {
    /// Whether offers may be accepted without a prompt at all.
    pub enabled: bool,
    /// Which offering sessions qualify when enabled.
    pub scope: AutoAcceptScope,
}

impl Default for AutoAcceptPolicy {
    /// The ADR 0036 default: enabled for every discoverable session.
    fn default() -> Self {
        Self {
            enabled: true,
            scope: AutoAcceptScope::All,
        }
    }
}

/// What the recipient's service does with an incoming offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferDecision {
    /// Redeem the offer as a `member` without asking the operator.
    Accept,
    /// Ask the operator to accept or decline.
    Prompt,
}

/// Decides whether an offer from `sender` is accepted by policy or needs the operator.
///
/// Acceptance only ever leads to `member` pairing; it never enables peer work. Anything
/// other than an enabled policy under `AccountTrusted` that covers the sender prompts.
#[must_use]
pub fn decide_offer(
    policy: &AutoAcceptPolicy,
    effective: EffectivePolicy,
    sender: &RosterEntry,
) -> OfferDecision {
    if !policy.enabled
        || effective != EffectivePolicy::AccountTrusted
        || !harness_is_discoverable(sender.harness)
    {
        return OfferDecision::Prompt;
    }
    let covered = match &policy.scope {
        AutoAcceptScope::All => true,
        AutoAcceptScope::Harnesses(harnesses) => harnesses.contains(&sender.harness),
        AutoAcceptScope::Workspaces(workspaces) => sender
            .workspace
            .as_ref()
            .is_some_and(|workspace| workspaces.contains(workspace)),
    };
    if covered {
        OfferDecision::Accept
    } else {
        OfferDecision::Prompt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::label::SessionLabel;
    use crate::roster::{RosterHandle, SessionState, Timestamp};

    fn sender(harness: HarnessKind, workspace: Option<&str>) -> RosterEntry {
        RosterEntry {
            handle: RosterHandle::from_bytes([1; 16]),
            harness,
            label: SessionLabel::new("peer").unwrap(),
            state: SessionState::Idle,
            workspace: workspace.map(|path| WorkspaceKey::new(path).unwrap()),
            registered_at: Timestamp(0),
        }
    }

    #[test]
    fn discovery_access_table() {
        use DiscoveryError::*;
        use EffectivePolicy::*;
        let cases = [
            (AccountTrusted, true, HarnessKind::Copilot, Ok(())),
            (AccountTrusted, true, HarnessKind::ClaudeCode, Ok(())),
            (AccountTrusted, true, HarnessKind::Codex, Ok(())),
            (
                AccountTrusted,
                true,
                HarnessKind::Generic,
                Err(HarnessNotDiscoverable),
            ),
            (
                AccountTrusted,
                true,
                HarnessKind::A2AGateway,
                Err(HarnessNotDiscoverable),
            ),
            (AccountTrusted, false, HarnessKind::Copilot, Err(Disabled)),
            (AccountTrusted, false, HarnessKind::Generic, Err(Disabled)),
            (
                Stronger,
                true,
                HarnessKind::Copilot,
                Err(PolicyNotAccountTrusted),
            ),
            (
                Stronger,
                false,
                HarnessKind::Generic,
                Err(PolicyNotAccountTrusted),
            ),
        ];
        for (policy, enabled, harness, expected) in cases {
            assert_eq!(
                authorize_discovery(policy, enabled, harness),
                expected,
                "{policy:?} {enabled} {harness:?}"
            );
        }
    }

    #[test]
    fn default_policy_accepts_every_discoverable_session() {
        let policy = AutoAcceptPolicy::default();
        assert!(policy.enabled);
        assert_eq!(policy.scope, AutoAcceptScope::All);
        assert_eq!(
            decide_offer(
                &policy,
                EffectivePolicy::AccountTrusted,
                &sender(HarnessKind::Codex, None)
            ),
            OfferDecision::Accept
        );
    }

    #[test]
    fn offer_decision_table() {
        use OfferDecision::*;
        let harnesses = AutoAcceptScope::Harnesses(BTreeSet::from([HarnessKind::ClaudeCode]));
        let workspaces =
            AutoAcceptScope::Workspaces(BTreeSet::from([WorkspaceKey::new("/work/a").unwrap()]));
        let cases = [
            (
                true,
                AutoAcceptScope::All,
                EffectivePolicy::AccountTrusted,
                HarnessKind::Copilot,
                None,
                Accept,
            ),
            (
                false,
                AutoAcceptScope::All,
                EffectivePolicy::AccountTrusted,
                HarnessKind::Copilot,
                None,
                Prompt,
            ),
            (
                true,
                AutoAcceptScope::All,
                EffectivePolicy::Stronger,
                HarnessKind::Copilot,
                None,
                Prompt,
            ),
            (
                true,
                AutoAcceptScope::All,
                EffectivePolicy::AccountTrusted,
                HarnessKind::Generic,
                None,
                Prompt,
            ),
            (
                true,
                harnesses.clone(),
                EffectivePolicy::AccountTrusted,
                HarnessKind::ClaudeCode,
                None,
                Accept,
            ),
            (
                true,
                harnesses,
                EffectivePolicy::AccountTrusted,
                HarnessKind::Copilot,
                None,
                Prompt,
            ),
            (
                true,
                workspaces.clone(),
                EffectivePolicy::AccountTrusted,
                HarnessKind::Copilot,
                Some("/work/a"),
                Accept,
            ),
            (
                true,
                workspaces.clone(),
                EffectivePolicy::AccountTrusted,
                HarnessKind::Copilot,
                Some("/work/b"),
                Prompt,
            ),
            (
                true,
                workspaces.clone(),
                EffectivePolicy::AccountTrusted,
                HarnessKind::Copilot,
                Some("/work/a/sub"),
                Prompt,
            ),
            (
                true,
                workspaces,
                EffectivePolicy::AccountTrusted,
                HarnessKind::Copilot,
                None,
                Prompt,
            ),
        ];
        for (enabled, scope, effective, harness, workspace, expected) in cases {
            let policy = AutoAcceptPolicy {
                enabled,
                scope: scope.clone(),
            };
            assert_eq!(
                decide_offer(&policy, effective, &sender(harness, workspace)),
                expected,
                "{enabled} {scope:?} {effective:?} {harness:?} {workspace:?}"
            );
        }
    }
}
