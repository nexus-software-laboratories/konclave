# Konclave documentation

Start with the guide for your role. Installation, a tool schema, conversation
membership and permission to execute work are separate boundaries.

| Reader | Start here | Next |
| --- | --- | --- |
| Copilot operator | [Install](distribution/installation.md), [connect two sessions](distribution/local-demo.md) | [Commands and pairing](../extensions/Konclave.HostExtension/docs/copilot-cli-extension.md), [private request services](development/request-services.md), [recovery](reference/recovery.md) |
| Agent/harness author | [Agent tools and workflows](reference/agent-tools.md) | [Generated field reference](reference/agent-tool-contracts.md), [policy authoring](../policy/README.md), [delivery safety](development/copilot-delivery-safety.md) |
| TypeScript integrator | [Integration entry points](integrations/typescript-client.md) | [Generic client](integrations/generic-client.md), [recipes](integrations/recipes.md) |
| Rust integrator | [Local-service and native clients](integrations/native-client.md) | [Adapter SDK](integrations/adapter-sdk.md), [native composition](development/native-client.md) |
| A2A/protocol implementer | [A2A and protocol reference](reference/a2a-and-protocol.md) | [Task-store contracts](development/a2a-task-store.md), [compatibility](protocol/compatibility.md) |
| Self-hosted operator | [Operator configuration](reference/operator-configuration.md) | [Relay authentication](protocol/relay-authentication.md), [A2A deployment](distribution/a2a-self-hosting.md) |
| Custody/backend implementer | [Security extension boundaries](reference/security-boundaries.md) | [Threat model](security/threat-model.md), [secret storage](development/secret-storage.md) |
| Contributor or documentation agent | [Writing documentation](development/documentation.md) | [Architecture decisions](architecture/decisions.md), [conformance](development/conformance.md) |

The reader journeys were reconciled against
[v0.1.31 source](https://github.com/nexus-software-laboratories/konclave/tree/e2a24e3a8d7e039850a58fd17617d35ed42d66f2).
The live source and generated contracts in this checkout remain authoritative.
Protocol tags, native releases and private workspace integration artifacts have
separate availability contracts; an exported symbol is not a registry publication.
This is the repository's Markdown reference, not a separately deployed website.

## Reference

- [Agent tools and workflows](reference/agent-tools.md)
- [Generated agent-tool fields](reference/agent-tool-contracts.md)
- [Diagnostics and safe recovery](reference/recovery.md)
- [A2A and protocol callers](reference/a2a-and-protocol.md)
- [Installer, CLI and operator configuration](reference/operator-configuration.md)
- [Security and backend extension boundaries](reference/security-boundaries.md)
- [Identifier privacy and disclosure](reference/identifier-privacy.md)

## Architecture

- [Architecture decisions](architecture/decisions.md)
- [ADR 0001: Protocol trust and E2EE](adr/adr-0001-protocol-trust-and-e2ee.md)
- [ADR 0002: Sealed local secret custody](adr/adr-0002-sealed-local-secret-custody.md)
- [ADR 0003: Relay transport authentication](adr/adr-0003-relay-transport-authentication.md)
- [ADR 0004: Daemon profile journal](adr/adr-0004-daemon-profile-journal.md)
- [ADR 0005: Harness-neutral adapter boundary](adr/adr-0005-harness-neutral-adapter-boundary.md)
- [ADR 0006: Joiner-issued pairing capabilities](adr/adr-0006-joiner-issued-pairing-capabilities.md)
- [ADR 0007: Outbound relay principal enrollment](adr/adr-0007-outbound-relay-principal-enrollment.md)
- [ADR 0008: Shared per-user local service](adr/adr-0008-shared-local-service.md)
- [ADR 0009: Evidence-bound exact-profile session grants](adr/adr-0009-evidence-bound-session-grants.md)
- [ADR 0010: AccountTrusted two-command pairing](adr/adr-0010-account-trusted-two-command-pairing.md)
- [ADR 0011: Content-addressed collaboration policies](adr/adr-0011-content-addressed-collaboration-policies.md)
- [ADR 0012: Structured directed collaboration requests](adr/adr-0012-structured-directed-collaboration-requests.md)
- [ADR 0013: A2A edge interoperability](adr/adr-0013-a2a-edge-interoperability.md)
- [ADR 0014: A2A task projection store](adr/adr-0014-a2a-task-projection-store.md)
- [ADR 0015: Private A2A agent discovery](adr/adr-0015-private-a2a-agent-discovery.md)
- [ADR 0016: A2A streaming projection](adr/adr-0016-a2a-streaming-projection.md)
- [ADR 0017: Bounded A2A artifact profile](adr/adr-0017-a2a-artifact-profile.md)
- [ADR 0018: Fail-closed protected A2A handoff](adr/adr-0018-fail-closed-protected-a2a-handoff.md)
- [ADR 0019: Harness-owned session attestation](adr/adr-0019-harness-owned-session-attestation.md)
- [ADR 0020: Native WebAuthn user presence](adr/adr-0020-native-webauthn-user-presence.md)
- [ADR 0021: Generated marketplace branch](adr/adr-0021-generated-marketplace-branch.md)
- [ADR 0022: Default-branch Copilot marketplace](adr/adr-0022-default-branch-copilot-marketplace.md)
- [ADR 0023: Encrypted pairing rendezvous](adr/adr-0023-encrypted-pairing-rendezvous.md)
- [ADR 0024: OPAQUE short-code mutual verification](adr/adr-0024-opaque-short-code-mutual-verification.md)
- [ADR 0025: Trusted device alias bootstrap](adr/adr-0025-trusted-device-alias-bootstrap.md)
- [ADR 0026: Local delivery diagnostics](adr/adr-0026-local-delivery-diagnostics.md)
- [ADR 0027: Explicit service trust and LAN discovery](adr/adr-0027-lan-service-discovery.md)
- [ADR 0028: External recipe composition](adr/adr-0028-external-recipe-composition.md)
- [ADR 0029: Locally authorized peer work](adr/adr-0029-locally-authorized-peer-work.md)
- [ADR 0030: Correlated response continuation](adr/adr-0030-correlated-response-continuation.md)
- [ADR 0031: Embeddable durable native client](adr/adr-0031-embeddable-durable-native-client.md)
- [ADR 0032: Private request-service channels](adr/adr-0032-request-service-channels.md)
- [ADR 0033: Request delivery semantics](adr/adr-0033-request-delivery-semantics.md)
- [ADR 0034: Windows profile key custody](adr/adr-0034-windows-profile-key-custody.md)
- [ADR 0035: Claude Code collaboration delivery](adr/adr-0035-claude-code-collaboration-delivery.md)
- [ADR 0036: Same-installation session discovery](adr/adr-0036-same-installation-session-discovery.md)
- [ADR 0037: Journaled upgrade recovery (proposed)](adr/adr-0037-journaled-upgrade-recovery.md)

## Protocol

- [A2A compatibility contract](protocol/a2a-compatibility.md)
- [OASF compatibility contract](protocol/oasf-compatibility.md)
- [Protocol compatibility contract](protocol/compatibility.md)
- [Identity signature encodings](protocol/identity-signatures.md)
- [Relay transport authentication](protocol/relay-authentication.md)
- [Relay principal enrollment](protocol/relay-enrollment.md)

## Security

- [Threat model](security/threat-model.md)

## Development

- [Writing documentation](development/documentation.md)
- [Rust engineering conventions](development/rust-engineering.md)
- [Node dependency installation](development/node-dependencies.md)
- [Rust service composition](development/rust-services.md)
- [Conformance and security evidence](development/conformance.md)
- [Security-sensitive component delivery](development/security-sensitive-delivery.md)
- [Harness attestation provider contract](development/harness-attestation.md)
- [A2A conformance profile](development/a2a-conformance.md)
- [Sealed secret storage](development/secret-storage.md)
- [Opaque relay storage](development/relay-storage.md)
- [Explicit native client composition](development/native-client.md)
- [Outbound relay client](development/relay-client.md)
- [Daemon profiles and recovery](development/daemon-profiles.md)
- [Local message delivery diagnostics](development/local-delivery-diagnostics.md)
- [Harness-neutral adapter transport spike](development/adapter-transport-spike.md)
- [Shared local service transport](development/local-service-transport.md)
- [Copilot delivery safety](development/copilot-delivery-safety.md)
- [Collaboration policy contracts](development/collaboration-policies.md)
- [Directional request-service channels](development/request-services.md)
- [A2A domain mapping](development/a2a-domain-mapping.md)
- [A2A task store](development/a2a-task-store.md)
- [A2A agent discovery](development/a2a-discovery.md)
- [A2A reference gateway](development/a2a-reference-gateway.md)
- [A2A-to-Konclave bridge](development/a2a-konclave-bridge.md)
- [Self-hosted A2A gateway runtime](development/a2a-self-hosting.md)
- [Repository controls](development/repository-controls.md)
- [Continuous integration](development/ci.md)

## Guides

- [Copilot commands and runtime](../extensions/Konclave.HostExtension/docs/copilot-cli-extension.md)
- [TypeScript integration entry points](integrations/typescript-client.md)
- [Rust local-service and native clients](integrations/native-client.md)
- [Author collaboration policies](../policy/README.md)
- [Operate the self-hosted A2A gateway](distribution/a2a-self-hosting.md)
- [Install an unsigned prerelease](distribution/installation.md)
- [Verify release integrity and contents](distribution/integrity.md)
- [Packaged clean-install acceptance](distribution/acceptance.md)
- [Local Copilot demo](distribution/local-demo.md)
- [Claude Code plugin](integrations/claude-code.md)
- [Generic harness client](integrations/generic-client.md)
- [Harness-neutral adapter SDK](integrations/adapter-sdk.md)
- [External recipe composition](integrations/recipes.md)
- [UX and design resilience](ux-design.md)
- [Impeccable design workflow](impeccable-design.md)
