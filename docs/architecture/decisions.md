# Architecture decisions

Architecture Decision Records preserve significant decisions that future contributors
must understand without reconstructing issue, pull-request, or conversation history.

## Accepted records

- [ADR 0001: Adopt MLS 1.0 with separate Konclave identity, delivery, and wire contracts](../adr/adr-0001-protocol-trust-and-e2ee.md)
- [ADR 0002: Seal local secrets with explicit platform or operator key custody](../adr/adr-0002-sealed-local-secret-custody.md)
- [ADR 0003: Keep relay authentication deployment-provided with a hashed bearer-token adapter](../adr/adr-0003-relay-transport-authentication.md)
- [ADR 0004: Use locked split-schema profile storage with sealed crash journals](../adr/adr-0004-daemon-profile-journal.md)
- [ADR 0006: Pair sessions through joiner-issued, self-authenticating capabilities](../adr/adr-0006-joiner-issued-pairing-capabilities.md)
- [ADR 0007: Provision per-profile relay principals through an outbound enrollment control plane](../adr/adr-0007-outbound-relay-principal-enrollment.md)
- [ADR 0008: Host logical agent profiles in one per-user local service](../adr/adr-0008-shared-local-service.md)
- [ADR 0009: Authorize local sessions through evidence-bound exact-profile grants](../adr/adr-0009-evidence-bound-session-grants.md)
- [ADR 0010: Automate two-command pairing only under AccountTrusted capability policy](../adr/adr-0010-account-trusted-two-command-pairing.md)
- [ADR 0013: Expose A2A through an edge gateway without replacing Konclave transport](../adr/adr-0013-a2a-edge-interoperability.md)
- [ADR 0014: Persist A2A task projections behind a portable store contract](../adr/adr-0014-a2a-task-projection-store.md)
- [ADR 0015: Keep A2A agent discovery private by default with authenticated projections](../adr/adr-0015-private-a2a-agent-discovery.md)
- [ADR 0016: Project A2A streaming from durable task status history](../adr/adr-0016-a2a-streaming-projection.md)
- [ADR 0017: Bound A2A artifacts with canonical inline content and encrypted references](../adr/adr-0017-a2a-artifact-profile.md)
- [ADR 0018: Negotiate protected A2A as a fail-closed native Konclave handoff](../adr/adr-0018-fail-closed-protected-a2a-handoff.md)
- [ADR 0019: Require harness-owned challenge-bound assertions for HarnessAttested grants](../adr/adr-0019-harness-owned-session-attestation.md)
- [ADR 0020: Prove UserPresence with native WebAuthn verification](../adr/adr-0020-native-webauthn-user-presence.md)
- [ADR 0022: Publish the Copilot marketplace from the default branch](../adr/adr-0022-default-branch-copilot-marketplace.md)
- [ADR 0023: Encrypt compact pairing rendezvous at the endpoints](../adr/adr-0023-encrypted-pairing-rendezvous.md)
- [ADR 0024: Require OPAQUE mutual verification for six-digit pairing codes](../adr/adr-0024-opaque-short-code-mutual-verification.md)
- [ADR 0025: Bootstrap repeat pairing through an existing authenticated conversation](../adr/adr-0025-trusted-device-alias-bootstrap.md)
- [ADR 0026: Explain message delivery through authenticated local metadata](../adr/adr-0026-local-delivery-diagnostics.md)
- [ADR 0027: Retain explicit service trust and defer automatic LAN discovery](../adr/adr-0027-lan-service-discovery.md)
- [ADR 0030: Continue locally authorized work on exact correlated answers](../adr/adr-0030-correlated-response-continuation.md)
- [ADR 0033: Distinguish request delivery from task execution](../adr/adr-0033-request-delivery-semantics.md)

## Proposed records

- [ADR 0031: Share durable native conversation processing through injected journal ports](../adr/adr-0031-embeddable-durable-native-client.md)
- [ADR 0035: Deliver collaboration turns to Claude Code through a plugin channel](../adr/adr-0035-claude-code-collaboration-delivery.md)

## Superseded records

- [ADR 0029: Permit locally authorized ordinary peer work](../adr/adr-0029-locally-authorized-peer-work.md) —
  its blanket response-wake prohibition is replaced by ADR 0030; explicit local
  work authority and exact native effect checks are preserved.
- [ADR 0012: Separate deterministic collaboration policy from directed request content](../adr/adr-0012-structured-directed-collaboration-requests.md) —
  its unconditional reply-only tool restriction is replaced by ADR 0029; deterministic
  policy and terminal-response separation are preserved.
- [ADR 0028: Keep recipe composition in explicitly selected external providers](../adr/adr-0028-external-recipe-composition.md) —
  its automatic-turn tool restriction is replaced by ADR 0029; external recipe
  ownership and non-executable definition data are preserved.

- [ADR 0005: Separate harness delivery from the daemon through an outbound local adapter channel](../adr/adr-0005-harness-neutral-adapter-boundary.md) —
  superseded by ADR 0008 after the per-session process model proved unsuitable for
  workstations with many concurrent agent sessions.
- [ADR 0011: Exchange content-addressed collaboration policies with local activation](../adr/adr-0011-content-addressed-collaboration-policies.md) —
  superseded by ADR 0012 after free-form policy guidance proved unable to express
  deterministic request and terminal-response intent.
- [ADR 0021: Keep immutable artifacts in Releases and publish the marketplace tree on a generated branch](../adr/adr-0021-generated-marketplace-branch.md) —
  superseded by ADR 0022 after maintainer review established that explicit ref
  support did not outweigh the documented default-branch marketplace convention.

## When to write one

Use an ADR when a choice changes system structure, technology, integration boundaries,
important quality attributes, or another convention that is costly to reverse.

Routine implementation choices, direct bug fixes, and decisions already covered by an
accepted record do not need another ADR.

## What the record owns

One ADR explains:

- the facts, constraints, assumptions, and scope;
- the decision drivers;
- the chosen direction;
- serious alternatives and why they lost;
- positive, negative, and neutral consequences;
- how continued validity or compliance can be checked.

The record owns decision meaning, not task history. Issues and pull requests own work,
owners, rollout progress, and commits.

## Lifecycle

Proposed records may change during review. Once accepted, preserve their original
context, decision, rationale, and consequences.

A material change creates a new ADR and links both records through supersession
metadata. Rewriting an accepted ADR would erase the constraints future readers need to
understand the old decision.

## Evidence

Paths, symbols, packages, and links are locators. The ADR explains what each artifact
demonstrates and why it matters.

Essential reasoning stays in the record. External references are supplemental, not a
prerequisite for understanding the decision.
