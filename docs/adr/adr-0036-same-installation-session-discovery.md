---
title: Discover same-installation sessions locally and connect them with one command
status: Accepted
date: 2026-12-16
authors:
  - Konclave maintainers
tags:
  - pairing
  - usability
  - authorization
  - local-service
supersedes: []
superseded_by: []
---

# Discover same-installation sessions locally and connect them with one command

## Context and scope

Connecting two agent sessions on one machine today follows ADR 0010: one session
creates a capability, the operator copies a 26-character token into the second
session, and both sessions drive the pairing state machines. The copy step exists
because the two sessions might be on different machines or accounts. For two sessions
under one installation and one operating-system account it adds friction without
adding evidence: ADR 0010 already states that same-account capability theft is not
prevented and that repeating fingerprints between same-account sessions adds nothing
beyond the installation's effective policy.

Some harnesses now let local sessions find and address one another by a readable name
with no setup. Konclave should match that experience for sessions that share an
installation while keeping end-to-end encryption, per-session device identities, and
exact-profile grants unchanged.

This decision covers discovery and connection between sessions served by one shared
local service under an effective `AccountTrusted` policy. It does not cover other
machines, other accounts, network discovery, relay-visible presence, or peer work
authorization.

## Verified facts and assumptions

- One shared local service holds every profile but isolates their keys, MLS state,
  stores and journals. Each connection is bound to one profile for its lifetime
  (ADR 0008).
- One profile is one device identity. A shared machine identity was rejected
  (ADR 0008).
- `AccountTrusted` trusts every process under the account and does not isolate hostile
  same-account processes (ADR 0009, ADR 0010, threat model).
- Letting one service request authorize both profiles was rejected because one
  session would act for another (ADR 0010).
- ADR 0027 rejects new LAN presence disclosure and network listeners, and would
  reconsider LAN discovery only with explicit consent and placement outside the daemon
  and real authority stores. This decision is not LAN discovery: the roster never
  leaves the owner-restricted local endpoint, opens no listener, and discloses nothing
  on the network.
- ADR 0006 requires explicit approval at both endpoints and states that automatic
  approval, when offered, is an explicit policy rather than a default.
- Enabling `session.work` remains an explicit local opt-in (ADR 0030).
- Assumption: the adapter can supply a bounded human-readable label for its session,
  for example a harness session title or the working-directory name.

## Decision drivers

- Make local connection as easy as naming the other session.
- Keep MLS membership, per-session identities, and exact-profile grants unchanged.
- Never let one session act through another session's grant.
- Disclose nothing beyond the owner-restricted local endpoint.
- Keep operator intent explicit, or replace it only with a recorded policy choice.
- Be harness-neutral, so that Copilot, Claude Code, and later adapters see one another.

## Decision

### Local session roster

The shared local service keeps an in-memory roster of discoverable sessions.

- A session appears only when its authenticated adapter registers it and the
  installation's local discovery setting is enabled. Each session can opt out.
- Local discovery is enabled by default for new `AccountTrusted` installations.
  Setup states what the roster discloses and asks the operator to confirm or turn
  it off. Existing installations keep discovery off until the operator runs that
  setup step.
- An entry holds a random roster handle, the harness kind, a bounded sanitized label,
  a `busy` or `idle` state, and the registration time, which every reader of the
  roster can see. It also holds the session's working directory, which is used only
  to scope `local-auto-accept` and is never listed. Labels are at most 64 characters
  without control characters; whitespace is collapsed. It holds no profile
  identifier, device identifier, conversation, or message metadata.
- The service keeps the mapping from roster handle to the registering profile. The
  handle is never accepted as authority on its own: every operation is still
  authorized by the caller's exact-profile grant.
- Entries are never persisted, never sent to the relay, and disappear when the session
  disconnects.
- The roster can be read only through an authenticated exact-profile grant on the
  owner-restricted endpoint, and only while the effective policy is `AccountTrusted`.
  The Generic client has no roster operation.

### One-command local connect

`connect <label>` in session A starts a local connection offer to session B. The
label must match exactly one other discoverable session, ignoring case and spacing;
an ambiguous or unknown label is refused and the roster is shown instead.

1. Session A, through its own grant, creates a member-only capability exactly as the
   ADR 0010 joiner does today.
2. The service places the capability in a bounded, single-use, in-memory offer
   addressed to B's roster handle, in place of the operator's copy. The offer expires
   after a short bound and is never persisted.
3. B's adapter receives the offer on its own delivery lane. B, through its own grant,
   redeems it and drives the inviter steps. Only the addressed session can redeem or
   decline the offer; for any other caller it does not exist.
4. MLS invitation, JoinProof, Commit and Welcome proceed through the relay exactly as
   today. Each session drives only its own state machine.
5. The service binds the offer to the profile that issued the capability. When B's
   pairing completes, the service confirms that the device B authenticated through
   MLS is that profile's device before reporting success under A's label.

`connect` does not pair again when the two sessions already share an active
conversation: it reports and selects that conversation instead. Pairing and every new
conversation allocate relay routes, which are a bounded resource per relay tenant, so
repeated connects between the same sessions must not consume new routes.

`local-auto-accept` is a recorded installation policy that is enabled by default.
Under it, offers from discoverable sessions of the same installation are accepted
without a prompt. Setup presents it as its own step and states what it does; skipping
the step keeps the default. With it disabled, B accepts each offer with one explicit
operator action. The policy grants only `member`, never enables `session.work`, and is
refused under any policy stronger than `AccountTrusted`. Its scope defaults to every
discoverable session of the installation. A guided setup flow lets the operator
narrow it by harness kind or working directory without hand-editing policy.

This refines ADR 0006, which makes automatic approval an explicit policy rather than a
default. ADR 0006 rejects automatic approval because a copied or intercepted
capability would silently grant membership. A local offer is never copied, never
leaves the service, and is redeemable only by the addressed session; the only party
that could intercept it is a same-account process, which `AccountTrusted` already
trusts to create and redeem capabilities through any session's endpoint. The default
therefore removes an operator action without adding a principal who can obtain
membership. Stronger policies keep ADR 0006 unchanged.

Results carry the label "AccountTrusted; same-installation local offer; no
independent identity verification."

### Addressing by name

On completion each side records an ADR 0025 trusted-device alias for the peer's
authenticated device root. The alias is derived from the peer's roster label: it is
lowercased, every run of characters other than ASCII letters and digits becomes one
hyphen, leading and trailing hyphens are dropped, and the result is cut to 32 bytes
without a trailing hyphen. When the result is empty, or the alias already names a
different active root, no alias is recorded and the result says so; ADR 0025 never
lets an alias move to another root implicitly. When the peer's root already has an
active alias, that alias is kept and nothing is recorded, because renaming a root is
explicit. Later sends and requests can target
the alias instead of a device identifier.

## Serious alternatives

### Shared identity for all sessions of an installation

This makes connection implicit, but ADR 0008 already rejected it because it merges
independently authorized participants and widens compromise and revocation.

### Service pairs both profiles in one request

This needs no second session involvement, but ADR 0010 rejected it because one
session would act for another.

### File-based registry readable by any local process

This is simple and matches some harness implementations. It persists stale entries,
needs no authentication to read, and bypasses the service's grant boundary.

### Connect every discoverable session automatically

This takes zero actions, but it widens who can deliver to every session without any
operator intent or recorded policy.

## Consequences

- Local connection becomes one command plus one acceptance, or one command alone
  under `local-auto-accept`.
- This refines ADR 0010: the second explicit command is replaced by an acceptance or a
  recorded policy. It also refines ADR 0006 for `AccountTrusted` local offers only.
- The threat model records the roster and offers as new same-account surfaces. They
  add no capability beyond what `AccountTrusted` already permits, but they disclose
  labels, states and registration times to same-account sessions, and under
  `local-auto-accept` a session can be paired without any operator action.
- No protocol, relay, enrollment, or persisted wire enum changes.
- Easier pairing makes relay route consumption more frequent. Relay routes are a
  bounded tenant resource, so reuse of existing conversations is required, and
  operators of busy installations may need relay-side route reclamation.
- Session labels become visible to every same-account session that can read the
  roster. Adapters must avoid labels that leak sensitive task text.
- Implementation must pass the security-sensitive delivery gate before integration.

## Confirmation

- Tests show the roster is empty for the Generic client and under policies stronger
  than `AccountTrusted`.
- Tests show offers are single use, expire, and never persist.
- Tests show each session's operations run only under its own grant, and that an
  offer is redeemable or declinable only by the session it is addressed to.
- Tests show `local-auto-accept` is refused under stronger policies, grants only
  `member`, and never enables `session.work`.
- Tests show a session that opted out is neither listed nor addressable, that roster
  entries list no working directory or identifier, and that nothing from the roster
  reaches the relay or logs.
- Tests cover label normalization, bounds, ambiguous labels, alias derivation
  collisions, and peers that already have an alias.
- Tests show a repeated connect between sessions that already share an active
  conversation creates no new pairing.
- An end-to-end test connects a Copilot session and a Claude Code session by label
  with relay-backed MLS membership.
- The implementation passes the security-sensitive delivery gate and a specialized
  security review before delivery.

## References

- [ADR 0006](adr-0006-joiner-issued-pairing-capabilities.md) defines endpoint
  approval, which this decision refines for `AccountTrusted` local offers.
- [ADR 0008](adr-0008-shared-local-service.md) defines the shared service and
  per-profile isolation.
- [ADR 0010](adr-0010-account-trusted-two-command-pairing.md) defines the two-command
  `AccountTrusted` pairing this decision shortens.
- [ADR 0025](adr-0025-trusted-device-alias-bootstrap.md) defines the aliases recorded
  on completion.
- [ADR 0030](adr-0030-correlated-response-continuation.md) keeps `session.work` an
  explicit local opt-in.
- [Threat model](../security/threat-model.md) records the roster and offer surfaces.
