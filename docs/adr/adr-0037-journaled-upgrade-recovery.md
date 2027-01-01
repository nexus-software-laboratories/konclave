---
title: Journal offline upgrades before activating a new runtime
status: Proposed
date: 2027-01-01
authors:
  - Konclave maintainers
tags:
  - installation
  - migration
  - recovery
  - persistence
supersedes: []
superseded_by: []
---

# Journal offline upgrades before activating a new runtime

## Context and scope

The installer switches the supervised executable and restarts the previous
executable when the new one fails its health check. That switch is not an atomic
transaction with the authorization and profile databases. Opening a profile can
perform one-way schema changes; a healthy new service can also exchange messages
before the installer records the switch. Restoring an earlier database snapshot
after such exchanges could roll back MLS state.

ADR 0009 requires a journaled migration engine before supported releases.
ADR 0004 requires recovery without key rollback and gives the application and MLS
databases independent ownership. This proposal defines the upgrade and recovery
boundary between those decisions. It does not define a hostile same-account rollback
defense, portable key export, or transfer of relay history.

## Verified facts and assumptions

- The installer currently uninstalls supervision for the active version, installs
  the candidate, waits for health, and then writes installation state. Its catch
  handler can restart the previous runtime, but it does not journal process
  interruption or restore migrated state.
- The existing owner-only installer text writer replaces files by rename, but
  does not explicitly flush file and directory updates to durable storage. Its
  current contract alone does not establish a crash-durable journal.
- SQLite configuration and process-restart tests alone do not establish that
  filesystem metadata survives power loss on every supported platform. The
  bundled SQLite 3.46.0 Windows VFS ignores the directory-sync request when
  deleting a journal. This does not establish that a specific filesystem loses
  data, but Windows directory persistence requires separate qualification before
  a journal can authorize activation.
- The profile store opens under an exclusive profile lock and can migrate on open.
  The application and MLS databases are separate. The authorization database has
  its own schema and transactional migration.
- Released runtimes do not coordinate with the proposed installation-wide upgrade
  lock. Evidence is not yet available that removing their supervision persists
  across a system crash or power loss, so a restarted supervisor cannot be assumed
  unable to reopen affected profiles.
- Windows native profile keys are protected by user-scoped DPAPI files. Existing
  profiles without those files fail closed; automatic conversion from Credential
  Manager is not supported.
- An immutable release's schema number alone does not establish that its runtime
  can safely read every populated profile or that an older runtime can read state
  written by a newer one.
- This proposal assumes the installer controls supervision during the operation
  and that operators do not independently start another runtime against the same
  installation while recovery is pending. Filesystem failures and interrupted
  processes must still be handled.

## Decision drivers

- Preserve durable identity, authority, history, pending operations, and exact
  retry identities without silently creating replacement authority or keys.
- Make preview non-mutating and make every interrupted operation recoverable or
  explicitly fail closed.
- Avoid restoring an old ratchet or authorization snapshot after the new runtime
  may have produced externally visible effects.
- Limit compatibility claims to tested source, target, platform, custody, and
  stored-state combinations.

## Proposed decision

The installer serializes upgrade and recovery operations with an
installation-wide exclusive lock and uses a durable, owner-protected journal to
coordinate an offline upgrade. A non-mutating preview validates the exact
candidate and identifies unsupported or unsafe state without opening a store
through a path that migrates it, creates custody, or replaces authority. Unknown
or unqualified combinations are refused. The lock alone does not exclude released
runtimes that do not honor it; their supervision and profile ownership must be
controlled across the supported interruption boundary.

Before any state mutation, the installer records the operation and its exact
source and target, stops and removes old supervision, and establishes exclusive
ownership of the affected state. It creates and verifies a coordinated recovery
point for the authorization store and every affected profile, including both
SQLite databases. It preserves the custody required to reopen them without
exporting native keys as plaintext. A recovery point must include committed WAL
contents and retain the original protection and access restrictions. The
operation must not assume a transaction spanning independently owned databases.

Migration runs without exposing an operational service or producing network side
effects. Journaled intent precedes each irreversible boundary; repeated recovery
must either complete the same operation or restore the verified recovery point
while old and new runtimes remain unable to use the affected state.

Activation is an irreversible recovery boundary: the journal durably records the
decision to activate the target before it can serve clients or communicate with
the relay. Once activation may have happened, recovery rolls forward to the
target or remains stopped and fails closed. It never automatically restores an
earlier snapshot or starts an incompatible source runtime. A later rollback may
switch binaries only when compatibility with the current state is established;
it must not silently restore stale state.

Supported version pairs and custody modes are an explicit, evidence-backed
matrix rather than an inference from version ordering. Windows profiles lacking
the DPAPI custody required by ADR 0034 remain unsupported for conversion.

## Serious alternatives

### Restart the old runtime after any failure

This retains the existing simple operational flow. It cannot undo one-way schema
changes and can restart a runtime against incompatible or externally advanced
state, so it does not satisfy the recovery boundary.

### Restore a snapshot after any failed health check

This can recover a pre-migration database shape, but health checks occur after
the candidate starts. The candidate may already have advanced a ratchet or
performed relay operations. An unconditional restore can reuse or lose state and
is therefore unsafe.

### Guard startup with an incompatible installation record

The released
[v0.1.28](https://github.com/nexus-software-laboratories/konclave/blob/e93905851a382a33e5bcb69e68c9f1cf5c5945b4/crates/Konclave.LocalServiceTransport/src/installation.rs),
[v0.1.29](https://github.com/nexus-software-laboratories/konclave/blob/adf99f4865ffa3cf9b12772ab94f1a3cfbce5a22/crates/Konclave.LocalServiceTransport/src/installation.rs),
[v0.1.34](https://github.com/nexus-software-laboratories/konclave/blob/be6b9f9e46d2d6afa795c02051d36a90915cafe5/crates/Konclave.LocalServiceTransport/src/installation.rs)
and v0.1.35 parsers require installation schema 2, and their shared service
reads that record before opening the authorization store. A hosted Windows
characterization of these four released binaries confirmed that schema 2 reaches
the missing-authorization boundary in an isolated fixture while schema 3 is
rejected while reading the record. A later runtime could recognize a new record
format that those versions reject, reducing reliance on supervisor removal after
activation. This is not yet a qualified recovery boundary: it must also address
torn or lost record writes, every supported older runtime, authorization's
existing installation fingerprint, interrupted restoration, and independently
started processes. Rewriting the record also requires reconciling the existing
immutable-installation contract rather than silently changing the fingerprint.
Rejecting a record is not proof that a complete upgrade remains safe across a crash.

### Guard startup with the authorization schema

The same released runtimes reject unknown authorization-store schema versions
before starting profile service. Hosted Windows characterization of those
four binaries used isolated authorization backups with a deliberately mismatched
installation fingerprint: schema 2 reached the fingerprint check and schema 3
was rejected as unsupported. A later runtime could use a new authorization
schema as an admission barrier without rewriting the installation record. This
would require an exact authorization recovery point before changing the schema,
keeping the barrier in place until any profile restoration is complete, and
verifying the new runtime's admission and migration behavior. The released store
configures SQLite and opens a transaction before it checks the schema; journal
recovery and durable publication of the barrier therefore require separate
qualification. The characterization does not establish a safe crash boundary.

### Never support recovery across schema changes

Failing closed avoids unsafe restoration and is appropriate for unqualified
combinations. As the only policy it leaves supported installations without the
journaled recovery required by ADR 0009.

## Consequences

- Interruption before activation can be recovered without relying on an older
  runtime to understand the new schema.
- Interruption after activation may require repair or roll-forward rather than
  automatic rollback. Compatibility and availability are deliberately bounded.
- Coordinated backups require protected storage, sufficient disk space, durable
  writes, exclusive ownership, and platform-specific validation.
- This mechanism does not provide a monotonic anchor against a malicious
  same-account process or make account-bound custody portable.

## Confirmation

Acceptance requires deterministic tests for every journal transition and
interruption boundary; real storage and platform tests for exclusive ownership,
WAL-consistent recovery points, custody and access restrictions; and packaged
tests using populated profiles and explicitly qualified release pairs. Those
tests must check authority, identity, history, pending delivery, exact retries,
unsupported inputs and recovery both before and after the activation boundary.
Preview must be verified not to modify durable state.

## References

- [ADR 0004](adr-0004-daemon-profile-journal.md) explains the separate profile
  databases and why ratchet recovery cannot be treated as an ordinary file copy.
- [ADR 0009](adr-0009-evidence-bound-session-grants.md) requires the installer
  migration engine and forbids ordinary initialization from silently replacing
  authorization authority.
- [ADR 0034](adr-0034-windows-profile-key-custody.md) defines Windows custody
  and the refusal to convert existing profiles automatically.
- [Installer runtime](../../scripts/installation/InstallationRuntime.Functions.ps1)
  owns the current supervision switch and exception-based recovery.
- [Profile persistence](../../apps/Konclave.LocalDaemon/src/persistence.rs)
  owns locked profile opening and application schema transitions.
- [Authorization store](../../crates/Konclave.LocalAuthorizationStore/src/store.rs)
  owns authorization schema validation and migration.
- [Released installation parser](https://github.com/nexus-software-laboratories/konclave/blob/476934e25dcdc59dc7ff59b05bc6e20e142d0131/crates/Konclave.LocalServiceTransport/src/installation.rs)
  rejects installation schema versions it does not recognize.
- [Released shared-service startup](https://github.com/nexus-software-laboratories/konclave/blob/476934e25dcdc59dc7ff59b05bc6e20e142d0131/apps/Konclave.LocalDaemon/src/shared_runtime.rs)
  reads the installation record before opening durable authorization state.
- [Released authorization store](https://github.com/nexus-software-laboratories/konclave/blob/476934e25dcdc59dc7ff59b05bc6e20e142d0131/crates/Konclave.LocalAuthorizationStore/src/store.rs)
  configures SQLite and rejects unrecognized authorization schema versions.
- [Hosted Windows characterization](https://github.com/nexus-software-laboratories/konclave/actions/runs/53202612540)
  exercised installation-record and authorization-schema rejection using the four
  released binaries at revision `af5a3c63918eb21ee92a7ae9ebd1f1b078d601e5`;
  it did not test interrupted writes or activation.
- [Bundled SQLite 3.46.0](https://github.com/rusqlite/rusqlite/blob/v0.32.1/libsqlite3-sys/sqlite3/sqlite3.c)
  implements `winDelete` without honoring `syncDir`; the locked
  `libsqlite3-sys` 0.30.1 supplies this bundled source.
