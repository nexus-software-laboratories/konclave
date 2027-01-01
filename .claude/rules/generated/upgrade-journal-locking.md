---
# AUTO-GENERATED from .github/instructions/upgrade-journal-locking.instructions.md — do not edit
paths:
  - "crates/Konclave.UpgradeJournal/**/*.rs"
---
# Upgrade journal locking

- Close the SQLite connection before releasing journal ownership.
- Explicitly unlock the journal file when ownership ends: duplicated Unix file
  descriptors can otherwise retain the lock after the owner's handle closes.
- Preserve deterministic tests for both cross-process exclusion and reopening while
  a duplicated descriptor remains open; do not mask contention with retries.
