//! Persisted decisions for an offline installation upgrade.
//!
//! SQLite's durability depends on its VFS and the underlying filesystem.
//! Process-interruption tests do not establish power-loss durability; callers
//! must qualify that boundary before relying on it for activation.

#![allow(
    non_snake_case,
    reason = "Workspace package names use the Konclave prefix."
)]

use std::fs::File;
use std::path::Path;

use KonclaveSecretStorage::{open_or_create_owner_protected_file, open_owner_protected_file};
use fs4::{FileExt, TryLockError};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use thiserror::Error;

mod snapshot;
pub use snapshot::{
    RestoreError, SnapshotError, create_database_snapshot, restore_database_snapshot,
};

/// A persisted upgrade boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    /// No state has been changed.
    Planned = 1,
    /// The source service has stopped.
    Quiesced = 2,
    /// A recovery point has been verified.
    BackedUp = 3,
    /// Migration may have changed state.
    Migrating = 4,
    /// Offline migration has been verified.
    Migrated = 5,
    /// The target may have become operational.
    Activating = 6,
    /// The target has been verified.
    Committed = 7,
    /// A pre-activation recovery point is being restored.
    Restoring = 8,
    /// The recovery point has been restored.
    Restored = 9,
    /// The operation ended before migration began.
    Cancelled = 10,
}

impl TryFrom<i64> for Phase {
    type Error = JournalError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Planned),
            2 => Ok(Self::Quiesced),
            3 => Ok(Self::BackedUp),
            4 => Ok(Self::Migrating),
            5 => Ok(Self::Migrated),
            6 => Ok(Self::Activating),
            7 => Ok(Self::Committed),
            8 => Ok(Self::Restoring),
            9 => Ok(Self::Restored),
            10 => Ok(Self::Cancelled),
            _ => Err(JournalError::InvalidJournal),
        }
    }
}

/// An event whose prerequisites have already been established by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Source supervision is stopped.
    ServiceStopped,
    /// The coordinated recovery point is verified.
    SnapshotVerified,
    /// Offline migration is about to begin.
    StartMigration,
    /// Offline migration is verified.
    MigrationVerified,
    /// Target activation is about to begin.
    StartActivation,
    /// Target activation is verified.
    ActivationVerified,
    /// Restoration is about to begin.
    StartRestore,
    /// Restoration is verified.
    RestoreVerified,
    /// Cancel before migration.
    Cancel,
}

/// The permitted recovery direction for a persisted phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    /// Resume the source without restoring migrated state.
    ResumeSource,
    /// Restore the verified pre-activation recovery point.
    RestoreSnapshot,
    /// Resume the target or remain stopped.
    ResumeTarget,
}

/// Returns the recovery direction for a persisted phase.
#[must_use]
pub const fn recovery(phase: Phase) -> Recovery {
    match phase {
        Phase::Planned | Phase::Quiesced | Phase::BackedUp | Phase::Restored | Phase::Cancelled => {
            Recovery::ResumeSource
        }
        Phase::Migrating | Phase::Migrated | Phase::Restoring => Recovery::RestoreSnapshot,
        Phase::Activating | Phase::Committed => Recovery::ResumeTarget,
    }
}

/// Resolves one legal transition without touching storage.
///
/// # Errors
///
/// Returns [`JournalError::InvalidTransition`] when the event is not valid for the phase.
pub const fn transition(phase: Phase, event: Event) -> Result<Phase, JournalError> {
    match (phase, event) {
        (Phase::Planned, Event::ServiceStopped) => Ok(Phase::Quiesced),
        (Phase::Quiesced, Event::SnapshotVerified) => Ok(Phase::BackedUp),
        (Phase::BackedUp, Event::StartMigration) => Ok(Phase::Migrating),
        (Phase::Migrating, Event::MigrationVerified) => Ok(Phase::Migrated),
        (Phase::Migrated, Event::StartActivation) => Ok(Phase::Activating),
        (Phase::Activating, Event::ActivationVerified) => Ok(Phase::Committed),
        (Phase::Migrating | Phase::Migrated, Event::StartRestore) => Ok(Phase::Restoring),
        (Phase::Restoring, Event::RestoreVerified) => Ok(Phase::Restored),
        (Phase::Planned | Phase::Quiesced | Phase::BackedUp, Event::Cancel) => Ok(Phase::Cancelled),
        _ => Err(JournalError::InvalidTransition),
    }
}

/// A finite journal failure.
#[derive(Debug, Error)]
pub enum JournalError {
    /// The requested transition is not permitted.
    #[error("upgrade.invalid_transition")]
    InvalidTransition,
    /// The operation metadata or stored journal is invalid.
    #[error("upgrade.invalid_journal")]
    InvalidJournal,
    /// A different operation already owns this journal.
    #[error("upgrade.operation_conflict")]
    OperationConflict,
    /// Another process owns the journal lock.
    #[error("upgrade.locked")]
    Locked,
    /// Owner-protected storage or SQLite is unavailable.
    #[error("upgrade.storage_unavailable")]
    StorageUnavailable,
}

/// One verified release artifact participating in the operation.
///
/// The caller verifies the artifact and supplies its recorded digest and target;
/// constructing this value does not authenticate a publisher.
#[derive(Clone, Copy)]
pub struct Release<'a> {
    /// Canonical three-part release version.
    pub version: &'a str,
    /// SHA-256 digest of the platform-specific release artifact.
    pub artifact_sha256: [u8; 32],
    /// Platform target from the verified release record.
    pub target: &'a str,
}

/// An exclusively locked, owner-protected journal for one upgrade operation.
///
/// The caller must separately quiesce the service, own every affected profile,
/// and establish and verify recovery points before recording the corresponding
/// events. This type does not itself migrate or restore a profile, or establish
/// that the operating system and filesystem honor the required sync semantics.
pub struct Journal {
    connection: Connection,
    _lock: JournalLock,
}

struct JournalLock(File);

impl Drop for JournalLock {
    fn drop(&mut self) {
        // Duplicated descriptors can otherwise outlive the journal's file handle.
        let _ = FileExt::unlock(&self.0);
    }
}

impl Journal {
    /// Creates a journal for a new operation.
    ///
    /// `directory` must already be an owner-protected directory. The operation
    /// versions must differ and the platform targets must match. The caller
    /// supplies the fingerprint of the verified installation. An existing
    /// journal is never replaced.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid metadata, an existing conflicting operation,
    /// lock contention, unsafe storage, or a SQLite failure.
    pub fn create(
        installation_fingerprint: &[u8; 32],
        directory: &Path,
        source: Release<'_>,
        target: Release<'_>,
    ) -> Result<Self, JournalError> {
        Self::open_inner(installation_fingerprint, directory, source, target, true)
    }

    /// Opens an existing journal for the exact operation.
    ///
    /// The installation fingerprint and releases must match the original
    /// operation. This does not create a replacement if the journal is missing
    /// or incomplete.
    ///
    /// # Errors
    ///
    /// Returns an error for missing or invalid storage, lock contention, or
    /// operation metadata that does not match the stored journal.
    pub fn open(
        installation_fingerprint: &[u8; 32],
        directory: &Path,
        source: Release<'_>,
        target: Release<'_>,
    ) -> Result<Self, JournalError> {
        Self::open_inner(installation_fingerprint, directory, source, target, false)
    }

    fn open_inner(
        installation_fingerprint: &[u8; 32],
        directory: &Path,
        source: Release<'_>,
        target: Release<'_>,
        create: bool,
    ) -> Result<Self, JournalError> {
        if !valid_version(source.version)
            || !valid_version(target.version)
            || source.version == target.version
            || !valid_target(source.target)
            || source.target != target.target
        {
            return Err(JournalError::InvalidJournal);
        }
        let lock = open_or_create_owner_protected_file(&directory.join("upgrade.lock"))
            .map_err(|_| JournalError::StorageUnavailable)?;
        match FileExt::try_lock(&lock) {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(JournalError::Locked),
            Err(TryLockError::Error(_)) => return Err(JournalError::StorageUnavailable),
        }
        let lock = JournalLock(lock);
        let path = directory.join("upgrade.sqlite3");
        let guard = if create {
            match std::fs::symlink_metadata(&path) {
                Ok(_) => return Err(JournalError::OperationConflict),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(JournalError::StorageUnavailable),
            }
            open_or_create_owner_protected_file(&path)
                .map_err(|_| JournalError::StorageUnavailable)?
        } else {
            open_owner_protected_file(&path).map_err(|_| JournalError::InvalidJournal)?
        };
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            match std::fs::symlink_metadata(sidecar) {
                Ok(_) => return Err(JournalError::InvalidJournal),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(JournalError::StorageUnavailable),
            }
        }
        #[cfg(unix)]
        let sqlite_path = std::fs::canonicalize(directory)
            .map_err(|_| JournalError::StorageUnavailable)?
            .join("upgrade.sqlite3");
        #[cfg(not(unix))]
        let sqlite_path = path.clone();
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut connection = Connection::open_with_flags(&sqlite_path, flags)
            .map_err(|_| JournalError::StorageUnavailable)?;
        drop(guard);
        for (setting, enabled) in [
            (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
            (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        ] {
            if connection
                .set_db_config(setting, enabled)
                .map_err(|_| JournalError::StorageUnavailable)?
                != enabled
            {
                return Err(JournalError::StorageUnavailable);
            }
        }
        connection
            .pragma_update(None, "journal_mode", "DELETE")
            .map_err(|_| JournalError::StorageUnavailable)?;
        connection
            .pragma_update(None, "synchronous", "EXTRA")
            .map_err(|_| JournalError::StorageUnavailable)?;
        let mode: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(|_| JournalError::StorageUnavailable)?;
        let synchronous: i64 = connection
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .map_err(|_| JournalError::StorageUnavailable)?;
        if !mode.eq_ignore_ascii_case("delete") || synchronous != 3 {
            return Err(JournalError::StorageUnavailable);
        }
        let version: u32 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|_| JournalError::InvalidJournal)?;
        if version == 0 && create {
            let count: i64 = connection
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'",
                    [],
                    |row| row.get(0),
                )
                .map_err(|_| JournalError::InvalidJournal)?;
            if count != 0 {
                return Err(JournalError::InvalidJournal);
            }
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| JournalError::StorageUnavailable)?;
            transaction
                .execute_batch(
                    "CREATE TABLE upgrade_journal (
                        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                        installation_fingerprint BLOB NOT NULL CHECK (length(installation_fingerprint) = 32),
                        source_version TEXT NOT NULL CHECK (length(source_version) BETWEEN 1 AND 64),
                        source_digest BLOB NOT NULL CHECK (length(source_digest) = 32),
                        target_version TEXT NOT NULL CHECK (length(target_version) BETWEEN 1 AND 64),
                        target_digest BLOB NOT NULL CHECK (length(target_digest) = 32),
                        platform TEXT NOT NULL CHECK (length(platform) BETWEEN 1 AND 128),
                        phase INTEGER NOT NULL CHECK (phase BETWEEN 1 AND 10)
                    );
                    PRAGMA user_version = 2;",
                )
                .map_err(|_| JournalError::StorageUnavailable)?;
            transaction
                .execute(
                    "INSERT INTO upgrade_journal VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        installation_fingerprint.as_slice(),
                        source.version,
                        source.artifact_sha256.as_slice(),
                        target.version,
                        target.artifact_sha256.as_slice(),
                        target.target,
                        Phase::Planned as i64
                    ],
                )
                .map_err(|_| JournalError::StorageUnavailable)?;
            transaction
                .commit()
                .map_err(|_| JournalError::StorageUnavailable)?;
        } else if version != 2 {
            return Err(JournalError::InvalidJournal);
        }
        drop(open_owner_protected_file(&path).map_err(|_| JournalError::StorageUnavailable)?);
        let record: Option<(i64, bool)> = connection
            .query_row(
                "SELECT phase, installation_fingerprint = ?1
                    AND source_version = ?2 AND source_digest = ?3
                    AND target_version = ?4 AND target_digest = ?5 AND platform = ?6
                 FROM upgrade_journal WHERE singleton = 1",
                params![
                    installation_fingerprint.as_slice(),
                    source.version,
                    source.artifact_sha256.as_slice(),
                    target.version,
                    target.artifact_sha256.as_slice(),
                    target.target
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| JournalError::InvalidJournal)?;
        let (phase, matches) = record.ok_or(JournalError::InvalidJournal)?;
        if !matches {
            return Err(JournalError::OperationConflict);
        }
        Phase::try_from(phase)?;
        Ok(Self {
            connection,
            _lock: lock,
        })
    }

    /// Reads the last committed phase.
    ///
    /// # Errors
    ///
    /// Returns an error if the record is missing, invalid, or unreadable.
    pub fn phase(&self) -> Result<Phase, JournalError> {
        let value: i64 = self
            .connection
            .query_row(
                "SELECT phase FROM upgrade_journal WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| JournalError::InvalidJournal)?;
        Phase::try_from(value)
    }

    /// Commits one transition. Intent events must be committed before their side
    /// effects; completion events must be recorded only after their prerequisites
    /// have been verified.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid transition or a failed commit. After a
    /// storage failure, drop and reopen the journal before deciding recovery;
    /// the failed commit may nevertheless have reached storage.
    pub fn advance(&mut self, event: Event) -> Result<Phase, JournalError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| JournalError::StorageUnavailable)?;
        let value: i64 = transaction
            .query_row(
                "SELECT phase FROM upgrade_journal WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| JournalError::InvalidJournal)?;
        let next = transition(Phase::try_from(value)?, event)?;
        let changed = transaction
            .execute(
                "UPDATE upgrade_journal SET phase = ?1 WHERE singleton = 1 AND phase = ?2",
                params![next as i64, value],
            )
            .map_err(|_| JournalError::StorageUnavailable)?;
        if changed != 1 {
            return Err(JournalError::InvalidJournal);
        }
        transaction
            .commit()
            .map_err(|_| JournalError::StorageUnavailable)?;
        Ok(next)
    }
}

fn valid_version(value: &str) -> bool {
    let mut parts = value.split('.');
    value.len() <= 64
        && (0..3).all(|_| {
            parts
                .next()
                .is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
        && parts.next().is_none()
}

fn valid_target(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests;
