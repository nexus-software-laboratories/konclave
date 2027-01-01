use std::path::Path;

use KonclaveSecretStorage::{open_or_create_owner_protected_file, open_owner_protected_file};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode, OpenFlags};
use thiserror::Error;

use crate::{Journal, Phase};

/// A finite database snapshot failure.
#[derive(Debug, Error)]
pub enum SnapshotError {
    /// The source connection has an open transaction.
    #[error("upgrade.snapshot_source_transaction")]
    SourceTransaction,
    /// The destination or one of its SQLite sidecars already exists.
    #[error("upgrade.snapshot_destination_exists")]
    DestinationExists,
    /// SQLite could not acquire the required database locks.
    #[error("upgrade.snapshot_busy")]
    Busy,
    /// The snapshot did not pass SQLite's structural integrity check.
    #[error("upgrade.snapshot_invalid")]
    InvalidSnapshot,
    /// Owner-protected storage or SQLite is unavailable.
    #[error("upgrade.snapshot_storage_unavailable")]
    StorageUnavailable,
}

/// A finite database restore failure.
#[derive(Debug, Error)]
pub enum RestoreError {
    /// The journal does not authorize pre-activation restoration.
    #[error("upgrade.restore_not_allowed")]
    InvalidPhase,
    /// The journal could not be read.
    #[error("upgrade.restore_journal_unavailable")]
    JournalUnavailable,
    /// The snapshot connection has an open transaction.
    #[error("upgrade.restore_source_transaction")]
    SourceTransaction,
    /// The destination connection has an open transaction.
    #[error("upgrade.restore_destination_transaction")]
    DestinationTransaction,
    /// The snapshot did not pass SQLite's structural integrity check.
    #[error("upgrade.restore_invalid_snapshot")]
    InvalidSnapshot,
    /// SQLite could not acquire the required database locks.
    #[error("upgrade.restore_busy")]
    Busy,
    /// SQLite is unavailable or the restored database failed verification.
    #[error("upgrade.restore_storage_unavailable")]
    StorageUnavailable,
}

enum DatabaseCopyError {
    Busy,
    StorageUnavailable,
}

enum IntegrityError {
    Busy,
    Invalid,
    StorageUnavailable,
}

impl From<IntegrityError> for SnapshotError {
    fn from(error: IntegrityError) -> Self {
        match error {
            IntegrityError::Busy => Self::Busy,
            IntegrityError::Invalid => Self::InvalidSnapshot,
            IntegrityError::StorageUnavailable => Self::StorageUnavailable,
        }
    }
}

impl From<IntegrityError> for RestoreError {
    fn from(error: IntegrityError) -> Self {
        match error {
            IntegrityError::Busy => Self::Busy,
            IntegrityError::Invalid => Self::InvalidSnapshot,
            IntegrityError::StorageUnavailable => Self::StorageUnavailable,
        }
    }
}

impl From<DatabaseCopyError> for SnapshotError {
    fn from(error: DatabaseCopyError) -> Self {
        match error {
            DatabaseCopyError::Busy => Self::Busy,
            DatabaseCopyError::StorageUnavailable => Self::StorageUnavailable,
        }
    }
}

impl From<DatabaseCopyError> for RestoreError {
    fn from(error: DatabaseCopyError) -> Self {
        match error {
            DatabaseCopyError::Busy => Self::Busy,
            DatabaseCopyError::StorageUnavailable => Self::StorageUnavailable,
        }
    }
}

fn copy_database(
    source: &Connection,
    destination: &mut Connection,
) -> Result<(), DatabaseCopyError> {
    let copy_error = |error: rusqlite::Error| match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => DatabaseCopyError::Busy,
        _ => DatabaseCopyError::StorageUnavailable,
    };
    let backup = Backup::new(source, destination).map_err(copy_error)?;
    loop {
        match backup.step(-1).map_err(copy_error)? {
            StepResult::Done => return Ok(()),
            StepResult::More => {}
            StepResult::Busy | StepResult::Locked => return Err(DatabaseCopyError::Busy),
            _ => return Err(DatabaseCopyError::StorageUnavailable),
        }
    }
}

fn check_integrity(connection: &Connection) -> Result<(), IntegrityError> {
    let result = connection
        .pragma_query_value(None, "integrity_check", |row| row.get::<_, String>(0))
        .map_err(|error| match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => IntegrityError::Busy,
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => IntegrityError::Invalid,
            _ => IntegrityError::StorageUnavailable,
        })?;
    if result == "ok" {
        Ok(())
    } else {
        Err(IntegrityError::Invalid)
    }
}

/// Copies one SQLite database into an owner-protected recovery-point directory.
///
/// The caller owns the source connection, must quiesce its writers and retain all
/// relevant profile and installation locks for the complete multi-database
/// operation. The exclusive borrow prevents outstanding statements on this
/// connection. The source must have been opened without migrating or replacing
/// state. This copies committed WAL contents, preserves SQLite row identities,
/// and checks the output's structural integrity; it does not authenticate the
/// source, coordinate other databases, or establish power-loss durability. Callers
/// must qualify the filesystem and directory-persistence boundary separately.
///
/// The directory must already be owner-protected and exclusively controlled by
/// the caller. The output is `snapshot.sqlite3`; an existing output or sidecar is
/// never replaced. A failure can leave an incomplete output that must not be used.
///
/// # Errors
///
/// Returns [`SnapshotError`] for an active source transaction, existing output,
/// lock contention, invalid output, or a storage failure.
pub fn create_database_snapshot(
    source: &mut Connection,
    directory: &Path,
) -> Result<(), SnapshotError> {
    if !source.is_autocommit() {
        return Err(SnapshotError::SourceTransaction);
    }

    for name in [
        "snapshot.sqlite3",
        "snapshot.sqlite3-journal",
        "snapshot.sqlite3-wal",
        "snapshot.sqlite3-shm",
    ] {
        match std::fs::symlink_metadata(directory.join(name)) {
            Ok(_) => return Err(SnapshotError::DestinationExists),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(SnapshotError::StorageUnavailable),
        }
    }
    let path = directory.join("snapshot.sqlite3");
    let file = open_or_create_owner_protected_file(&path)
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    #[cfg(unix)]
    let sqlite_path = std::fs::canonicalize(directory)
        .map_err(|_| SnapshotError::StorageUnavailable)?
        .join("snapshot.sqlite3");
    #[cfg(not(unix))]
    let sqlite_path = path.clone();
    let mut destination = Connection::open_with_flags(
        sqlite_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| SnapshotError::StorageUnavailable)?;
    for (setting, enabled) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
    ] {
        if destination
            .set_db_config(setting, enabled)
            .map_err(|_| SnapshotError::StorageUnavailable)?
            != enabled
        {
            return Err(SnapshotError::StorageUnavailable);
        }
    }
    destination
        .pragma_update(None, "synchronous", "EXTRA")
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    let synchronous: i64 = destination
        .pragma_query_value(None, "synchronous", |row| row.get(0))
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    if synchronous != 3 {
        return Err(SnapshotError::StorageUnavailable);
    }
    copy_database(source, &mut destination)?;
    destination
        .pragma_update(None, "journal_mode", "DELETE")
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    let mode: String = destination
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(SnapshotError::StorageUnavailable);
    }
    check_integrity(&destination)?;
    destination
        .close()
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    drop(open_owner_protected_file(&path).map_err(|_| SnapshotError::StorageUnavailable)?);
    file.sync_all()
        .map_err(|_| SnapshotError::StorageUnavailable)
}

/// Restores one verified SQLite snapshot while the journal is restoring.
///
/// The caller must authenticate and bind the snapshot to this operation, open
/// both databases without creating or migrating them, exclude all other users
/// of the affected state, and retain the relevant profile and installation
/// locks throughout coordinated restoration. Restore profiles before the
/// authorization admission barrier. A successful copy is repeatable, but does
/// not coordinate other databases, verify application semantics, or establish
/// filesystem or power-loss durability. Callers must establish those boundaries
/// before resuming the source.
///
/// # Errors
///
/// Returns [`RestoreError`] if the journal does not authorize restoration,
/// either connection has an active transaction, the snapshot is invalid,
/// SQLite is locked, or storage fails.
pub fn restore_database_snapshot(
    journal: &mut Journal,
    snapshot: &mut Connection,
    destination: &mut Connection,
) -> Result<(), RestoreError> {
    if journal
        .phase()
        .map_err(|_| RestoreError::JournalUnavailable)?
        != Phase::Restoring
    {
        return Err(RestoreError::InvalidPhase);
    }
    if !snapshot.is_autocommit() {
        return Err(RestoreError::SourceTransaction);
    }
    if !destination.is_autocommit() {
        return Err(RestoreError::DestinationTransaction);
    }
    check_integrity(snapshot)?;
    copy_database(snapshot, destination)?;
    check_integrity(destination).map_err(|error| match error {
        IntegrityError::Busy => RestoreError::Busy,
        IntegrityError::Invalid | IntegrityError::StorageUnavailable => {
            RestoreError::StorageUnavailable
        }
    })?;
    Ok(())
}
