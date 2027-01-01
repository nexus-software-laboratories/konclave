use std::path::Path;

use KonclaveSecretStorage::{open_or_create_owner_protected_file, open_owner_protected_file};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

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
    {
        let backup =
            Backup::new(source, &mut destination).map_err(|_| SnapshotError::StorageUnavailable)?;
        loop {
            match backup
                .step(-1)
                .map_err(|_| SnapshotError::StorageUnavailable)?
            {
                StepResult::Done => break,
                StepResult::More => {}
                StepResult::Busy | StepResult::Locked => return Err(SnapshotError::Busy),
                _ => return Err(SnapshotError::StorageUnavailable),
            }
        }
    }
    destination
        .pragma_update(None, "journal_mode", "DELETE")
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    let mode: String = destination
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(SnapshotError::StorageUnavailable);
    }
    let integrity: String = destination
        .pragma_query_value(None, "integrity_check", |row| row.get(0))
        .map_err(|_| SnapshotError::InvalidSnapshot)?;
    if integrity != "ok" {
        return Err(SnapshotError::InvalidSnapshot);
    }
    destination
        .close()
        .map_err(|_| SnapshotError::StorageUnavailable)?;
    drop(open_owner_protected_file(&path).map_err(|_| SnapshotError::StorageUnavailable)?);
    file.sync_all()
        .map_err(|_| SnapshotError::StorageUnavailable)
}
