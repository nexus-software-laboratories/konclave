use KonclaveSecretStorage::ensure_owner_protected_directory;
use rusqlite::Connection;

use super::{
    Event, Journal, JournalError, Phase, Recovery, Release, RestoreError, SnapshotError,
    create_database_snapshot, recovery, restore_database_snapshot, transition,
};

const INSTALLATION_FINGERPRINT: [u8; 32] = [3; 32];

fn release(version: &str) -> Release<'_> {
    Release {
        version,
        artifact_sha256: [if version == "0.1.28" { 1 } else { 2 }; 32],
        target: "x86_64-pc-windows-msvc",
    }
}

const PHASES: [Phase; 10] = [
    Phase::Planned,
    Phase::Quiesced,
    Phase::BackedUp,
    Phase::Migrating,
    Phase::Migrated,
    Phase::Activating,
    Phase::Committed,
    Phase::Restoring,
    Phase::Restored,
    Phase::Cancelled,
];
const EVENTS: [Event; 9] = [
    Event::ServiceStopped,
    Event::SnapshotVerified,
    Event::StartMigration,
    Event::MigrationVerified,
    Event::StartActivation,
    Event::ActivationVerified,
    Event::StartRestore,
    Event::RestoreVerified,
    Event::Cancel,
];

#[test]
fn finite_transition_and_recovery_table() {
    let allowed = [
        (Phase::Planned, Event::ServiceStopped, Phase::Quiesced),
        (Phase::Quiesced, Event::SnapshotVerified, Phase::BackedUp),
        (Phase::BackedUp, Event::StartMigration, Phase::Migrating),
        (Phase::Migrating, Event::MigrationVerified, Phase::Migrated),
        (Phase::Migrated, Event::StartActivation, Phase::Activating),
        (
            Phase::Activating,
            Event::ActivationVerified,
            Phase::Committed,
        ),
        (Phase::Migrating, Event::StartRestore, Phase::Restoring),
        (Phase::Migrated, Event::StartRestore, Phase::Restoring),
        (Phase::Restoring, Event::RestoreVerified, Phase::Restored),
        (Phase::Planned, Event::Cancel, Phase::Cancelled),
        (Phase::Quiesced, Event::Cancel, Phase::Cancelled),
        (Phase::BackedUp, Event::Cancel, Phase::Cancelled),
    ];
    let recoveries = [
        Recovery::ResumeSource,
        Recovery::ResumeSource,
        Recovery::ResumeSource,
        Recovery::RestoreSnapshot,
        Recovery::RestoreSnapshot,
        Recovery::ResumeTarget,
        Recovery::ResumeTarget,
        Recovery::RestoreSnapshot,
        Recovery::ResumeSource,
        Recovery::ResumeSource,
    ];
    for (phase, expected_recovery) in PHASES.into_iter().zip(recoveries) {
        assert_eq!(recovery(phase), expected_recovery);
        for event in EVENTS {
            let expected = allowed
                .iter()
                .find(|(candidate_phase, candidate_event, _)| {
                    *candidate_phase == phase && *candidate_event == event
                })
                .map(|(_, _, next)| *next);
            match expected {
                Some(next) => assert_eq!(transition(phase, event).unwrap(), next),
                None => assert!(matches!(
                    transition(phase, event),
                    Err(JournalError::InvalidTransition)
                )),
            }
        }
    }
    assert!(matches!(
        Phase::try_from(0),
        Err(JournalError::InvalidJournal)
    ));
    assert!(matches!(
        Phase::try_from(11),
        Err(JournalError::InvalidJournal)
    ));
}

#[test]
fn committed_phases_survive_reopen_and_activation_forbids_restore() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("journal");
    ensure_owner_protected_directory(&directory).unwrap();
    drop(
        Journal::create(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29"),
        )
        .unwrap(),
    );
    let sequence = [
        (Event::ServiceStopped, Phase::Quiesced),
        (Event::SnapshotVerified, Phase::BackedUp),
        (Event::StartMigration, Phase::Migrating),
        (Event::MigrationVerified, Phase::Migrated),
        (Event::StartActivation, Phase::Activating),
    ];
    for (event, expected) in sequence {
        let mut journal = Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29"),
        )
        .unwrap();
        assert_eq!(journal.advance(event).unwrap(), expected);
    }
    let mut journal = Journal::open(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    assert_eq!(journal.phase().unwrap(), Phase::Activating);
    assert_eq!(recovery(journal.phase().unwrap()), Recovery::ResumeTarget);
    assert!(matches!(
        journal.advance(Event::StartRestore),
        Err(JournalError::InvalidTransition)
    ));
    assert_eq!(journal.phase().unwrap(), Phase::Activating);
}

#[cfg(unix)]
#[test]
fn dropped_journal_releases_lock_even_with_a_duplicated_descriptor() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("journal");
    ensure_owner_protected_directory(&directory).unwrap();
    let journal = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    let duplicate = journal._lock.0.try_clone().unwrap();
    drop(journal);

    let reopened = Journal::open(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    assert_eq!(reopened.phase().unwrap(), Phase::Planned);
    drop(duplicate);
}

#[cfg(unix)]
#[test]
fn owner_protected_journal_accepts_a_symlinked_ancestor() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real");
    ensure_owner_protected_directory(&real).unwrap();
    let directory = real.join("journal");
    ensure_owner_protected_directory(&directory).unwrap();
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    assert!(matches!(
        Journal::create(
            &INSTALLATION_FINGERPRINT,
            &alias,
            release("0.1.28"),
            release("0.1.29")
        ),
        Err(JournalError::StorageUnavailable)
    ));
    let aliased_directory = alias.join("journal");
    let journal = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &aliased_directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    assert_eq!(journal.phase().unwrap(), Phase::Planned);
    drop(journal);
    let journal = Journal::open(
        &INSTALLATION_FINGERPRINT,
        &aliased_directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    assert_eq!(journal.phase().unwrap(), Phase::Planned);
}

#[test]
fn interrupted_restore_remains_retryable_after_reopen() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("journal");
    ensure_owner_protected_directory(&directory).unwrap();
    let mut journal = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    for event in [
        Event::ServiceStopped,
        Event::SnapshotVerified,
        Event::StartMigration,
        Event::StartRestore,
    ] {
        journal.advance(event).unwrap();
    }
    drop(journal);
    let mut journal = Journal::open(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    assert_eq!(journal.phase().unwrap(), Phase::Restoring);
    assert_eq!(
        recovery(journal.phase().unwrap()),
        Recovery::RestoreSnapshot
    );
    assert_eq!(
        journal.advance(Event::RestoreVerified).unwrap(),
        Phase::Restored
    );
}

#[test]
fn snapshot_includes_uncheckpointed_wal_and_preserves_row_ids() {
    let root = tempfile::tempdir().unwrap();
    let source_path = root.path().join("source.sqlite3");
    let mut source = Connection::open(&source_path).unwrap();
    source
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE messages (body TEXT NOT NULL);
             PRAGMA user_version = 7;
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO messages (rowid, body) VALUES (42, 'committed');",
        )
        .unwrap();
    assert!(
        std::fs::metadata(root.path().join("source.sqlite3-wal"))
            .unwrap()
            .len()
            > 32
    );
    let directory = root.path().join("recovery");
    ensure_owner_protected_directory(&directory).unwrap();
    create_database_snapshot(&mut source, &directory).unwrap();

    let path = directory.join("snapshot.sqlite3");
    drop(KonclaveSecretStorage::open_owner_protected_file(&path).unwrap());
    let snapshot = Connection::open(path).unwrap();
    let row: (i64, String) = snapshot
        .query_row("SELECT rowid, body FROM messages", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(row, (42, "committed".to_owned()));
    assert_eq!(
        snapshot
            .pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
            .unwrap(),
        7
    );
    assert_eq!(
        snapshot
            .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
            .unwrap()
            .to_ascii_lowercase(),
        "delete"
    );
}

#[test]
fn snapshot_refuses_uncommitted_source_and_existing_destination() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("recovery");
    ensure_owner_protected_directory(&directory).unwrap();
    let mut source = Connection::open_in_memory().unwrap();
    source.execute_batch("BEGIN IMMEDIATE;").unwrap();
    assert!(matches!(
        create_database_snapshot(&mut source, &directory),
        Err(SnapshotError::SourceTransaction)
    ));
    assert!(!directory.join("snapshot.sqlite3").exists());
    source.execute_batch("ROLLBACK;").unwrap();

    let path = directory.join("snapshot.sqlite3");
    std::fs::write(&path, b"existing").unwrap();
    assert!(matches!(
        create_database_snapshot(&mut source, &directory),
        Err(SnapshotError::DestinationExists)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), b"existing");
    std::fs::remove_file(path).unwrap();
    let sidecar = directory.join("snapshot.sqlite3-wal");
    std::fs::write(&sidecar, b"existing").unwrap();
    assert!(matches!(
        create_database_snapshot(&mut source, &directory),
        Err(SnapshotError::DestinationExists)
    ));
    assert_eq!(std::fs::read(sidecar).unwrap(), b"existing");
    assert!(!directory.join("snapshot.sqlite3").exists());
}

#[test]
fn snapshot_reports_source_lock_contention() {
    let root = tempfile::tempdir().unwrap();
    let source_path = root.path().join("source.sqlite3");
    let mut source = Connection::open(&source_path).unwrap();
    source
        .execute_batch("CREATE TABLE messages (body TEXT);")
        .unwrap();
    source.busy_timeout(std::time::Duration::ZERO).unwrap();
    let writer = Connection::open(&source_path).unwrap();
    writer
        .execute_batch("BEGIN EXCLUSIVE; INSERT INTO messages VALUES ('uncommitted');")
        .unwrap();
    let directory = root.path().join("recovery");
    ensure_owner_protected_directory(&directory).unwrap();
    assert!(matches!(
        create_database_snapshot(&mut source, &directory),
        Err(SnapshotError::Busy)
    ));
    writer.execute_batch("ROLLBACK;").unwrap();
    assert!(matches!(
        create_database_snapshot(&mut source, &directory),
        Err(SnapshotError::DestinationExists)
    ));
}

#[test]
fn snapshot_does_not_replace_output_after_sqlite_failure() {
    let root = tempfile::tempdir().unwrap();
    let source_path = root.path().join("invalid.sqlite3");
    std::fs::write(&source_path, b"not a database").unwrap();
    let mut source = Connection::open(source_path).unwrap();
    let directory = root.path().join("recovery");
    ensure_owner_protected_directory(&directory).unwrap();
    assert!(matches!(
        create_database_snapshot(&mut source, &directory),
        Err(SnapshotError::StorageUnavailable)
    ));
    assert!(directory.join("snapshot.sqlite3").exists());
    assert!(matches!(
        create_database_snapshot(&mut source, &directory),
        Err(SnapshotError::DestinationExists)
    ));
}

#[test]
fn restore_is_repeatable_only_during_journaled_pre_activation_recovery() {
    let root = tempfile::tempdir().unwrap();
    let journal_directory = root.path().join("journal");
    let snapshot_directory = root.path().join("snapshot");
    ensure_owner_protected_directory(&journal_directory).unwrap();
    ensure_owner_protected_directory(&snapshot_directory).unwrap();
    let mut journal = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &journal_directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    let mut destination = Connection::open(root.path().join("profile.sqlite")).unwrap();
    destination
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE messages (body TEXT NOT NULL);
             INSERT INTO messages (rowid, body) VALUES (42, 'original');",
        )
        .unwrap();
    create_database_snapshot(&mut destination, &snapshot_directory).unwrap();
    let mut snapshot = Connection::open(snapshot_directory.join("snapshot.sqlite3")).unwrap();
    assert!(matches!(
        restore_database_snapshot(&mut journal, &mut snapshot, &mut destination),
        Err(RestoreError::InvalidPhase)
    ));

    for event in [
        Event::ServiceStopped,
        Event::SnapshotVerified,
        Event::StartMigration,
    ] {
        journal.advance(event).unwrap();
    }
    destination
        .execute_batch("UPDATE messages SET body = 'migrated';")
        .unwrap();
    journal.advance(Event::StartRestore).unwrap();
    for _ in 0..2 {
        restore_database_snapshot(&mut journal, &mut snapshot, &mut destination).unwrap();
        let row: (i64, String) = destination
            .query_row("SELECT rowid, body FROM messages", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(row, (42, "original".to_owned()));
    }
    journal.advance(Event::RestoreVerified).unwrap();
    assert!(matches!(
        restore_database_snapshot(&mut journal, &mut snapshot, &mut destination),
        Err(RestoreError::InvalidPhase)
    ));
}

#[test]
fn restore_refuses_activation_invalid_snapshots_and_open_transactions() {
    let root = tempfile::tempdir().unwrap();
    let restoring_directory = root.path().join("restoring");
    let activating_directory = root.path().join("activating");
    ensure_owner_protected_directory(&restoring_directory).unwrap();
    ensure_owner_protected_directory(&activating_directory).unwrap();
    let mut restoring = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &restoring_directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    let mut activating = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &activating_directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    for event in [
        Event::ServiceStopped,
        Event::SnapshotVerified,
        Event::StartMigration,
    ] {
        restoring.advance(event).unwrap();
        activating.advance(event).unwrap();
    }
    restoring.advance(Event::StartRestore).unwrap();
    activating.advance(Event::MigrationVerified).unwrap();
    activating.advance(Event::StartActivation).unwrap();
    let mut destination = Connection::open_in_memory().unwrap();
    destination
        .execute_batch("CREATE TABLE state (value INTEGER); INSERT INTO state VALUES (1);")
        .unwrap();
    let mut snapshot = Connection::open_in_memory().unwrap();
    snapshot
        .execute_batch("CREATE TABLE state (value INTEGER); INSERT INTO state VALUES (2);")
        .unwrap();
    assert!(matches!(
        restore_database_snapshot(&mut activating, &mut snapshot, &mut destination),
        Err(RestoreError::InvalidPhase)
    ));
    snapshot.execute_batch("BEGIN;").unwrap();
    assert!(matches!(
        restore_database_snapshot(&mut restoring, &mut snapshot, &mut destination),
        Err(RestoreError::SourceTransaction)
    ));
    snapshot.execute_batch("ROLLBACK;").unwrap();
    destination.execute_batch("BEGIN;").unwrap();
    assert!(matches!(
        restore_database_snapshot(&mut restoring, &mut snapshot, &mut destination),
        Err(RestoreError::DestinationTransaction)
    ));
    destination.execute_batch("ROLLBACK;").unwrap();
    let invalid_path = root.path().join("invalid.sqlite");
    std::fs::write(&invalid_path, b"not a database").unwrap();
    let mut invalid = Connection::open(invalid_path).unwrap();
    assert!(matches!(
        restore_database_snapshot(&mut restoring, &mut invalid, &mut destination),
        Err(RestoreError::InvalidSnapshot)
    ));
    assert_eq!(
        destination
            .query_row("SELECT value FROM state", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn restore_reports_locks_without_overwriting_state() {
    for locked_snapshot in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let journal_directory = root.path().join("journal");
        ensure_owner_protected_directory(&journal_directory).unwrap();
        let mut journal = Journal::create(
            &INSTALLATION_FINGERPRINT,
            &journal_directory,
            release("0.1.28"),
            release("0.1.29"),
        )
        .unwrap();
        for event in [
            Event::ServiceStopped,
            Event::SnapshotVerified,
            Event::StartMigration,
            Event::StartRestore,
        ] {
            journal.advance(event).unwrap();
        }
        let snapshot_path = root.path().join("snapshot.sqlite");
        let destination_path = root.path().join("profile.sqlite");
        let mut snapshot = Connection::open(&snapshot_path).unwrap();
        snapshot
            .execute_batch("CREATE TABLE state (value INTEGER); INSERT INTO state VALUES (2);")
            .unwrap();
        snapshot.busy_timeout(std::time::Duration::ZERO).unwrap();
        let mut destination = Connection::open(&destination_path).unwrap();
        destination
            .execute_batch("CREATE TABLE state (value INTEGER); INSERT INTO state VALUES (1);")
            .unwrap();
        destination.busy_timeout(std::time::Duration::ZERO).unwrap();
        let locked_path = if locked_snapshot {
            &snapshot_path
        } else {
            &destination_path
        };
        let writer = Connection::open(locked_path).unwrap();
        writer.execute_batch("BEGIN EXCLUSIVE;").unwrap();
        assert!(matches!(
            restore_database_snapshot(&mut journal, &mut snapshot, &mut destination),
            Err(RestoreError::Busy)
        ));
        writer.execute_batch("ROLLBACK;").unwrap();
        assert_eq!(
            destination
                .query_row("SELECT value FROM state", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        restore_database_snapshot(&mut journal, &mut snapshot, &mut destination).unwrap();
        assert_eq!(
            destination
                .query_row("SELECT value FROM state", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}

#[test]
fn interrupted_multi_database_restore_can_repeat_before_completion() {
    const DIRECTORY: &str = "KONCLAVE_UPGRADE_RESTORE_TEST_DIRECTORY";
    if let Some(directory) = std::env::var_os(DIRECTORY) {
        let directory = std::path::Path::new(&directory);
        let mut journal = Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory.join("journal"),
            release("0.1.28"),
            release("0.1.29"),
        )
        .unwrap();
        let mut snapshot =
            Connection::open(directory.join("first").join("snapshot.sqlite3")).unwrap();
        let mut destination = Connection::open(directory.join("first.sqlite")).unwrap();
        restore_database_snapshot(&mut journal, &mut snapshot, &mut destination).unwrap();
        std::process::exit(0);
    }

    let root = tempfile::tempdir().unwrap();
    let journal_directory = root.path().join("journal");
    ensure_owner_protected_directory(&journal_directory).unwrap();
    let mut journal = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &journal_directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    for name in ["first", "second"] {
        let snapshot_directory = root.path().join(name);
        ensure_owner_protected_directory(&snapshot_directory).unwrap();
        let mut destination = Connection::open(root.path().join(format!("{name}.sqlite"))).unwrap();
        destination
            .execute_batch("CREATE TABLE state (value INTEGER); INSERT INTO state VALUES (1);")
            .unwrap();
        create_database_snapshot(&mut destination, &snapshot_directory).unwrap();
        destination
            .execute_batch("UPDATE state SET value = 2;")
            .unwrap();
    }
    for event in [
        Event::ServiceStopped,
        Event::SnapshotVerified,
        Event::StartMigration,
        Event::StartRestore,
    ] {
        journal.advance(event).unwrap();
    }
    drop(journal);
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("tests::interrupted_multi_database_restore_can_repeat_before_completion")
        .env(DIRECTORY, root.path())
        .status()
        .unwrap();
    assert!(status.success());

    let mut journal = Journal::open(
        &INSTALLATION_FINGERPRINT,
        &journal_directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    assert_eq!(journal.phase().unwrap(), Phase::Restoring);
    for (name, before) in [("first", 1), ("second", 2)] {
        let mut destination = Connection::open(root.path().join(format!("{name}.sqlite"))).unwrap();
        assert_eq!(
            destination
                .query_row("SELECT value FROM state", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            before
        );
        let mut snapshot =
            Connection::open(root.path().join(name).join("snapshot.sqlite3")).unwrap();
        restore_database_snapshot(&mut journal, &mut snapshot, &mut destination).unwrap();
        assert_eq!(
            destination
                .query_row("SELECT value FROM state", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }
    journal.advance(Event::RestoreVerified).unwrap();
}

#[test]
fn sqlite_persistent_barrier_survives_interrupted_transaction_and_mode_change() {
    const DATABASE: &str = "KONCLAVE_UPGRADE_PERSISTENT_BARRIER_TEST_DATABASE";
    if let Some(path) = std::env::var_os(DATABASE) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode = PERSIST;
                 PRAGMA synchronous = FULL;
                 PRAGMA cache_size = 2;
                 BEGIN IMMEDIATE;
                 UPDATE barrier SET version = 2;
                 UPDATE padding SET value = zeroblob(4095);",
            )
            .unwrap();
        std::process::exit(0);
    }

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("barrier.sqlite");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode = PERSIST;
             PRAGMA synchronous = FULL;
             CREATE TABLE barrier (version INTEGER NOT NULL);
             INSERT INTO barrier VALUES (3);
             CREATE TABLE padding (value BLOB NOT NULL);
             WITH RECURSIVE seq(x) AS (
                 SELECT 1 UNION ALL SELECT x + 1 FROM seq WHERE x < 64
             )
             INSERT INTO padding SELECT zeroblob(4096) FROM seq;",
        )
        .unwrap();
    drop(connection);
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("tests::sqlite_persistent_barrier_survives_interrupted_transaction_and_mode_change")
        .env(DATABASE, &path)
        .status()
        .unwrap();
    assert!(status.success());

    let journal = std::fs::read(root.path().join("barrier.sqlite-journal")).unwrap();
    assert!(journal.starts_with(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]));
    let copied = root.path().join("unrecovered.sqlite");
    std::fs::copy(&path, &copied).unwrap();
    let unrecovered = Connection::open(&copied).unwrap();
    assert_eq!(
        unrecovered
            .query_row("SELECT version FROM barrier", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    drop(unrecovered);
    let reopened = Connection::open(&path).unwrap();
    reopened
        .pragma_update(None, "journal_mode", "DELETE")
        .unwrap();
    assert_eq!(
        reopened
            .query_row("SELECT version FROM barrier", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        3
    );
}

#[test]
fn committed_intent_survives_abrupt_exit() {
    const DIRECTORY: &str = "KONCLAVE_UPGRADE_JOURNAL_TEST_DIRECTORY";
    const SCENARIO: &str = "KONCLAVE_UPGRADE_JOURNAL_TEST_SCENARIO";
    const FORWARD: &[Event] = &[
        Event::ServiceStopped,
        Event::SnapshotVerified,
        Event::StartMigration,
        Event::MigrationVerified,
        Event::StartActivation,
        Event::ActivationVerified,
    ];
    const RESTORE: &[Event] = &[
        Event::ServiceStopped,
        Event::SnapshotVerified,
        Event::StartMigration,
        Event::StartRestore,
        Event::RestoreVerified,
    ];
    const SCENARIOS: &[(Phase, &[Event], usize, Recovery)] = &[
        (Phase::Planned, FORWARD, 0, Recovery::ResumeSource),
        (Phase::Quiesced, FORWARD, 1, Recovery::ResumeSource),
        (Phase::BackedUp, FORWARD, 2, Recovery::ResumeSource),
        (Phase::Migrating, FORWARD, 3, Recovery::RestoreSnapshot),
        (Phase::Migrated, FORWARD, 4, Recovery::RestoreSnapshot),
        (Phase::Activating, FORWARD, 5, Recovery::ResumeTarget),
        (Phase::Committed, FORWARD, 6, Recovery::ResumeTarget),
        (Phase::Restoring, RESTORE, 4, Recovery::RestoreSnapshot),
        (Phase::Restored, RESTORE, 5, Recovery::ResumeSource),
        (
            Phase::Cancelled,
            &[Event::Cancel],
            1,
            Recovery::ResumeSource,
        ),
    ];
    if let Some(directory) = std::env::var_os(DIRECTORY) {
        let scenario: usize = std::env::var(SCENARIO).unwrap().parse().unwrap();
        let (expected, events, steps, _) = SCENARIOS[scenario];
        let mut journal = Journal::create(
            &INSTALLATION_FINGERPRINT,
            std::path::Path::new(&directory),
            release("0.1.28"),
            release("0.1.29"),
        )
        .unwrap();
        assert!(steps <= events.len());
        for &event in events.iter().take(steps) {
            journal.advance(event).unwrap();
        }
        assert_eq!(journal.phase().unwrap(), expected);
        std::process::exit(0);
    }

    for (scenario, &(expected, _, _, expected_recovery)) in SCENARIOS.iter().enumerate() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("journal");
        ensure_owner_protected_directory(&directory).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .arg("--exact")
            .arg("tests::committed_intent_survives_abrupt_exit")
            .env(DIRECTORY, &directory)
            .env(SCENARIO, scenario.to_string());
        assert!(child.status().unwrap().success());
        let journal = Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29"),
        )
        .unwrap();
        assert_eq!(journal.phase().unwrap(), expected);
        assert_eq!(recovery(journal.phase().unwrap()), expected_recovery);
    }
}

#[test]
fn failed_sqlite_write_does_not_report_a_transition() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("journal");
    ensure_owner_protected_directory(&directory).unwrap();
    let mut journal = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    journal
        .connection
        .pragma_update(None, "query_only", "ON")
        .unwrap();
    assert!(matches!(
        journal.advance(Event::ServiceStopped),
        Err(JournalError::StorageUnavailable)
    ));
    drop(journal);
    let journal = Journal::open(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    assert_eq!(journal.phase().unwrap(), Phase::Planned);
}

#[test]
fn journal_lock_excludes_another_process() {
    const DIRECTORY: &str = "KONCLAVE_UPGRADE_JOURNAL_LOCK_TEST_DIRECTORY";
    if let Some(directory) = std::env::var_os(DIRECTORY) {
        assert!(matches!(
            Journal::open(
                &INSTALLATION_FINGERPRINT,
                std::path::Path::new(&directory),
                release("0.1.28"),
                release("0.1.29")
            ),
            Err(JournalError::Locked)
        ));
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("journal");
    ensure_owner_protected_directory(&directory).unwrap();
    let journal = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("tests::journal_lock_excludes_another_process")
        .env(DIRECTORY, &directory)
        .status()
        .unwrap();
    assert!(status.success());
    drop(journal);
    assert!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29")
        )
        .is_ok()
    );
}

#[test]
fn conflicts_locks_and_invalid_storage_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("journal");
    ensure_owner_protected_directory(&directory).unwrap();
    assert!(matches!(
        Journal::create(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release(""),
            release("0.1.29")
        ),
        Err(JournalError::InvalidJournal)
    ));
    assert!(matches!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29")
        ),
        Err(JournalError::InvalidJournal)
    ));
    assert!(!directory.join("upgrade.sqlite3").exists());
    let journal = Journal::create(
        &INSTALLATION_FINGERPRINT,
        &directory,
        release("0.1.28"),
        release("0.1.29"),
    )
    .unwrap();
    assert!(matches!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29")
        ),
        Err(JournalError::Locked)
    ));
    drop(journal);
    assert!(matches!(
        Journal::open(&[4; 32], &directory, release("0.1.28"), release("0.1.29")),
        Err(JournalError::OperationConflict)
    ));
    assert_eq!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29")
        )
        .unwrap()
        .phase()
        .unwrap(),
        Phase::Planned
    );
    assert!(matches!(
        Journal::create(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29")
        ),
        Err(JournalError::OperationConflict)
    ));
    assert!(matches!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.30")
        ),
        Err(JournalError::OperationConflict)
    ));
    let different_artifact = Release {
        artifact_sha256: [9; 32],
        ..release("0.1.29")
    };
    assert!(matches!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            different_artifact
        ),
        Err(JournalError::OperationConflict)
    ));
    let different_platform = Release {
        target: "x86_64-unknown-linux-gnu",
        ..release("0.1.29")
    };
    assert!(matches!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            different_platform
        ),
        Err(JournalError::InvalidJournal)
    ));
    let sidecar = directory.join("upgrade.sqlite3-wal");
    std::fs::write(&sidecar, b"unexpected").unwrap();
    assert!(matches!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29")
        ),
        Err(JournalError::InvalidJournal)
    ));
    std::fs::remove_file(sidecar).unwrap();
    let connection = Connection::open(directory.join("upgrade.sqlite3")).unwrap();
    connection.pragma_update(None, "user_version", 1).unwrap();
    drop(connection);
    assert!(matches!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29")
        ),
        Err(JournalError::InvalidJournal)
    ));
    let connection = Connection::open(directory.join("upgrade.sqlite3")).unwrap();
    connection.pragma_update(None, "user_version", 99).unwrap();
    drop(connection);
    assert!(matches!(
        Journal::open(
            &INSTALLATION_FINGERPRINT,
            &directory,
            release("0.1.28"),
            release("0.1.29")
        ),
        Err(JournalError::InvalidJournal)
    ));
    assert!(matches!(
        Journal::create(
            &INSTALLATION_FINGERPRINT,
            &root.path().join("missing"),
            release("0.1.28"),
            release("0.1.29")
        ),
        Err(JournalError::StorageUnavailable)
    ));
}
