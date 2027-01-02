use std::path::Path;

use anyhow::{Context as _, ensure};

use crate::persistence::ProfileId;

pub(crate) fn list_initialized_profiles(
    root: &Path,
    maximum: usize,
) -> anyhow::Result<Vec<ProfileId>> {
    let mut profiles = Vec::new();
    for entry in std::fs::read_dir(root).context("listing profile entries")? {
        let entry = entry.context("reading profile entry")?;
        let file_type = entry.file_type().context("reading profile entry type")?;
        ensure!(!file_type.is_symlink(), "profile entry cannot be a link");
        if !file_type.is_dir() {
            continue;
        }
        let profile = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("profile name is not Unicode"))
            .and_then(|value| ProfileId::parse(value).context("validating profile name"))?;
        let database = entry.path().join("profile.sqlite");
        let database_type = match std::fs::symlink_metadata(&database) {
            Ok(metadata) => metadata.file_type(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ensure!(
                    uninitialized_profile_directory(&entry.path())?,
                    "profile database is missing with partial state"
                );
                continue;
            }
            Err(error) => return Err(error).context("reading profile database metadata"),
        };
        ensure!(
            database_type.is_file() && !database_type.is_symlink(),
            "profile database is missing or linked"
        );
        ensure!(profiles.len() < maximum, "profile count exceeds its bound");
        profiles.push(profile);
    }
    profiles.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    Ok(profiles)
}

fn uninitialized_profile_directory(directory: &Path) -> anyhow::Result<bool> {
    let mut lock_seen = false;
    for entry in std::fs::read_dir(directory).context("reading uninitialized profile directory")? {
        let entry = entry.context("reading uninitialized profile entry")?;
        let file_type = entry
            .file_type()
            .context("reading uninitialized profile entry type")?;
        if entry.file_name() != "profile.lock"
            || lock_seen
            || !file_type.is_file()
            || file_type.is_symlink()
            || entry
                .metadata()
                .context("reading uninitialized profile lock metadata")?
                .len()
                != 0
        {
            return Ok(false);
        }
        lock_seen = true;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_does_not_open_or_create_profile_state() {
        let root = tempfile::tempdir().unwrap();
        let profiles = root.path().join("profiles");
        assert!(list_initialized_profiles(&profiles, 2).is_err());
        assert!(!profiles.exists());
        std::fs::create_dir(&profiles).unwrap();
        for name in ["second", "first"] {
            let directory = profiles.join(name);
            std::fs::create_dir(&directory).unwrap();
            std::fs::write(directory.join("profile.sqlite"), b"unopened").unwrap();
        }
        let result = list_initialized_profiles(&profiles, 2).unwrap();
        assert_eq!(
            result.iter().map(ProfileId::as_str).collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert!(list_initialized_profiles(&profiles, 1).is_err());
        for name in ["first", "second"] {
            let directory = profiles.join(name);
            assert_eq!(
                std::fs::read(directory.join("profile.sqlite")).unwrap(),
                b"unopened"
            );
            assert!(!directory.join("profile.lock").exists());
        }
    }

    #[test]
    fn inventory_rejects_partial_state_and_skips_empty_profiles() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("profile");
        std::fs::create_dir(&profile).unwrap();
        assert!(
            list_initialized_profiles(root.path(), 0)
                .unwrap()
                .is_empty()
        );
        std::fs::write(profile.join("profile.lock"), b"").unwrap();
        assert!(
            list_initialized_profiles(root.path(), 0)
                .unwrap()
                .is_empty()
        );
        std::fs::write(profile.join("profile.lock"), b"partial").unwrap();
        assert!(list_initialized_profiles(root.path(), 1).is_err());
        assert_eq!(
            std::fs::read(profile.join("profile.lock")).unwrap(),
            b"partial"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_read_guard_excludes_real_profile_owners() {
        use KonclaveSecretStorage::{
            ensure_owner_protected_directory, open_or_create_owner_protected_file,
            open_owner_protected_file_excluding_writers,
        };

        use crate::persistence::LockedProfile;

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("profiles");
        ensure_owner_protected_directory(&root).unwrap();
        let profile = ProfileId::parse("profile").unwrap();
        let directory = root.join(profile.as_str());
        let lock_path = directory.join("profile.lock");
        let database = directory.join("profile.sqlite");
        ensure_owner_protected_directory(&directory).unwrap();
        drop(open_or_create_owner_protected_file(&lock_path).unwrap());
        let locked = LockedProfile::acquire(&root, profile.clone()).unwrap();
        std::fs::write(&database, b"unchanged").unwrap();

        assert!(open_owner_protected_file_excluding_writers(&lock_path).is_err());
        drop(locked);
        let guard = open_owner_protected_file_excluding_writers(&lock_path).unwrap();
        assert!(LockedProfile::acquire(&root, profile.clone()).is_err());
        assert_eq!(std::fs::read(&database).unwrap(), b"unchanged");
        assert_eq!(std::fs::read(&lock_path).unwrap(), b"");
        drop(guard);
        assert!(LockedProfile::acquire(&root, profile).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn windows_read_guard_excludes_separate_authorization_runtime() {
        use std::io::{Read as _, Write as _};
        use std::process::{Child, Command, Stdio};
        use std::sync::mpsc;
        use std::time::Duration;

        use KonclaveDomainCore::Ed25519PublicKey;
        use KonclaveLocalAuthorizationStore::{
            InstallationFingerprint, LocalAuthorizationStore, authorization_store_path,
        };
        use KonclaveLocalServiceTransport::{
            AuthorizationPolicy, HarnessKind, InstalledIssuerRegistration, IssuerKeyId,
            IssuerKeyVersion, IssuerRegistration, LOCAL_SERVICE_INSTALLATION_FILE,
            ProfileAuthorization,
        };
        use KonclaveSecretStorage::{
            create_or_verify_owner_protected_file, ensure_owner_protected_directory,
            open_owner_protected_file_excluding_writers,
        };

        use crate::authorization_runtime::LiveAuthorizationRuntime;

        const PATH_ENV: &str = "KONCLAVE_TEST_AUTH_GUARD_INSTALLATION";
        const MODE_ENV: &str = "KONCLAVE_TEST_AUTH_GUARD_MODE";
        const TEST_NAME: &str =
            "profile_inventory::tests::windows_read_guard_excludes_separate_authorization_runtime";
        let fingerprint = InstallationFingerprint::from_bytes([31; 32]);
        if let Some(path) = std::env::var_os(PATH_ENV) {
            let mode = std::env::var(MODE_ENV).unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let opened = runtime.block_on(LiveAuthorizationRuntime::open(
                std::path::Path::new(&path),
                fingerprint,
            ));
            assert_eq!(opened.is_ok(), mode != "blocked");
            std::io::stderr().write_all(b"R").unwrap();
            let mut release = [0];
            std::io::stdin().read_exact(&mut release).unwrap();
            drop(opened);
            return;
        }

        struct TestChild(Child);

        impl Drop for TestChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        impl TestChild {
            fn start(path: &Path, mode: &str) -> Self {
                let mut child = Self(
                    Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", TEST_NAME, "--nocapture"])
                        .env(PATH_ENV, path)
                        .env(MODE_ENV, mode)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::null())
                        .stderr(Stdio::piped())
                        .spawn()
                        .unwrap(),
                );
                let mut stderr = child.0.stderr.take().unwrap();
                let (sender, receiver) = mpsc::sync_channel(1);
                let reader = std::thread::spawn(move || {
                    let mut ready = [0];
                    let result = stderr.read_exact(&mut ready).map(|()| ready[0]);
                    let _ = sender.send(result);
                });
                assert_eq!(
                    receiver
                        .recv_timeout(Duration::from_secs(30))
                        .unwrap()
                        .unwrap(),
                    b'R'
                );
                reader.join().unwrap();
                child
            }

            fn finish(mut self) {
                self.0.stdin.take().unwrap().write_all(b"x").unwrap();
                assert!(self.0.wait().unwrap().success());
            }
        }

        let root = tempfile::tempdir().unwrap();
        let service = root.path().join("service");
        ensure_owner_protected_directory(&service).unwrap();
        let installation = service.join(LOCAL_SERVICE_INSTALLATION_FILE);
        let issuer = InstalledIssuerRegistration::new(
            IssuerKeyId::from_bytes([32; 16]),
            IssuerKeyVersion::new(1).unwrap(),
            IssuerRegistration::new(
                Ed25519PublicKey::from_bytes([33; 32]),
                HarnessKind::Copilot,
                ProfileAuthorization::All,
            ),
        );
        drop(
            LocalAuthorizationStore::bootstrap(
                &installation,
                fingerprint,
                &AuthorizationPolicy::account_trusted(),
                &[issuer],
                1,
            )
            .unwrap(),
        );
        create_or_verify_owner_protected_file(&installation, b"test-installation").unwrap();
        let database = authorization_store_path(&installation).unwrap();

        let running = TestChild::start(&installation, "available");
        assert!(open_owner_protected_file_excluding_writers(&database).is_err());
        running.finish();

        let guard = open_owner_protected_file_excluding_writers(&database).unwrap();
        TestChild::start(&installation, "blocked").finish();
        drop(guard);
        TestChild::start(&installation, "available").finish();
    }

    #[cfg(unix)]
    #[test]
    fn inventory_rejects_linked_database() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("profile");
        std::fs::create_dir(&profile).unwrap();
        let target = root.path().join("target");
        std::fs::write(&target, b"unopened").unwrap();
        symlink(&target, profile.join("profile.sqlite")).unwrap();
        assert!(list_initialized_profiles(root.path(), 1).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"unopened");
    }
}
