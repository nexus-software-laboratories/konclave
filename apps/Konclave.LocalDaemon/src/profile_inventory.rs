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
