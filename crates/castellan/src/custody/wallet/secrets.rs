use std::path::Path;
use std::{fs, io};

use personae::{IdentityError, SealedRecordStorage, StartupUnlockMode};

use sporran::device_settings_store;

use super::at_rest::{no_sealed_store, refuse_raw};
use super::devices::{load_local_device_identity, local_device_identity_locked_at_startup};
use super::root::{self, Access};
use sporran::wallet_store::identity_seed_path;

pub(super) fn io_backend_error(err: IdentityError) -> io::Error {
    io::Error::other(err.to_string())
}

pub(super) fn wallet_startup_unlock_mode(data_root: &Path) -> StartupUnlockMode {
    device_settings_store::load_device_settings(data_root)
        .ok()
        .flatten()
        .map(|settings| settings.startup_unlock_mode)
        .unwrap_or_default()
}

pub(super) fn wallet_startup_policy_locked(data_root: &Path) -> bool {
    !root::session_active(data_root)
        && matches!(
            wallet_startup_unlock_mode(data_root),
            StartupUnlockMode::Prompt | StartupUnlockMode::Locked
        )
}

pub(super) fn looks_like_sealed_record(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    object.contains_key("version")
        && object.contains_key("nonce")
        && object.contains_key("ciphertext")
}

pub(super) fn wallet_local_secret_store(
    data_root: &Path,
) -> io::Result<Option<SealedRecordStorage>> {
    Ok(root::local_root(data_root, Access::Create)?
        .map(|key| SealedRecordStorage::open_with_key(data_root, *key)))
}

pub(super) fn wallet_local_secret_store_read_only(
    data_root: &Path,
) -> io::Result<Option<SealedRecordStorage>> {
    Ok(root::local_root(data_root, Access::Existing)?
        .map(|key| SealedRecordStorage::open_with_key(data_root, *key)))
}

fn wallet_secret_record_root_key(seed: [u8; 32]) -> [u8; 32] {
    blake3::derive_key(
        "mere.pandect.wallet_store.secret_records.v1",
        seed.as_slice(),
    )
}

pub(super) fn wallet_secret_store_from_seed(
    data_root: &Path,
    seed: [u8; 32],
) -> SealedRecordStorage {
    SealedRecordStorage::open_with_key(data_root, wallet_secret_record_root_key(seed))
}

pub(super) fn wallet_secret_store(data_root: &Path) -> io::Result<Option<SealedRecordStorage>> {
    Ok(load_identity_seed(data_root)?.map(|seed| wallet_secret_store_from_seed(data_root, seed)))
}

pub(super) fn wallet_persona_secret_store(
    data_root: &Path,
) -> io::Result<Option<SealedRecordStorage>> {
    if let Some(store) = wallet_secret_store(data_root)? {
        return Ok(Some(store));
    }
    if load_local_device_identity(data_root)?.is_some() {
        return wallet_local_secret_store(data_root);
    }
    Ok(None)
}

pub fn load_identity_seed(data_root: &Path) -> io::Result<Option<[u8; 32]>> {
    let path = identity_seed_path(data_root);
    if !path.is_file() {
        return Ok(None);
    }
    refuse_raw(&path)?;
    let Some(store) = wallet_local_secret_store(data_root)? else {
        return Ok(None);
    };
    store
        .load_record::<[u8; 32]>(relative_to(data_root, &path))
        .map_err(io_backend_error)
}

pub fn load_identity_seed_read_only(data_root: &Path) -> io::Result<Option<[u8; 32]>> {
    let path = identity_seed_path(data_root);
    if !path.is_file() {
        return Ok(None);
    }
    refuse_raw(&path)?;
    let Some(store) = wallet_local_secret_store_read_only(data_root)? else {
        return Ok(None);
    };
    store
        .load_record::<[u8; 32]>(relative_to(data_root, &path))
        .map_err(io_backend_error)
}

fn relative_to<'a>(data_root: &Path, path: &'a Path) -> &'a Path {
    path.strip_prefix(data_root)
        .expect("wallet path under data root")
}

pub fn identity_seed_locked_at_startup(data_root: &Path) -> bool {
    let path = identity_seed_path(data_root);
    path.is_file()
        && looks_like_sealed_record(&path)
        && load_identity_seed(data_root).ok().flatten().is_none()
}

pub fn wallet_local_secrets_locked(data_root: &Path) -> bool {
    identity_seed_locked_at_startup(data_root) || local_device_identity_locked_at_startup(data_root)
}

pub fn unlock_wallet_with_auto_os(data_root: &Path) -> io::Result<bool> {
    let Some(key) = root::auto_root(data_root, Access::Create)? else {
        return Ok(false);
    };
    root::set_session(data_root, key);
    let unlocked = load_identity_seed(data_root)?.is_some()
        || load_local_device_identity(data_root)?.is_some();
    if !unlocked {
        root::clear_session(data_root);
    }
    Ok(unlocked)
}

pub fn relock_wallet_after_manual_unlock(data_root: &Path) {
    root::clear_session(data_root);
}

pub fn save_identity_seed(data_root: &Path, seed: [u8; 32]) -> io::Result<()> {
    let path = identity_seed_path(data_root);
    let store =
        wallet_local_secret_store(data_root)?.ok_or_else(|| no_sealed_store("identity seed"))?;
    store
        .save_record(relative_to(data_root, &path), &seed)
        .map_err(io_backend_error)
}

#[cfg(test)]
mod tests {
    use super::super::store_test_support::*;
    use super::super::*;
    use super::*;
    use sporran::device_settings_store::{DeviceSettings, save_device_settings};
    use sporran::wallet_store::save_bytes_atomic;

    #[test]
    fn identity_seed_round_trips() {
        let root = temp_data_root("seed");
        let seed = [0x55; 32];
        save_identity_seed(&root, seed).unwrap();
        assert_eq!(load_identity_seed(&root).unwrap(), Some(seed));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_only_seed_load_refuses_a_legacy_raw_seed_and_leaves_it_byte_for_byte() {
        let root = temp_data_root("seed-read-only-legacy");
        let seed = [0x6a; 32];
        let path = identity_seed_path(&root);
        save_bytes_atomic(&path, &seed).unwrap();
        let before = fs::read(&path).unwrap();

        let error = load_identity_seed_read_only(&root).unwrap_err();
        assert!(matches!(
            WalletSecretRefusal::of(&error),
            Some(WalletSecretRefusal::LegacyRaw { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!identity_auto_unlock_root_path(&root).exists());
        assert!(!wallet_padlock_path(&root).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_legacy_raw_seed_is_refused_until_the_explicit_migration_seals_it() {
        let root = temp_data_root("seed-migrate");
        let seed = [0x7a; 32];
        save_bytes_atomic(&identity_seed_path(&root), &seed).unwrap();

        let error = load_identity_seed(&root).unwrap_err();
        assert!(matches!(
            WalletSecretRefusal::of(&error),
            Some(WalletSecretRefusal::LegacyRaw { .. })
        ));
        assert_eq!(fs::read(identity_seed_path(&root)).unwrap(), seed);

        migrate_legacy_wallet_secrets(&root).unwrap();
        assert!(wallet_padlock_path(&root).is_file());
        let text = fs::read_to_string(identity_seed_path(&root)).unwrap();
        assert!(text.contains("ciphertext"));
        assert_eq!(load_identity_seed(&root).unwrap(), Some(seed));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_only_seed_load_reads_an_accessible_sealed_record_without_rewriting_it() {
        let root = temp_data_root("seed-read-only-sealed");
        let seed = [0x6b; 32];
        save_identity_seed(&root, seed).unwrap();
        let path = identity_seed_path(&root);
        let before = fs::read(&path).unwrap();

        assert_eq!(load_identity_seed_read_only(&root).unwrap(), Some(seed));
        assert_eq!(fs::read(&path).unwrap(), before);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_only_seed_load_refuses_a_locked_sealed_record_without_rewriting_it() {
        let root = temp_data_root("seed-read-only-locked");
        let seed = [0x6c; 32];
        save_identity_seed(&root, seed).unwrap();
        save_device_settings(
            &root,
            &DeviceSettings {
                startup_unlock_mode: StartupUnlockMode::Locked,
                mesh_lending: None,
            },
        )
        .unwrap();
        let path = identity_seed_path(&root);
        let before = fs::read(&path).unwrap();

        assert_eq!(load_identity_seed_read_only(&root).unwrap(), None);
        assert_eq!(fs::read(&path).unwrap(), before);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn explicit_auto_os_unlock_opens_a_locked_seed_without_changing_startup_mode() {
        let root = temp_data_root("explicit-auto-os-unlock");
        ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();
        save_device_settings(
            &root,
            &DeviceSettings {
                startup_unlock_mode: StartupUnlockMode::Locked,
                mesh_lending: None,
            },
        )
        .unwrap();

        assert!(wallet_local_secrets_locked(&root));
        assert_eq!(load_identity_seed(&root).unwrap(), None);

        assert!(unlock_wallet_with_auto_os(&root).unwrap());
        assert!(!wallet_local_secrets_locked(&root));
        assert!(load_identity_seed(&root).unwrap().is_some());
        assert_eq!(
            device_settings_store::load_device_settings(&root)
                .unwrap()
                .unwrap_or_default()
                .startup_unlock_mode,
            StartupUnlockMode::Locked
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn relock_after_manual_unlock_hides_the_seed_again_under_locked_startup() {
        let root = temp_data_root("manual-relock");
        ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();
        save_device_settings(
            &root,
            &DeviceSettings {
                startup_unlock_mode: StartupUnlockMode::Prompt,
                mesh_lending: None,
            },
        )
        .unwrap();

        assert!(unlock_wallet_with_auto_os(&root).unwrap());
        assert!(load_identity_seed(&root).unwrap().is_some());

        relock_wallet_after_manual_unlock(&root);

        assert!(wallet_local_secrets_locked(&root));
        assert_eq!(load_identity_seed(&root).unwrap(), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn explicit_auto_os_unlock_reports_unavailable_without_a_store() {
        let root = temp_data_root_without_store("explicit-auto-os-unlock-unsupported");
        assert!(!unlock_wallet_with_auto_os(&root).unwrap());
        let _ = fs::remove_dir_all(&root);
    }
}
