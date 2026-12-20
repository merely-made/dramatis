use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use personae::IdentityError;

#[cfg(windows)]
const AUTO_UNLOCK_KEY_FILE_VERSION: u8 = 1;

pub const PERSISTED_LOCK_FILE: &str = "locked";

pub fn lock_persisted(vault_dir: &Path) -> bool {
    match std::fs::symlink_metadata(vault_dir.join(PERSISTED_LOCK_FILE)) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

pub fn persist_lock(vault_dir: &Path) -> Result<(), IdentityError> {
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(vault_dir)?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| std::io::Error::other("lock marker randomness unavailable"))?;
        let temporary = vault_dir.join(format!(".locked-{}.tmp", blake3::hash(&nonce).to_hex()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = (|| {
            let mut file = options.open(&temporary)?;
            file.write_all(b"locked\n")?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temporary, vault_dir.join(PERSISTED_LOCK_FILE))?;
            sync_lock_directory(vault_dir)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    };
    write()
        .map_err(|err| IdentityError::Backend(format!("persist the lock in {vault_dir:?}: {err}")))
}

fn sync_lock_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub fn clear_persisted_lock(vault_dir: &Path) -> Result<(), IdentityError> {
    match std::fs::remove_file(vault_dir.join(PERSISTED_LOCK_FILE)) {
        Ok(()) => sync_lock_directory(vault_dir).map_err(|err| {
            IdentityError::Backend(format!("sync the cleared lock in {vault_dir:?}: {err}"))
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(IdentityError::Backend(format!(
            "clear the lock in {vault_dir:?}: {err}"
        ))),
    }
}

pub(crate) fn refuse_if_persisted(path: &Path) -> Result<(), IdentityError> {
    match path.parent() {
        Some(dir) if lock_persisted(dir) => Err(IdentityError::Locked),
        _ => Ok(()),
    }
}

pub fn auto_unlock_backend_available() -> bool {
    cfg!(windows) || super::auto_unlock_provider::installed().is_some()
}

#[cfg(windows)]
#[derive(Debug, Serialize, Deserialize)]
struct AutoUnlockKeyFile {
    version: u8,
    backend: String,
    wrapped_key: Vec<u8>,
}

pub fn load_or_create_auto_unlock_root(
    path: impl Into<PathBuf>,
) -> Result<Option<[u8; 32]>, IdentityError> {
    let path = path.into();
    refuse_if_persisted(&path)?;
    load_or_create_auto_unlock_root_impl(&path)
}

pub fn load_existing_auto_unlock_root(
    path: impl Into<PathBuf>,
) -> Result<Option<[u8; 32]>, IdentityError> {
    let path = path.into();
    refuse_if_persisted(&path)?;
    if !path.exists() {
        return Ok(None);
    }
    load_existing_auto_unlock_root_impl(&path)
}

pub fn load_existing_auto_unlock_root_after_presence(
    path: impl Into<PathBuf>,
    _verified: &crate::custody::unlock::OsPresence,
) -> Result<Option<[u8; 32]>, IdentityError> {
    let path = path.into();
    if !path.exists() {
        return Ok(None);
    }
    load_existing_auto_unlock_root_impl(&path)
}

#[cfg(not(windows))]
fn load_or_create_auto_unlock_root_impl(path: &Path) -> Result<Option<[u8; 32]>, IdentityError> {
    super::auto_unlock_provider::load(path, true)
}

#[cfg(not(windows))]
fn load_existing_auto_unlock_root_impl(path: &Path) -> Result<Option<[u8; 32]>, IdentityError> {
    super::auto_unlock_provider::load(path, false)
}

#[cfg(windows)]
fn load_or_create_auto_unlock_root_impl(path: &Path) -> Result<Option<[u8; 32]>, IdentityError> {
    if path.exists() {
        return load_existing_auto_unlock_root_impl(path);
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            IdentityError::Backend(format!("create auto-unlock dir {:?}: {err}", parent))
        })?;
    }
    let mut root = [0u8; 32];
    getrandom::fill(&mut root).expect("OS randomness available");
    let wrapped_key = dpapi_protect(&root)?;
    let file = AutoUnlockKeyFile {
        version: AUTO_UNLOCK_KEY_FILE_VERSION,
        backend: "dpapi".to_string(),
        wrapped_key,
    };
    save_json_atomic(path, &file)?;
    Ok(Some(root))
}

#[cfg(windows)]
fn load_existing_auto_unlock_root_impl(path: &Path) -> Result<Option<[u8; 32]>, IdentityError> {
    let bytes = std::fs::read(path).map_err(|err| {
        IdentityError::Backend(format!("read auto-unlock root {:?}: {err}", path))
    })?;
    let file: AutoUnlockKeyFile = serde_json::from_slice(&bytes).map_err(|err| {
        IdentityError::Backend(format!("parse auto-unlock root {:?}: {err}", path))
    })?;
    if file.version != AUTO_UNLOCK_KEY_FILE_VERSION {
        return Err(IdentityError::Backend(format!(
            "unsupported auto-unlock root version {} at {:?}",
            file.version, path
        )));
    }
    let plaintext = dpapi_unprotect(&file.wrapped_key)?;
    let root = <[u8; 32]>::try_from(plaintext.as_slice()).map_err(|_| {
        IdentityError::Backend(format!(
            "auto-unlock root {:?} did not decrypt to 32 bytes",
            path
        ))
    })?;
    Ok(Some(root))
}

#[cfg(windows)]
fn save_json_atomic<T>(path: &Path, value: &T) -> Result<(), IdentityError>
where
    T: Serialize,
{
    let bytes = serde_json::to_vec(value)
        .map_err(|err| IdentityError::Backend(format!("serialize {:?}: {err}", path)))?;
    let parent = path.parent().ok_or_else(|| {
        IdentityError::Backend(format!("auto-unlock path has no parent: {:?}", path))
    })?;
    let tmp = tempfile_in_dir(parent)?;
    std::fs::write(&tmp, &bytes)
        .map_err(|err| IdentityError::Backend(format!("write tmp {:?}: {err}", tmp)))?;
    std::fs::rename(&tmp, path).map_err(|err| {
        IdentityError::Backend(format!("rename tmp {:?} -> {:?}: {err}", tmp, path))
    })?;
    Ok(())
}

#[cfg(windows)]
fn tempfile_in_dir(dir: &Path) -> Result<PathBuf, IdentityError> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| IdentityError::Backend(format!("time: {err}")))?
        .as_nanos();
    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand).expect("OS randomness available");
    let mut hex = String::with_capacity(16);
    for byte in rand {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(dir.join(format!(".auto-unlock-{now}-{hex}.tmp")))
}

#[cfg(windows)]
pub(super) fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, IdentityError> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &input,
            null(),
            null_mut(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(IdentityError::Backend("dpapi protect failed".to_string()));
    }
    let wrapped = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let bytes = slice.to_vec();
        LocalFree(output.pbData.cast());
        bytes
    };
    Ok(wrapped)
}

#[cfg(windows)]
pub(super) fn dpapi_unprotect(ciphertext: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, IdentityError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData};

    let input = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            0,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(IdentityError::Backend("dpapi unprotect failed".to_string()));
    }
    let plaintext = unsafe {
        let slice = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let bytes = zeroize::Zeroizing::new(slice.to_vec());
        zeroize::Zeroize::zeroize(slice);
        LocalFree(output.pbData.cast());
        bytes
    };
    Ok(plaintext)
}

#[cfg(test)]
mod persisted_lock_tests {
    use super::*;

    #[test]
    fn the_marker_refuses_the_loaders_until_it_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("auto-unlock-root.json");
        assert!(!lock_persisted(dir.path()));
        persist_lock(dir.path()).unwrap();
        assert!(lock_persisted(dir.path()));
        assert!(matches!(
            load_existing_auto_unlock_root(&root),
            Err(IdentityError::Locked)
        ));
        assert!(matches!(
            load_or_create_auto_unlock_root(&root),
            Err(IdentityError::Locked)
        ));
        assert!(!root.exists(), "a refused load mints nothing");
        clear_persisted_lock(dir.path()).unwrap();
        clear_persisted_lock(dir.path()).unwrap();
        assert!(!lock_persisted(dir.path()));
        assert!(load_existing_auto_unlock_root(&root).unwrap().is_none());
    }

    #[test]
    fn a_marker_elsewhere_does_not_refuse() {
        let vault = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        persist_lock(vault.path()).unwrap();
        let root = other.path().join("auto-unlock-root.json");
        assert!(load_existing_auto_unlock_root(&root).unwrap().is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(windows)]
    #[test]
    fn auto_unlock_root_round_trips_through_dpapi() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault-root.auto.json");
        let first = load_or_create_auto_unlock_root(&path).unwrap().unwrap();
        let second = load_or_create_auto_unlock_root(&path).unwrap().unwrap();
        assert_eq!(first, second);
    }

    #[cfg(windows)]
    #[test]
    fn loading_existing_auto_unlock_root_never_initializes_it() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault-root.auto.json");
        assert_eq!(load_existing_auto_unlock_root(&path).unwrap(), None);
        assert!(!path.exists());

        let created = load_or_create_auto_unlock_root(&path).unwrap().unwrap();
        assert_eq!(
            load_existing_auto_unlock_root(&path).unwrap(),
            Some(created)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn auto_unlock_root_is_absent_without_platform_support() {
        let _serial = super::super::auto_unlock_provider::tests::SERIAL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault-root.auto.json");
        assert_eq!(load_or_create_auto_unlock_root(&path).unwrap(), None);
    }
}
