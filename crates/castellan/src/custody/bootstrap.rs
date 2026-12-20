use std::path::Path;

use zeroize::Zeroizing;

use crate::custody::vault::{IdentityStorage, Profile, ProfileId};
use crate::custody::{PassphraseEncryptedStorage, SealedProfileStorage};
use personae::{Ed25519Keypair, IdentityError};

pub const PASSPHRASE_ENV: &str = "PERSONAE_PASSPHRASE";

pub const PASSPHRASE_VAULT_FILE: &str = "vault.json";

pub enum Unlock {
    AutoOs,
    Passphrase(Zeroizing<Vec<u8>>),
}

impl Unlock {
    pub fn passphrase(passphrase: impl Into<Vec<u8>>) -> Self {
        Self::Passphrase(Zeroizing::new(passphrase.into()))
    }

    pub fn from_env() -> Self {
        match std::env::var_os(PASSPHRASE_ENV) {
            Some(value) => {
                Self::Passphrase(Zeroizing::new(value.to_string_lossy().as_bytes().to_vec()))
            },
            None => Self::AutoOs,
        }
    }
}

pub struct OpenedStorage {
    pub storage: Box<dyn IdentityStorage>,
    pub description: String,
}

pub fn open_storage(dir: &Path, unlock: Unlock) -> Result<OpenedStorage, IdentityError> {
    std::fs::create_dir_all(dir)
        .map_err(|err| IdentityError::Backend(format!("create vault dir {dir:?}: {err}")))?;
    match unlock {
        Unlock::Passphrase(passphrase) => {
            let path = dir.join(PASSPHRASE_VAULT_FILE);
            let storage = PassphraseEncryptedStorage::open(&path, &passphrase)?;
            Ok(OpenedStorage {
                storage: Box::new(storage),
                description: format!("passphrase-encrypted vault at {}", path.display()),
            })
        },
        Unlock::AutoOs => match SealedProfileStorage::open_auto_os(dir)? {
            Some(storage) => Ok(OpenedStorage {
                storage: Box::new(storage),
                description: format!(
                    "OS auto-unlock sealed records at {} (DPAPI-wrapped root)",
                    dir.display()
                ),
            }),
            None => Err(IdentityError::Backend(format!(
                "no OS auto-unlock backend on this platform yet; set {PASSPHRASE_ENV} to use \
                 the portable passphrase vault instead"
            ))),
        },
    }
}

pub fn load_or_create_profile(
    storage: &dyn IdentityStorage,
    id: &ProfileId,
) -> Result<(Profile, bool), IdentityError> {
    if storage
        .list_profiles()?
        .iter()
        .any(|summary| &summary.id == id)
    {
        return Ok((storage.load_profile(id)?, false));
    }
    let profile = Profile::new(id.clone(), id.0.clone(), Ed25519Keypair::generate());
    storage.save_profile(&profile)?;
    Ok((profile, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::vault::InMemoryStorage;
    use tempfile::tempdir;

    #[test]
    fn passphrase_unlock_opens_a_portable_vault() {
        let dir = tempdir().unwrap();
        let opened = open_storage(
            dir.path(),
            Unlock::Passphrase(Zeroizing::new(b"pp".to_vec())),
        )
        .unwrap();
        assert!(opened.description.contains("passphrase-encrypted"));

        assert!(!dir.path().join("vault.json").exists());
        load_or_create_profile(&*opened.storage, &ProfileId("default".into())).unwrap();
        assert!(dir.path().join("vault.json").exists());
    }

    #[test]
    fn load_or_create_mints_once_then_loads() {
        let storage = InMemoryStorage::new();
        let id = ProfileId("default".into());

        let (created, was_created) = load_or_create_profile(&storage, &id).unwrap();
        assert!(was_created);

        let (loaded, was_created) = load_or_create_profile(&storage, &id).unwrap();
        assert!(!was_created);
        assert_eq!(
            loaded.master.public_key().to_bytes(),
            created.master.public_key().to_bytes(),
            "reopening must not mint a new master key"
        );
    }

    #[test]
    fn default_vault_dir_is_under_a_personae_directory() {
        let dir = personae::default_vault_dir();
        assert!(dir.ends_with("personae/vault") || dir.ends_with(r"personae\vault"));
    }
}
