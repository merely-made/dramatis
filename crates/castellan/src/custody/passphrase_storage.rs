use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use argon2::{Argon2, Block};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::custody::profile_wire::{PlaintextProfile, plaintext_to_slot, slot_to_plaintext};
use crate::custody::vault::ProfileMaster;
use crate::custody::unlock::{UnlockMethod, UnlockMethods};
use crate::custody::vault::{IdentityStorage, Profile, ProfileId, ProfileSummary};
#[cfg(test)]
use personae::Ed25519Keypair;
use personae::IdentityError;

const ARGON2_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const FILE_VERSION: u8 = 2;

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedFile {
    version: u8,
    salt: Vec<u8>,
    profiles: HashMap<String, EncryptedProfile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedProfile {
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

pub(crate) fn derive_kek(
    passphrase: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let argon = Argon2::default();
    let mut kek = Zeroizing::new([0u8; 32]);
    let mut blocks = Zeroizing::new(vec![Block::default(); argon.params().block_count()]);
    argon
        .hash_password_into_with_memory(passphrase, salt, kek.as_mut(), &mut blocks[..])
        .map_err(|e| IdentityError::Backend(format!("argon2 derive: {e}")))?;
    Ok(kek)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("OS randomness available");
    buf
}

pub struct PassphraseEncryptedStorage {
    path: PathBuf,
    inner: Arc<Mutex<Inner>>,
    operations: Mutex<()>,
}

struct Inner {
    salt: Vec<u8>,
    kek: Option<Zeroizing<[u8; 32]>>,
}

impl PassphraseEncryptedStorage {
    #[tracing::instrument(level = "info", skip_all, name = "passphrase_storage.open")]
    pub fn open(path: impl Into<PathBuf>, passphrase: &[u8]) -> Result<Self, IdentityError> {
        let path: PathBuf = path.into();
        let (salt, kek, _existing) = if path.exists() {
            let bytes = std::fs::read(&path)
                .map_err(|e| IdentityError::Backend(format!("read vault file: {e}")))?;
            let file: EncryptedFile = serde_json::from_slice(&bytes)
                .map_err(|e| IdentityError::Backend(format!("parse vault file: {e}")))?;
            if !matches!(file.version, 1 | FILE_VERSION) {
                return Err(IdentityError::Backend(format!(
                    "unsupported vault file version {}",
                    file.version
                )));
            }
            let kek = derive_kek(passphrase, &file.salt)?;
            check_kek(&kek, &file)?;
            (file.salt, kek, file.profiles)
        } else {
            let salt = random_bytes(ARGON2_SALT_LEN);
            let kek = derive_kek(passphrase, &salt)?;
            (salt, kek, HashMap::new())
        };

        Ok(Self {
            path,
            operations: Mutex::new(()),
            inner: Arc::new(Mutex::new(Inner {
                salt,
                kek: Some(kek),
            })),
        })
    }

    fn with_cipher<R>(&self, f: impl FnOnce(&ChaCha20Poly1305) -> R) -> Result<R, IdentityError> {
        let inner = self.inner.lock().unwrap();
        let kek = inner.kek.as_ref().ok_or(IdentityError::Locked)?;
        let key = <&Key>::try_from(&kek[..]).expect("fixed-length key material");
        let cipher = ChaCha20Poly1305::new(key);
        Ok(f(&cipher))
    }

    fn ensure_unlocked(&self) -> Result<(), IdentityError> {
        self.with_cipher(|_| ())
    }

    fn load_file(&self) -> Result<EncryptedFile, IdentityError> {
        if !self.path.exists() {
            let salt = self.inner.lock().unwrap().salt.clone();
            return Ok(EncryptedFile {
                version: FILE_VERSION,
                salt,
                profiles: HashMap::new(),
            });
        }
        let bytes = std::fs::read(&self.path)
            .map_err(|e| IdentityError::Backend(format!("read vault file: {e}")))?;
        let file: EncryptedFile = serde_json::from_slice(&bytes)
            .map_err(|e| IdentityError::Backend(format!("parse vault file: {e}")))?;
        if !matches!(file.version, 1 | FILE_VERSION) {
            return Err(IdentityError::Backend(format!(
                "unsupported vault file version {}",
                file.version
            )));
        }
        if file.salt != self.inner.lock().unwrap().salt {
            return Err(IdentityError::Backend(
                "vault file salt changed since open; reopen the vault before accessing profiles"
                    .into(),
            ));
        }
        Ok(file)
    }

    fn save_file(&self, file: &EncryptedFile) -> Result<(), IdentityError> {
        super::atomic_secret_file::write_json(&self.path, file)
    }
}

fn check_kek(kek: &[u8; 32], file: &EncryptedFile) -> Result<(), IdentityError> {
    if let Some((id, p)) = file.profiles.iter().next() {
        let cipher =
            ChaCha20Poly1305::new(&Key::try_from(&kek[..]).expect("fixed-length key material"));
        let _checked = decrypt_profile(&cipher, file.version, id, p)?;
    }
    Ok(())
}

fn profile_aad(version: u8, id: &str) -> Vec<u8> {
    if version == 1 {
        Vec::new()
    } else {
        [b"mere.vault.profile.v2\0".as_slice(), id.as_bytes()].concat()
    }
}

fn decrypt_profile(
    cipher: &ChaCha20Poly1305,
    version: u8,
    id: &str,
    entry: &EncryptedProfile,
) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
    let nonce = <&Nonce>::try_from(entry.nonce.as_slice())
        .map_err(|_| IdentityError::Backend("invalid profile nonce length".into()))?;
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &entry.ciphertext,
                aad: &profile_aad(version, id),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| IdentityError::Backend("incorrect passphrase or corrupt profile".into()))
}

fn encrypt_profile(
    cipher: &ChaCha20Poly1305,
    id: &str,
    plaintext: &[u8],
) -> Result<EncryptedProfile, IdentityError> {
    let nonce = random_bytes(NONCE_LEN);
    let ciphertext = cipher
        .encrypt(
            <&Nonce>::try_from(nonce.as_slice()).expect("generated nonce length"),
            Payload {
                msg: plaintext,
                aad: &profile_aad(FILE_VERSION, id),
            },
        )
        .map_err(|error| IdentityError::Backend(format!("encrypt profile: {error}")))?;
    Ok(EncryptedProfile { nonce, ciphertext })
}

impl IdentityStorage for PassphraseEncryptedStorage {
    fn load_profile(&self, id: &ProfileId) -> Result<Profile, IdentityError> {
        let _operation = self.operations.lock().unwrap();
        self.ensure_unlocked()?;
        let file = self.load_file()?;
        let entry = file
            .profiles
            .get(&id.0)
            .ok_or_else(|| IdentityError::Backend(format!("profile not found: {:?}", id)))?;
        let plaintext_bytes =
            self.with_cipher(|cipher| decrypt_profile(cipher, file.version, &id.0, entry))??;
        let mut plain: PlaintextProfile = serde_json::from_slice(&plaintext_bytes)
            .map_err(|e| IdentityError::Backend(format!("decode plaintext: {e}")))?;

        let mut slots = crate::custody::SlotMap::with_capacity(plain.slots.len());
        for s in &mut plain.slots {
            let (k, slot) = plaintext_to_slot(s);
            slots.insert(k, slot);
        }
        Ok(Profile {
            id: id.clone(),
            display_name: std::mem::take(&mut plain.display_name),
            master: ProfileMaster::from_stored(plain.master_seed, plain.persona_master)?,
            slots,
        })
    }

    fn save_profile(&self, profile: &Profile) -> Result<(), IdentityError> {
        let _operation = self.operations.lock().unwrap();
        self.ensure_unlocked()?;
        let (master_seed, persona_master) = profile.master.to_stored();
        let plain = PlaintextProfile {
            display_name: profile.display_name.clone(),
            master_seed,
            persona_master,
            slots: profile
                .slots
                .iter()
                .map(|(k, s)| slot_to_plaintext(k, s))
                .collect(),
        };
        let plaintext_bytes = personae::zeroizing_json::to_vec(&plain)
            .map_err(|e| IdentityError::Backend(format!("encode plaintext: {e}")))?;
        drop(plain);

        let mut file = self.load_file()?;
        self.with_cipher(|cipher| -> Result<(), IdentityError> {
            if file.version == 1 {
                for (id, entry) in &mut file.profiles {
                    let plaintext = decrypt_profile(cipher, 1, id, entry)?;
                    *entry = encrypt_profile(cipher, id, &plaintext)?;
                }
                file.version = FILE_VERSION;
            }
            file.profiles.insert(
                profile.id.0.clone(),
                encrypt_profile(cipher, &profile.id.0, &plaintext_bytes)?,
            );
            Ok(())
        })??;
        self.save_file(&file)
    }

    fn delete_profile(&self, id: &ProfileId) -> Result<(), IdentityError> {
        let _operation = self.operations.lock().unwrap();
        self.ensure_unlocked()?;
        let mut file = self.load_file()?;
        file.profiles.remove(&id.0);
        self.save_file(&file)
    }

    fn list_profiles(&self) -> Result<Vec<ProfileSummary>, IdentityError> {
        let _operation = self.operations.lock().unwrap();
        self.ensure_unlocked()?;
        let file = self.load_file()?;
        let mut out = Vec::with_capacity(file.profiles.len());
        for (id_str, entry) in &file.profiles {
            let bytes =
                self.with_cipher(|cipher| decrypt_profile(cipher, file.version, id_str, entry))??;
            let mut plain: PlaintextProfile = serde_json::from_slice(&bytes)
                .map_err(|e| IdentityError::Backend(format!("decode plaintext: {e}")))?;
            out.push(ProfileSummary {
                id: ProfileId(id_str.clone()),
                display_name: std::mem::take(&mut plain.display_name),
                slot_count: plain.slots.len(),
            });
        }
        Ok(out)
    }

    fn change_passphrase(
        &self,
        old: &[u8],
        new: &[u8],
    ) -> Result<(), super::unlock::PassphraseChangeError> {
        use super::unlock::PassphraseChangeError as E;
        let _operation = self.operations.lock().unwrap();
        if new.is_empty() {
            return Err(E::InvalidNew);
        }
        if self.inner.lock().unwrap().kek.is_none() {
            return Err(E::Locked);
        }
        let mut file = self.load_file().map_err(|_| E::Storage)?;
        if file.profiles.is_empty() {
            return Err(E::Unsupported);
        }
        let old_key = derive_kek(old, &file.salt).map_err(|_| E::Storage)?;
        let held = self.inner.lock().unwrap();
        if !constant_time_eq::constant_time_eq(
            old_key.as_ref(),
            held.kek.as_ref().ok_or(E::Locked)?.as_ref(),
        ) {
            return Err(E::IncorrectCurrent);
        }
        drop(held);
        let old_cipher = ChaCha20Poly1305::new(<&Key>::try_from(old_key.as_slice()).unwrap());
        let salt = random_bytes(ARGON2_SALT_LEN);
        let new_key = derive_kek(new, &salt).map_err(|_| E::Storage)?;
        let new_cipher = ChaCha20Poly1305::new(<&Key>::try_from(new_key.as_slice()).unwrap());
        for (id, entry) in &mut file.profiles {
            let plaintext = decrypt_profile(&old_cipher, file.version, id, entry)
                .map_err(|_| E::IncorrectCurrent)?;
            *entry = encrypt_profile(&new_cipher, id, &plaintext).map_err(|_| E::Storage)?;
        }
        file.version = FILE_VERSION;
        file.salt = salt.clone();
        self.save_file(&file).map_err(|_| E::Storage)?;
        let mut inner = self.inner.lock().unwrap();
        inner.salt = salt;
        inner.kek = Some(new_key);
        Ok(())
    }

    fn unlock_methods(&self) -> UnlockMethods {
        UnlockMethods {
            passphrase: true,
            os_presence: false,
        }
    }

    fn lock(&self) {
        let _operation = self.operations.lock().unwrap();
        self.inner.lock().unwrap().kek = None;
    }

    fn is_locked(&self) -> bool {
        self.inner.lock().unwrap().kek.is_none()
    }

    fn unlock(&self, method: UnlockMethod<'_>) -> Result<(), IdentityError> {
        let _operation = self.operations.lock().unwrap();
        let UnlockMethod::Passphrase(passphrase) = method else {
            return Err(IdentityError::Backend(
                "a passphrase vault unlocks only by its passphrase".to_string(),
            ));
        };
        let file = self.load_file()?;
        let kek = derive_kek(passphrase, &file.salt)?;
        check_kek(&kek, &file)?;
        self.inner.lock().unwrap().kek = Some(kek);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
