use std::fs::{File, TryLockError};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::IdentityError;

mod freshness;

use freshness::{FileFreshnessLedger, RecordRevision, revision, roots_are_separate};

const LEGACY_SEALED_RECORD_FORMAT_VERSION: u8 = 1;
const SEALED_RECORD_FORMAT_VERSION: u8 = 2;
const EPOCH_RECORD_FORMAT_VERSION: u8 = 3;
const NONCE_LEN: usize = 12;

#[derive(Debug, Serialize, Deserialize)]
struct SealedRecordEnvelope {
    version: u8,
    /// The custody key generation. Independent of this record's revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<uuid::Uuid>,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    deleted: bool,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn is_sealed_envelope_shape(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .is_some_and(|object| {
            object.contains_key("version")
                && object.contains_key("nonce")
                && object.contains_key("ciphertext")
        })
}

struct AuthoritativeStore {
    _lease: File,
    freshness: FileFreshnessLedger,
}

pub enum SealedRecordChange<T> {
    Keep,
    Replace(T),
}

#[derive(Clone)]
pub struct SealedRecordStorage {
    root: PathBuf,
    epoch: Option<uuid::Uuid>,
    key: Arc<RwLock<Option<Zeroizing<[u8; 32]>>>>,
    update_lock: Arc<Mutex<()>>,
    authority: Option<Arc<AuthoritativeStore>>,
}

impl SealedRecordStorage {
    /// Open a non-authoritative store for one specific release. A new release
    /// can replace a record from an earlier epoch without resealing its peers.
    pub fn open_with_epoch(root: impl Into<PathBuf>, epoch: uuid::Uuid, key: [u8; 32]) -> Self {
        let mut store = Self::open_with_key(root, key);
        store.epoch = Some(epoch);
        store
    }

    /// An untrusted hint for selecting a key, never proof. The actual read
    /// verifies both the selected epoch and authenticated record header.
    pub fn record_epoch(root: &Path, relative: impl AsRef<Path>) -> Result<Option<uuid::Uuid>, IdentityError> {
        let (path, _) = resolve_record_path(root, relative.as_ref())?;
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(IdentityError::Backend(format!("read sealed record {path:?}: {e}"))),
        };
        let header: SealedRecordEnvelope = serde_json::from_slice(&bytes)
            .map_err(|e| IdentityError::Backend(format!("parse sealed record {path:?}: {e}")))?;
        header.valid_epoch()
    }

    pub fn open_with_key(root: impl Into<PathBuf>, key: [u8; 32]) -> Self {
        Self {
            root: root.into(),
            epoch: None,
            key: Arc::new(RwLock::new(Some(Zeroizing::new(key)))),
            update_lock: Arc::new(Mutex::new(())),
            authority: None,
        }
    }

    pub fn open_locked(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            epoch: None,
            key: Arc::new(RwLock::new(None)),
            update_lock: Arc::new(Mutex::new(())),
            authority: None,
        }
    }

    pub fn lock(&self) {
        let _guard = self.lock_updates();
        *self.key.write().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(authority) = &self.authority {
            authority.freshness.lock();
        }
    }

    pub fn is_locked(&self) -> bool {
        self.key.read().unwrap_or_else(|e| e.into_inner()).is_none()
    }

    pub fn unlock(
        &self,
        key: [u8; 32],
        freshness_key: Option<[u8; 32]>,
    ) -> Result<(), IdentityError> {
        let _guard = self.lock_updates();
        match (&self.authority, freshness_key) {
            (Some(authority), Some(freshness_key)) => authority.freshness.unlock(freshness_key),
            (None, None) => {},
            (Some(_), None) => {
                return Err(IdentityError::Backend(
                    "an authoritative sealed-record store needs its freshness key to unlock"
                        .to_string(),
                ));
            },
            (None, Some(_)) => {
                return Err(IdentityError::Backend(
                    "this sealed-record store keeps no freshness ledger".to_string(),
                ));
            },
        }
        *self.key.write().unwrap_or_else(|e| e.into_inner()) = Some(Zeroizing::new(key));
        Ok(())
    }

    fn with_cipher<R>(&self, f: impl FnOnce(&ChaCha20Poly1305) -> R) -> Result<R, IdentityError> {
        let key = self.key.read().unwrap_or_else(|e| e.into_inner());
        let key = key.as_ref().ok_or(IdentityError::Locked)?;
        let cipher =
            ChaCha20Poly1305::new(<&Key>::try_from(&key[..]).expect("fixed-length key material"));
        Ok(f(&cipher))
    }

    fn ensure_unlocked(&self) -> Result<(), IdentityError> {
        self.with_cipher(|_| ())
    }

    pub fn with_key<R>(&self, f: impl FnOnce(&[u8; 32]) -> R) -> Result<R, IdentityError> {
        let key = self.key.read().unwrap_or_else(|e| e.into_inner());
        Ok(f(key.as_ref().ok_or(IdentityError::Locked)?))
    }

    pub fn claim_with_file_freshness(
        root: impl Into<PathBuf>,
        key: [u8; 32],
        freshness_root: impl Into<PathBuf>,
        freshness_key: [u8; 32],
    ) -> Result<Self, IdentityError> {
        Self::claim_resolved(
            ResolvedDirectory::resolve(root)?,
            key,
            ResolvedDirectory::resolve(freshness_root)?,
            freshness_key,
        )
    }

    pub fn claim_resolved(
        root: ResolvedDirectory,
        key: [u8; 32],
        freshness_root: ResolvedDirectory,
        freshness_key: [u8; 32],
    ) -> Result<Self, IdentityError> {
        let (root, freshness_root) = (root.0, freshness_root.0);
        if !roots_are_separate(&root, &freshness_root) {
            return Err(IdentityError::Backend(format!(
                "sealed records {root:?} and freshness evidence {freshness_root:?} need separate roots"
            )));
        }
        let lease_path = root.join(".personae-authority.lock");
        let lease = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lease_path)
            .map_err(|error| {
                IdentityError::Backend(format!(
                    "open sealed-record authority {lease_path:?}: {error}"
                ))
            })?;
        match lease.try_lock() {
            Ok(()) => {},
            Err(TryLockError::WouldBlock) => {
                return Err(IdentityError::Backend(format!(
                    "sealed-record authority is already held for {root:?}"
                )));
            },
            Err(TryLockError::Error(error)) => {
                return Err(IdentityError::Backend(format!(
                    "claim sealed-record authority {lease_path:?}: {error}"
                )));
            },
        }
        Ok(Self {
            root,
            epoch: None,
            key: Arc::new(RwLock::new(Some(Zeroizing::new(key)))),
            update_lock: Arc::new(Mutex::new(())),
            authority: Some(Arc::new(AuthoritativeStore {
                _lease: lease,
                freshness: FileFreshnessLedger::open(freshness_root, freshness_key)?,
            })),
        })
    }

    pub fn load_record<T>(&self, relative: impl AsRef<Path>) -> Result<Option<T>, IdentityError>
    where
        T: DeserializeOwned,
    {
        let _guard = self.lock_updates();
        self.load_record_unlocked(relative.as_ref())
    }

    fn load_record_unlocked<T>(&self, relative: &Path) -> Result<Option<T>, IdentityError>
    where
        T: DeserializeOwned,
    {
        self.ensure_unlocked()?;
        let (path, aad) = resolve_record_path(&self.root, relative)?;
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.reconcile_freshness(&aad, revision(None, 0, true), true)?;
                return Ok(None);
            },
            Err(err) => {
                return Err(IdentityError::Backend(format!(
                    "read sealed record {:?}: {err}",
                    path
                )));
            },
        };
        let envelope: SealedRecordEnvelope = serde_json::from_slice(&bytes).map_err(|err| {
            IdentityError::Backend(format!("parse sealed record {:?}: {err}", path))
        })?;
        if envelope.valid_epoch()?.is_some_and(|id| Some(id) != self.epoch) {
            return Err(IdentityError::Backend("wrong sealed-record key generation".into()));
        }
        if envelope.nonce.len() != NONCE_LEN {
            return Err(IdentityError::Backend(format!(
                "sealed record {:?} has nonce length {}, expected {}",
                path,
                envelope.nonce.len(),
                NONCE_LEN
            )));
        }
        let legacy = envelope.version == LEGACY_SEALED_RECORD_FORMAT_VERSION;
        let generation = if legacy { 0 } else { envelope.generation };
        let observed = revision(Some(&bytes), generation, envelope.deleted);
        let nonce = &Nonce::try_from(&envelope.nonce[..]).expect("fixed-length key material");
        let encryption_aad = envelope_aad(&aad, envelope.version, generation, envelope.deleted, envelope.epoch);
        let plaintext = Zeroizing::new(
            self.with_cipher(|cipher| {
                cipher.decrypt(
                    nonce,
                    Payload {
                        msg: envelope.ciphertext.as_slice(),
                        aad: encryption_aad.as_bytes(),
                    },
                )
            })?
            .map_err(|_| IdentityError::Backend(format!("decrypt sealed record {:?}", path)))?,
        );
        if envelope.deleted {
            if !plaintext.is_empty() {
                return Err(IdentityError::Backend(format!(
                    "sealed tombstone {:?} contains unexpected plaintext",
                    path
                )));
            }
            self.reconcile_freshness(&aad, observed, legacy)?;
            return Ok(None);
        }
        let value = serde_json::from_slice(&plaintext).map_err(|err| {
            IdentityError::Backend(format!("decode sealed record plaintext {:?}: {err}", path))
        })?;
        self.reconcile_freshness(&aad, observed, legacy)?;
        Ok(Some(value))
    }

    pub fn save_record<T>(&self, relative: impl AsRef<Path>, value: &T) -> Result<(), IdentityError>
    where
        T: Serialize,
    {
        let _guard = self.lock_updates();
        self.save_record_unlocked(relative.as_ref(), value)
    }

    fn save_record_unlocked<T>(&self, relative: &Path, value: &T) -> Result<(), IdentityError>
    where
        T: Serialize,
    {
        self.ensure_unlocked()?;
        let (path, aad) = resolve_record_path(&self.root, relative)?;
        let current = self.current_revision(&path, &aad)?;
        let generation = current.generation.checked_add(1).ok_or_else(|| {
            IdentityError::Backend(format!("sealed record {aad:?} exhausted its generation"))
        })?;
        let plaintext = crate::zeroizing_json::to_vec(value).map_err(|err| {
            IdentityError::Backend(format!("encode sealed record {:?}: {err}", path))
        })?;
        let nonce = random_bytes(NONCE_LEN);
        let version = if self.epoch.is_some() { EPOCH_RECORD_FORMAT_VERSION } else { SEALED_RECORD_FORMAT_VERSION };
        let encryption_aad = envelope_aad(&aad, version, generation, false, self.epoch);
        let ciphertext = self
            .with_cipher(|cipher| {
                cipher.encrypt(
                    &Nonce::try_from(&nonce[..]).expect("fixed-length key material"),
                    Payload {
                        msg: plaintext.as_slice(),
                        aad: encryption_aad.as_bytes(),
                    },
                )
            })?
            .map_err(|err| {
                IdentityError::Backend(format!("encrypt sealed record {:?}: {err}", path))
            })?;
        let envelope = SealedRecordEnvelope {
            version,
            epoch: self.epoch,
            generation,
            deleted: false,
            nonce,
            ciphertext,
        };
        self.replace_authoritatively(&path, &aad, current, &envelope)
    }

    pub fn update_record<T, R, E, F>(&self, relative: impl AsRef<Path>, update: F) -> Result<R, E>
    where
        T: DeserializeOwned + Serialize,
        E: From<IdentityError>,
        F: FnOnce(Option<T>) -> Result<(R, SealedRecordChange<T>), E>,
    {
        let _guard = self.lock_updates();
        let relative = relative.as_ref();
        let current = self.load_record_unlocked(relative).map_err(E::from)?;
        let (result, change) = update(current)?;
        if let SealedRecordChange::Replace(next) = change {
            self.save_record_unlocked(relative, &next)
                .map_err(E::from)?;
        }
        Ok(result)
    }

    pub fn delete_record(&self, relative: impl AsRef<Path>) -> Result<(), IdentityError> {
        let _guard = self.lock_updates();
        self.ensure_unlocked()?;
        let (path, aad) = resolve_record_path(&self.root, relative.as_ref())?;
        if self.authority.is_some() {
            let current = self.current_revision(&path, &aad)?;
            let generation = current.generation.checked_add(1).ok_or_else(|| {
                IdentityError::Backend(format!("sealed record {aad:?} exhausted its generation"))
            })?;
            let nonce = random_bytes(NONCE_LEN);
            let encryption_aad = envelope_aad(&aad, SEALED_RECORD_FORMAT_VERSION, generation, true, None);
            let ciphertext = self
                .with_cipher(|cipher| {
                    cipher.encrypt(
                        &Nonce::try_from(&nonce[..]).expect("fixed-length key material"),
                        Payload {
                            msg: &[],
                            aad: encryption_aad.as_bytes(),
                        },
                    )
                })?
                .map_err(|error| {
                    IdentityError::Backend(format!("seal tombstone for {path:?}: {error}"))
                })?;
            let envelope = SealedRecordEnvelope {
                version: SEALED_RECORD_FORMAT_VERSION,
                epoch: None,
                generation,
                deleted: true,
                nonce,
                ciphertext,
            };
            return self.replace_authoritatively(&path, &aad, current, &envelope);
        }
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(IdentityError::Backend(format!(
                "delete sealed record {:?}: {err}",
                path
            ))),
        }
    }

    fn lock_updates(&self) -> MutexGuard<'_, ()> {
        self.update_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn current_revision(&self, path: &Path, aad: &str) -> Result<RecordRevision, IdentityError> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let absent = revision(None, 0, true);
                return self.reconcile_freshness(aad, absent, true);
            },
            Err(error) => {
                return Err(IdentityError::Backend(format!(
                    "read sealed record {path:?}: {error}"
                )));
            },
        };
        let envelope: SealedRecordEnvelope = match serde_json::from_slice(&bytes) {
            Ok(envelope) => envelope,
            Err(error) => {
                if is_sealed_envelope_shape(&bytes) {
                    return Err(IdentityError::Backend(format!(
                        "parse sealed record {path:?}: {error}"
                    )));
                }
                let unsealed = revision(None, 0, true);
                return self.reconcile_freshness(aad, unsealed, true);
            },
        };
        let legacy = envelope.version == LEGACY_SEALED_RECORD_FORMAT_VERSION;
        if envelope.valid_epoch()?.is_some() && self.epoch.is_none() {
            return Err(IdentityError::Backend("missing sealed-record key generation".into()));
        }
        let generation = if legacy { 0 } else { envelope.generation };
        self.reconcile_freshness(
            aad,
            revision(Some(&bytes), generation, envelope.deleted),
            legacy,
        )
    }

    fn reconcile_freshness(
        &self,
        aad: &str,
        observed: RecordRevision,
        legacy_or_absent: bool,
    ) -> Result<RecordRevision, IdentityError> {
        match &self.authority {
            Some(authority) => authority
                .freshness
                .reconcile(aad, observed, legacy_or_absent),
            None => Ok(observed),
        }
    }

    fn replace_authoritatively<T: Serialize>(
        &self,
        path: &Path,
        aad: &str,
        current: RecordRevision,
        envelope: &T,
    ) -> Result<(), IdentityError> {
        let bytes = serde_json::to_vec(envelope)
            .map_err(|error| IdentityError::Backend(format!("serialize {path:?}: {error}")))?;
        let parsed: SealedRecordEnvelope = serde_json::from_slice(&bytes).map_err(|error| {
            IdentityError::Backend(format!("inspect sealed record {path:?}: {error}"))
        })?;
        let next = revision(Some(&bytes), parsed.generation, parsed.deleted);
        if let Some(authority) = &self.authority {
            authority.freshness.prepare(aad, current, next)?;
            save_bytes_atomic(path, &bytes)?;
            authority.freshness.commit(aad, next)
        } else {
            save_bytes_atomic(path, &bytes)
        }
    }
}

impl SealedRecordEnvelope {
    fn valid_epoch(&self) -> Result<Option<uuid::Uuid>, IdentityError> {
        match (self.version, self.epoch) {
            (LEGACY_SEALED_RECORD_FORMAT_VERSION | SEALED_RECORD_FORMAT_VERSION, None) => Ok(None),
            (EPOCH_RECORD_FORMAT_VERSION, Some(id)) => Ok(Some(id)),
            _ => Err(IdentityError::Backend(format!("unsupported sealed-record version {} or key generation", self.version))),
        }
    }
}

fn envelope_aad(path_aad: &str, version: u8, generation: u64, deleted: bool, epoch: Option<uuid::Uuid>) -> String {
    if version == LEGACY_SEALED_RECORD_FORMAT_VERSION {
        path_aad.to_string()
    } else if let Some(epoch) = epoch {
        format!("personae/sealed-record/v{version}/{epoch}/{generation}/{deleted}/{path_aad}")
    } else {
        format!("personae/sealed-record/v{version}/{generation}/{deleted}/{path_aad}")
    }
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("OS randomness available");
    buf
}

#[cfg(test)]
#[path = "sealed_record_storage_tests.rs"]
mod tests;

mod filesystem;

pub use filesystem::ResolvedDirectory;
use filesystem::{resolve_record_path, save_bytes_atomic, save_json_atomic};
