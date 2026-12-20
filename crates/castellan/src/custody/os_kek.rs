use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use personae::IdentityError;
use zeroize::Zeroizing;

use super::auto_unlock_provider::{self, AutoUnlockRootProvider};

pub type Minted = (Zeroizing<[u8; 32]>, Option<Vec<u8>>);

pub trait OsKekStore: Send + Sync {
    fn method(&self) -> &'static str;
    fn create(&self, id: &str) -> Result<Minted, IdentityError>;
    fn open(&self, id: &str, blob: Option<&[u8]>) -> Result<Zeroizing<[u8; 32]>, IdentityError>;
    fn discard(&self, id: &str);
}

fn error(text: impl std::fmt::Display) -> IdentityError {
    IdentityError::Backend(text.to_string())
}

fn random_kek() -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let mut kek = Zeroizing::new([0u8; 32]);
    getrandom::fill(kek.as_mut()).map_err(|_| error("KEK randomness unavailable"))?;
    Ok(kek)
}

pub fn new_slot_id() -> Result<String, IdentityError> {
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).map_err(|_| error("slot id randomness unavailable"))?;
    Ok(id.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn to_kek(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let mut kek = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err(error("the stored KEK is not 32 bytes"));
    }
    kek.copy_from_slice(bytes);
    Ok(kek)
}

#[cfg(windows)]
pub struct Dpapi;

#[cfg(windows)]
impl OsKekStore for Dpapi {
    fn method(&self) -> &'static str {
        "dpapi"
    }
    fn create(&self, _id: &str) -> Result<Minted, IdentityError> {
        let kek = random_kek()?;
        let blob = super::startup_unlock::dpapi_protect(kek.as_ref())?;
        Ok((kek, Some(blob)))
    }
    fn open(&self, _id: &str, blob: Option<&[u8]>) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        let blob = blob.ok_or_else(|| error("the DPAPI slot carries no blob"))?;
        to_kek(&super::startup_unlock::dpapi_unprotect(blob)?)
    }
    fn discard(&self, _id: &str) {}
}

pub struct Provider(pub Arc<dyn AutoUnlockRootProvider>);

impl OsKekStore for Provider {
    fn method(&self) -> &'static str {
        self.0.slot_method()
    }
    fn create(&self, id: &str) -> Result<Minted, IdentityError> {
        let kek = random_kek()?;
        self.0.create(id, &kek)?;
        Ok((kek, None))
    }
    fn open(&self, id: &str, _blob: Option<&[u8]>) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        self.0
            .load(id)?
            .ok_or_else(|| error(format!("the protected item for slot {id} is missing")))
    }
    fn discard(&self, id: &str) {
        self.0.discard(id);
    }
}

fn overrides() -> &'static Mutex<HashMap<PathBuf, Arc<dyn OsKekStore>>> {
    static STORES: OnceLock<Mutex<HashMap<PathBuf, Arc<dyn OsKekStore>>>> = OnceLock::new();
    STORES.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn install_os_kek_store(data_root: &Path, store: Arc<dyn OsKekStore>) {
    if let Ok(mut stores) = overrides().lock() {
        stores.insert(data_root.to_path_buf(), store);
    }
}

pub fn remove_os_kek_store(data_root: &Path) {
    if let Ok(mut stores) = overrides().lock() {
        stores.remove(data_root);
    }
}

#[must_use]
pub fn os_kek_store(data_root: &Path) -> Option<Arc<dyn OsKekStore>> {
    let installed = overrides()
        .lock()
        .ok()
        .and_then(|stores| stores.get(data_root).cloned());
    installed.or_else(platform_default)
}

#[cfg_attr(
    all(windows, not(any(test, feature = "test-support"))),
    allow(unreachable_code)
)]
fn platform_default() -> Option<Arc<dyn OsKekStore>> {
    #[cfg(all(windows, not(any(test, feature = "test-support"))))]
    return Some(Arc::new(Dpapi));
    auto_unlock_provider::installed().map(|p| Arc::new(Provider(p)) as Arc<dyn OsKekStore>)
}

#[cfg(any(test, feature = "test-support"))]
pub fn install_memory_os_kek(data_root: &Path) {
    install_os_kek_store(data_root, Arc::new(MemoryOsKek::default()));
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct MemoryOsKek {
    items: Mutex<HashMap<String, [u8; 32]>>,
}

#[cfg(any(test, feature = "test-support"))]
impl OsKekStore for MemoryOsKek {
    fn method(&self) -> &'static str {
        "keychain"
    }
    fn create(&self, id: &str) -> Result<Minted, IdentityError> {
        let kek = random_kek()?;
        let mut items = self.items.lock().map_err(|_| error("poisoned"))?;
        if items.contains_key(id) {
            return Err(error("duplicate item"));
        }
        items.insert(id.to_string(), *kek);
        Ok((kek, None))
    }
    fn open(&self, id: &str, _blob: Option<&[u8]>) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        let items = self.items.lock().map_err(|_| error("poisoned"))?;
        items
            .get(id)
            .map(|kek| Zeroizing::new(*kek))
            .ok_or_else(|| error(format!("the item for slot {id} is missing")))
    }
    fn discard(&self, id: &str) {
        if let Ok(mut items) = self.items.lock() {
            items.remove(id);
        }
    }
}
