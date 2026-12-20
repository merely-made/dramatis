use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use personae::{SealedRecordStorage, StartupUnlockMode};
use serde::de::IgnoredAny;
use sporran::wallet_store::{
    identity_auto_unlock_root_path, identity_dir, identity_seed_path, local_device_identity_path,
};
use zeroize::Zeroizing;

use super::padlock_file::{padlock_error, read_padlock, remove_padlock, write_padlock};
use super::secrets::{io_backend_error, looks_like_sealed_record, wallet_startup_unlock_mode};
use crate::custody::os_kek::{OsKekStore, new_slot_id, os_kek_store};
use crate::custody::padlock::{Argon2Params, NewSlot, Padlock, SlotInfo, SlotInput, SlotKind};
use crate::custody::startup_unlock::refuse_if_persisted;
use crate::custody::{auto_unlock_provider, load_existing_auto_unlock_root};

pub const WALLET_PADLOCK_FILENAME: &str = "wallet-root.padlock";

pub(super) type Root = Zeroizing<[u8; 32]>;

#[must_use]
pub fn wallet_padlock_path(data_root: &Path) -> PathBuf {
    identity_dir(data_root).join(WALLET_PADLOCK_FILENAME)
}

fn sessions() -> &'static Mutex<HashMap<PathBuf, Root>> {
    static SESSIONS: OnceLock<Mutex<HashMap<PathBuf, Root>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn session_active(data_root: &Path) -> bool {
    sessions()
        .lock()
        .map(|s| s.contains_key(data_root))
        .unwrap_or(false)
}

pub(super) fn set_session(data_root: &Path, root: Root) {
    if let Ok(mut s) = sessions().lock() {
        s.insert(data_root.to_path_buf(), root);
    }
}

pub(super) fn clear_session(data_root: &Path) {
    if let Ok(mut s) = sessions().lock() {
        s.remove(data_root);
    }
}

pub enum WalletUnlock<'a> {
    Os,
    Passphrase(&'a str),
}

pub(super) fn records_open(data_root: &Path, root: &[u8; 32]) -> bool {
    let store = SealedRecordStorage::open_with_key(data_root, *root);
    for path in [
        identity_seed_path(data_root),
        local_device_identity_path(data_root),
    ] {
        if path.is_file() && looks_like_sealed_record(&path) {
            let Ok(relative) = path.strip_prefix(data_root) else {
                return false;
            };
            return matches!(store.load_record::<IgnoredAny>(relative), Ok(Some(_)));
        }
    }
    true
}

pub(super) fn split_kid(kid: &str) -> (&str, &str) {
    kid.split_once('/').unwrap_or((kid, ""))
}

pub(super) fn os_slots<'a>(
    padlock: &'a Padlock,
    store: &'a dyn OsKekStore,
) -> impl Iterator<Item = SlotInfo> + 'a {
    padlock
        .slots()
        .into_iter()
        .filter(move |s| s.kind == SlotKind::Kek && split_kid(&s.kid).0 == store.method())
}

pub(super) fn open_os_slot(
    data_root: &Path,
    padlock: &Padlock,
) -> io::Result<Option<(Root, String, Root)>> {
    let Some(store) = os_kek_store(data_root) else {
        return Ok(None);
    };
    let mut last = None;
    for slot in os_slots(padlock, &*store) {
        let kek = match store.open(split_kid(&slot.kid).1, slot.os_blob.as_deref()) {
            Ok(kek) => kek,
            Err(error) => {
                last = Some(io_backend_error(error));
                continue;
            },
        };
        let input = SlotInput::Kek {
            kid: &slot.kid,
            kek: &kek,
        };
        match padlock.unlock(&input, |root| records_open(data_root, root)) {
            Ok(root) => return Ok(Some((root, slot.kid, kek))),
            Err(error) => last = Some(padlock_error(error)),
        }
    }
    last.map_or(Ok(None), Err)
}

pub(super) fn open(
    data_root: &Path,
    padlock: &Padlock,
    how: &WalletUnlock<'_>,
) -> io::Result<Option<Root>> {
    let verify = |root: &[u8; 32]| records_open(data_root, root);
    match how {
        WalletUnlock::Passphrase(phrase) => {
            match padlock.unlock(&SlotInput::Passphrase(phrase), verify) {
                Ok(root) => Ok(Some(root)),
                Err(crate::custody::padlock::PadlockError::NoMatchingSlot) => Ok(None),
                Err(error) => Err(padlock_error(error)),
            }
        },
        WalletUnlock::Os => Ok(open_os_slot(data_root, padlock)?.map(|(root, _, _)| root)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Access {
    Create,
    Existing,
}

pub(super) fn local_root(data_root: &Path, access: Access) -> io::Result<Option<Root>> {
    if let Some(root) = sessions()
        .lock()
        .ok()
        .and_then(|s| s.get(data_root).cloned())
    {
        return Ok(Some(root));
    }
    match wallet_startup_unlock_mode(data_root) {
        StartupUnlockMode::AutoOs => auto_root(data_root, access),
        StartupUnlockMode::Prompt | StartupUnlockMode::Locked => Ok(None),
    }
}

pub(super) fn auto_root(data_root: &Path, access: Access) -> io::Result<Option<Root>> {
    let path = wallet_padlock_path(data_root);
    refuse_if_persisted(&path).map_err(io_backend_error)?;
    if let Some(padlock) = read_padlock(&path)? {
        return open(data_root, &padlock, &WalletUnlock::Os);
    }
    let legacy = identity_auto_unlock_root_path(data_root);
    if legacy.exists() {
        return load_existing_auto_unlock_root(legacy)
            .map(|root| root.map(Zeroizing::new))
            .map_err(io_backend_error);
    }
    if access == Access::Existing {
        return Ok(None);
    }
    let Some(store) = os_kek_store(data_root) else {
        return Ok(None);
    };
    let root = random_root()?;
    create_padlock(data_root, &root, Some(&*store), None)?;
    Ok(Some(root))
}

fn random_root() -> io::Result<Root> {
    let mut root = Zeroizing::new([0u8; 32]);
    getrandom::fill(root.as_mut()).map_err(|_| io::Error::other("root randomness unavailable"))?;
    Ok(root)
}

pub(super) fn next_pass_kid(padlock: Option<&Padlock>) -> String {
    let taken: Vec<String> = padlock
        .map(|p| p.slots().into_iter().map(|s| s.kid).collect())
        .unwrap_or_default();
    (1..)
        .map(|n| format!("pass/{n}"))
        .find(|kid| !taken.contains(kid))
        .unwrap_or_default()
}

fn create_padlock(
    data_root: &Path,
    root: &[u8; 32],
    store: Option<&dyn OsKekStore>,
    passphrase: Option<&str>,
) -> io::Result<()> {
    let id = new_slot_id().map_err(io_backend_error)?;
    let os = store
        .map(|store| store.create(&id).map(|minted| (store, minted)))
        .transpose()
        .map_err(io_backend_error)?;
    let result = (|| {
        let kid = os
            .as_ref()
            .map(|(store, _)| format!("{}/{id}", store.method()));
        let pass_kid = next_pass_kid(None);
        let mut padlock = match (&os, &kid) {
            (Some((_, (kek, blob))), Some(kid)) => {
                let first = NewSlot::Kek {
                    kid,
                    kek,
                    os_blob: blob.as_deref(),
                };
                Padlock::create(root, &first).map_err(padlock_error)?
            },
            _ => {
                let phrase =
                    passphrase.ok_or_else(|| io::Error::other("a padlock needs a slot"))?;
                let first = NewSlot::Passphrase {
                    kid: &pass_kid,
                    passphrase: phrase,
                    params: Argon2Params::DEFAULT,
                };
                Padlock::create(root, &first).map_err(padlock_error)?
            },
        };
        if let (Some(phrase), Some((_, (kek, _))), Some(kid)) = (passphrase, &os, &kid) {
            let with = SlotInput::Kek { kid, kek };
            let new = NewSlot::Passphrase {
                kid: &pass_kid,
                passphrase: phrase,
                params: Argon2Params::DEFAULT,
            };
            padlock
                .add_slot(&with, |r| r == root, &new)
                .map_err(padlock_error)?;
        }
        write_padlock(&wallet_padlock_path(data_root), &padlock, |staged| {
            let opened = match (&os, &kid) {
                (Some((_, (kek, _))), Some(kid)) => {
                    staged.unlock(&SlotInput::Kek { kid, kek }, |r| r == root)
                },
                _ => staged.unlock(
                    &SlotInput::Passphrase(passphrase.unwrap_or_default()),
                    |r| r == root,
                ),
            };
            opened.map(drop).map_err(padlock_error)
        })
    })();
    if result.is_err()
        && let Some((store, _)) = &os
    {
        store.discard(&id);
    }
    result
}

pub fn create_wallet_padlock_with_passphrase(data_root: &Path, passphrase: &str) -> io::Result<()> {
    let path = wallet_padlock_path(data_root);
    if path.try_exists()?
        || read_padlock(&path)?.is_some()
        || identity_auto_unlock_root_path(data_root).try_exists()?
        || [
            identity_seed_path(data_root),
            local_device_identity_path(data_root),
        ]
        .iter()
        .any(|path| looks_like_sealed_record(path))
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the wallet already has a root or sealed identity records",
        ));
    }
    let root = random_root()?;
    create_padlock(data_root, &root, None, Some(passphrase))?;
    set_session(data_root, root);
    Ok(())
}

pub fn unlock_wallet_with_passphrase(data_root: &Path, passphrase: &str) -> io::Result<bool> {
    let Some(padlock) = read_padlock(&wallet_padlock_path(data_root))? else {
        return Ok(false);
    };
    let Some(root) = open(data_root, &padlock, &WalletUnlock::Passphrase(passphrase))? else {
        return Ok(false);
    };
    set_session(data_root, root);
    Ok(true)
}

pub(super) fn existing_padlock(data_root: &Path) -> io::Result<Padlock> {
    read_padlock(&wallet_padlock_path(data_root))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the wallet has no padlock"))
}

pub fn with_wallet_unlocked<T>(
    data_root: &Path,
    with: &WalletUnlock<'_>,
    f: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let root = match with {
        WalletUnlock::Os => auto_root(data_root, Access::Create)?,
        WalletUnlock::Passphrase(_) => open(data_root, &existing_padlock(data_root)?, with)?,
    }
    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the wallet does not open that way"))?;
    let previous = sessions()
        .lock()
        .ok()
        .and_then(|mut s| s.insert(data_root.to_path_buf(), root));
    let outcome = f();
    match previous {
        Some(previous) => set_session(data_root, previous),
        None => clear_session(data_root),
    }
    outcome
}

pub fn seal_legacy_wallet_secrets(data_root: &Path, with: &WalletUnlock<'_>) -> io::Result<Vec<PathBuf>> {
    with_wallet_unlocked(data_root, with, || super::at_rest::migrate_legacy_wallet_secrets(data_root))
}

pub fn migrate_wallet_root_to_padlock(
    data_root: &Path,
    passphrase: Option<&str>,
) -> io::Result<()> {
    let path = wallet_padlock_path(data_root);
    if read_padlock(&path)?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the wallet already has a padlock",
        ));
    }
    let legacy = identity_auto_unlock_root_path(data_root);
    if !legacy.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the wallet has no legacy root",
        ));
    }
    let store = os_kek_store(data_root)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no OS store here"))?;
    let root = load_existing_auto_unlock_root(&legacy)
        .map_err(io_backend_error)?
        .map(Zeroizing::new)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "the legacy root cannot be opened here",
            )
        })?;
    if !records_open(data_root, &root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the legacy root does not open the wallet's records",
        ));
    }
    create_padlock(data_root, &root, Some(&*store), passphrase)?;
    let check = auto_reopen(data_root, &root);
    let retired = check.and_then(|()| retire_legacy_root(&legacy));
    if let Err(error) = retired {
        if let Ok(Some(padlock)) = read_padlock(&path) {
            for slot in os_slots(&padlock, &*store) {
                store.discard(split_kid(&slot.kid).1);
            }
        }
        remove_padlock(&path)?;
        return Err(error);
    }
    Ok(())
}

fn auto_reopen(data_root: &Path, root: &[u8; 32]) -> io::Result<()> {
    let padlock = existing_padlock(data_root)?;
    match open(data_root, &padlock, &WalletUnlock::Os)? {
        Some(opened) if *opened == *root => Ok(()),
        _ => Err(io::Error::other(
            "the new padlock did not reopen to the legacy root",
        )),
    }
}

fn retire_legacy_root(legacy: &Path) -> io::Result<()> {
    #[derive(serde::Deserialize)]
    struct Marker {
        account: String,
    }
    let account = std::fs::read(legacy)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Marker>(&bytes).ok())
        .map(|marker| marker.account);
    std::fs::remove_file(legacy)?;
    if let (Some(account), Some(provider)) = (account, auto_unlock_provider::installed()) {
        provider.discard(&account);
    }
    Ok(())
}

#[path = "root_slots.rs"]
mod slots;
pub use slots::{
    add_wallet_os_slot, add_wallet_passphrase_slot, change_wallet_passphrase,
    remove_wallet_padlock_slot, wallet_padlock_slots,
};

#[cfg(test)]
#[path = "root_tests.rs"]
mod tests;
