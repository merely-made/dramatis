use std::fs;
use std::path::PathBuf;

use personae::PersonaId;
use uuid::Uuid;

use super::{DeviceId, KeyEpochId};

pub(super) fn temp_data_root(tag: &str) -> PathBuf {
    let dir = temp_data_root_without_store(tag);
    crate::custody::os_kek::install_memory_os_kek(&dir);
    dir
}

pub(super) fn temp_data_root_without_store(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mere-wallet-store-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

pub(super) fn fixture_master() -> personae::InMemoryProvider {
    personae::InMemoryProvider::from_seed([0x11; 32])
}

pub(super) fn fixture_root() -> super::PersonaChainRoot {
    use personae::IdentityProvider;
    super::PersonaChainRoot(fixture_master().master_public_key().to_bytes())
}

pub(super) fn fixture_persona() -> PersonaId {
    fixture_root().persona_id()
}

pub(super) fn fixture_device() -> DeviceId {
    DeviceId::from_uuid(Uuid::from_u128(0x2222))
}

pub(super) fn fixture_epoch() -> KeyEpochId {
    KeyEpochId(Uuid::from_u128(0x3333))
}
