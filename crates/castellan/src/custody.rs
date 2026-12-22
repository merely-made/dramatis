mod auto_unlock_provider;
pub mod bootstrap;
pub mod os_kek;
pub mod padlock;
#[cfg(feature = "wallet")]
pub mod phrase;
pub mod passphrase_root;
pub mod passphrase_storage;
mod profile_wire;
pub mod roster;
pub mod sealed_profile_storage;
pub mod sealed_provider;
#[cfg(feature = "ssh-ca")]
pub mod ssh_face;
#[cfg(feature = "ssh-ca")]
pub mod ssh_krl;
#[cfg(feature = "ssh-ca")]
pub mod ssh_mint;
pub mod startup_unlock;
pub mod unlock;
pub mod vault;
#[cfg(feature = "keeper")]
pub(crate) mod vault_commands;
#[cfg(feature = "wallet")]
pub mod wallet;

pub use passphrase_root::{
    PassphraseWrappedRoot, change_passphrase, load_passphrase_root, passphrase_root_exists,
    save_passphrase_root, unwrap_vault_root, wrap_vault_root,
};
pub use passphrase_storage::PassphraseEncryptedStorage;
pub use roster::{OpenedVault, open_shared};
pub use sealed_profile_storage::{AUTO_UNLOCK_ROOT_FILE, SealedProfileStorage};
pub use sealed_provider::SealedIdentityProvider;
pub use auto_unlock_provider::{
    AutoUnlockRootProvider, install_auto_unlock_provider, remove_auto_unlock_provider,
};
pub use startup_unlock::{
    PERSISTED_LOCK_FILE, auto_unlock_backend_available, clear_persisted_lock,
    load_existing_auto_unlock_root, load_existing_auto_unlock_root_after_presence,
    load_or_create_auto_unlock_root, lock_persisted, persist_lock,
};
pub use unlock::{OsPresence, UnlockMethod, UnlockMethods};
pub use vault::{
    IdentitySlot, IdentityStorage, IdentityVault, InMemoryStorage, Profile, ProfileMaster,
    SecretBytes, SlotMap,
};

pub use unlock::PassphraseChangeError;

mod atomic_secret_file;

#[cfg(test)]
mod passphrase_change_tests;
