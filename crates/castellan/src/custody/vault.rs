use std::collections::HashMap;
use std::path::PathBuf;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::custody::unlock::{UnlockMethod, UnlockMethods};
use insigne::DerivedKeyAttestation;
use personae::{Ed25519Keypair, Ed25519PublicKey, IdentityError, IdentityProvider};

pub use personae::vault::{
    CredentialLineage, ProfileId, ProfileSummary, ProtocolKey, PublicProfile, SlotSummary,
    UnlockTier,
};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretBytes")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum IdentitySlot {
    Direct {
        kind: String,
        payload: SecretBytes,
        lineage: CredentialLineage,
        unlock_tier: UnlockTier,
    },
    Bootstrap {
        kind: String,
        bootstrap: SecretBytes,
        state_dir: PathBuf,
        lineage: CredentialLineage,
        unlock_tier: UnlockTier,
    },
}

impl IdentitySlot {
    pub fn kind(&self) -> &str {
        match self {
            Self::Direct { kind, .. } | Self::Bootstrap { kind, .. } => kind,
        }
    }

    pub fn lineage(&self) -> CredentialLineage {
        match self {
            Self::Direct { lineage, .. } | Self::Bootstrap { lineage, .. } => *lineage,
        }
    }

    pub fn unlock_tier(&self) -> UnlockTier {
        match self {
            Self::Direct { unlock_tier, .. } | Self::Bootstrap { unlock_tier, .. } => *unlock_tier,
        }
    }
}

pub struct Profile {
    pub id: ProfileId,
    pub display_name: String,
    pub master: ProfileMaster,
    pub slots: SlotMap,
}

impl Profile {
    pub fn new(id: ProfileId, display_name: impl Into<String>, master: Ed25519Keypair) -> Self {
        Self {
            id,
            display_name: display_name.into(),
            master: master.into(),
            slots: SlotMap::new(),
        }
    }

    pub fn elsewhere(
        id: ProfileId,
        display_name: impl Into<String>,
        persona_master: Ed25519PublicKey,
    ) -> Self {
        Self {
            id,
            display_name: display_name.into(),
            master: ProfileMaster::Elsewhere(persona_master),
            slots: SlotMap::new(),
        }
    }

    pub fn has_slot(&self, key: &ProtocolKey) -> bool {
        self.slots.contains_key(key)
    }
}

pub trait IdentityStorage: Send + Sync {
    fn load_profile(&self, id: &ProfileId) -> Result<Profile, IdentityError>;

    fn save_profile(&self, profile: &Profile) -> Result<(), IdentityError>;

    fn delete_profile(&self, id: &ProfileId) -> Result<(), IdentityError>;

    fn list_profiles(&self) -> Result<Vec<ProfileSummary>, IdentityError>;

    fn unlock_methods(&self) -> UnlockMethods;

    fn lock(&self);

    fn is_locked(&self) -> bool;

    fn unlock(&self, method: UnlockMethod<'_>) -> Result<(), IdentityError>;

    fn change_passphrase(
        &self,
        _old: &[u8],
        _new: &[u8],
    ) -> Result<(), super::unlock::PassphraseChangeError> {
        Err(super::unlock::PassphraseChangeError::Unsupported)
    }

    fn enroll_passphrase(&self, _passphrase: &[u8]) -> Result<(), IdentityError> {
        Err(IdentityError::Backend(
            "this storage cannot enrol a passphrase".to_string(),
        ))
    }
}

pub(crate) fn public_profile_of(profile: &Profile) -> RetainedPublicProfile {
    let mut slots: Vec<RetainedSlotSummary> = profile
        .slots
        .iter()
        .map(|(key, slot)| RetainedSlotSummary {
            key: RetainedSlotKey {
                mod_id: key.mod_id.clone(),
                instance: key.instance.as_ref().map(|value| Box::new(value.clone())),
            },
            kind: slot.kind().to_owned(),
            lineage: slot.lineage(),
            unlock_tier: slot.unlock_tier(),
        })
        .collect();
    slots.sort_by(|a, b| a.key.cmp(&b.key));
    RetainedPublicProfile {
        id: profile.id.clone(),
        display_name: profile.display_name.clone(),
        master_public_key: profile.master.public_key(),
        persona_public_key: profile.master.persona_key(),
        slots,
    }
}

pub struct IdentityVault<S: IdentityStorage> {
    storage: S,
    current: Option<Profile>,
    public: RetainedPublicProfile,
}

impl<S: IdentityStorage> IdentityVault<S> {
    #[tracing::instrument(level = "debug", skip(storage), fields(?id))]
    pub fn open(storage: S, id: &ProfileId) -> Result<Self, IdentityError> {
        let current = storage.load_profile(id)?;
        Ok(Self::with_profile(storage, current))
    }

    pub fn with_profile(storage: S, profile: Profile) -> Self {
        Self {
            storage,
            public: public_profile_of(&profile),
            current: Some(profile),
        }
    }

    pub fn current_profile(&self) -> Result<&Profile, IdentityError> {
        self.current.as_ref().ok_or(IdentityError::Locked)
    }

    pub fn slot(&self, key: &ProtocolKey) -> Result<Option<&IdentitySlot>, IdentityError> {
        Ok(self.current_profile()?.slots.get(key))
    }

    pub fn profile_id(&self) -> &ProfileId {
        &self.public.id
    }

    pub fn public_profile(&self) -> &RetainedPublicProfile {
        &self.public
    }

    #[tracing::instrument(level = "debug", skip(self, slot), fields(?key))]
    pub fn add_slot(&mut self, key: ProtocolKey, slot: IdentitySlot) -> Result<(), IdentityError> {
        let current = self.current.as_mut().ok_or(IdentityError::Locked)?;
        current.slots.insert(key, slot);
        self.public = public_profile_of(current);
        self.storage.save_profile(current)
    }

    #[tracing::instrument(level = "debug", skip(self), fields(?key))]
    pub fn remove_slot(&mut self, key: &ProtocolKey) -> Result<bool, IdentityError> {
        let current = self.current.as_mut().ok_or(IdentityError::Locked)?;
        let removed = current.slots.remove(key).is_some();
        if removed {
            self.public = public_profile_of(current);
            self.storage.save_profile(current)?;
        }
        Ok(removed)
    }

    pub fn is_locked(&self) -> bool {
        self.current.is_none()
    }

    pub fn unlock_methods(&self) -> UnlockMethods {
        self.storage.unlock_methods()
    }

    pub fn change_passphrase(
        &self,
        old: &[u8],
        new: &[u8],
    ) -> Result<(), super::unlock::PassphraseChangeError> {
        if self.current.is_none() {
            return Err(super::unlock::PassphraseChangeError::Locked);
        }
        self.storage.change_passphrase(old, new)
    }

    pub fn enroll_passphrase(&self, passphrase: &[u8]) -> Result<(), IdentityError> {
        if self.current.is_none() {
            return Err(IdentityError::Locked);
        }
        self.storage.enroll_passphrase(passphrase)
    }

    #[tracing::instrument(level = "info", skip(self), fields(profile = %self.public.id.0))]
    pub fn lock(&mut self) -> Result<(), IdentityError> {
        if self.current.is_none() {
            return Ok(());
        }
        if !self.storage.unlock_methods().any() {
            return Err(IdentityError::Backend(
                "refusing to lock: no unlock method is available on this device".to_string(),
            ));
        }
        self.current = None;
        self.storage.lock();
        Ok(())
    }

    #[tracing::instrument(level = "info", skip_all, fields(profile = %self.public.id.0))]
    pub fn unlock(&mut self, method: UnlockMethod<'_>) -> Result<(), IdentityError> {
        if self.current.is_some() {
            return Ok(());
        }
        self.storage.unlock(method)?;
        match self.storage.load_profile(&self.public.id) {
            Ok(profile) => {
                self.public = public_profile_of(&profile);
                self.current = Some(profile);
                Ok(())
            },
            Err(error) => {
                self.storage.lock();
                Err(error)
            },
        }
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    #[tracing::instrument(level = "debug", skip(self), fields(?id))]
    pub fn switch_profile(&mut self, id: &ProfileId) -> Result<(), IdentityError> {
        if self.current.is_none() {
            return Err(IdentityError::Locked);
        }
        let next = self.storage.load_profile(id)?;
        self.public = public_profile_of(&next);
        self.current = Some(next);
        Ok(())
    }
}

impl<S: IdentityStorage> IdentityProvider for IdentityVault<S> {
    fn master_public_key(&self) -> Ed25519PublicKey {
        self.public.master_public_key
    }

    fn persona_public_key(&self) -> Ed25519PublicKey {
        self.public.persona_public_key
    }

    fn derive_keypair(&self, salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        Ok(self.current_profile()?.master.held()?.derive_child(salt))
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<DerivedKeyAttestation, IdentityError> {
        Ok(personae::attest_derived_key(
            self.current_profile()?.master.held()?,
            salt,
        ))
    }
}

mod profile_master;

pub use profile_master::ProfileMaster;

mod retained_public_profile;

pub use retained_public_profile::{RetainedPublicProfile, RetainedSlotKey, RetainedSlotSummary};

mod slot_map;

pub use slot_map::SlotMap;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod enrolled_profile_tests;

#[cfg(test)]
mod lock_tests;

#[cfg(test)]
mod public_view_tests;

mod memory;

pub use memory::InMemoryStorage;

mod adapters;
