use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use insigne::DerivedKeyAttestation;
use personae::PersonaId;
use personae::carry::DeviceId;
use personae::{
    Ed25519Keypair, Ed25519PublicKey, IdentityError, IdentityProvider, ProfileId, RetainedKeys,
};
use sporran::WalletEpochSealer;

use crate::custody::wallet::{epoch_sealer_for_persona, revoke_remote_auth_device};
use crate::custody::{IdentityStorage, IdentityVault, UnlockMethod, roster};
use tokio::sync::watch;

use crate::lock::VaultLockHolder;

use crate::view::{
    CarryView, IdentitySurfaceSnapshot, ProfileView, VaultLockView, VaultProtectionView,
    VaultView, load_carry_view,
};
use dramatis::intents::{
    CreateProfileIntentV1, DEVICE_REVOKE_INTENT, LockVaultIntentV1, PROFILE_CREATE_INTENT,
    PROFILE_SWITCH_INTENT, RevokeDeviceIntentV1, SwitchProfileIntentV1, VAULT_LOCK_INTENT,
    VAULT_UNLOCK_INTENT,
};

#[derive(Debug, thiserror::Error)]
pub enum IdentityIntentError {
    #[error("unknown identity intent")]
    UnknownIntent,
    #[error("invalid intent payload: {0}")]
    InvalidPayload(#[from] dramatis::intents::PayloadError),
    #[error("identity vault operation failed: {0}")]
    Identity(IdentityError),
    #[error("the vault is locked")]
    Locked,
    #[error("unlocking takes the resident's own surface; no intent carries the credential")]
    UnlockNativeOnly,
    #[error(
        "a persona id must be 1-64 characters of letters, digits, hyphen or underscore, so it \
         survives becoming a filename unchanged"
    )]
    InvalidProfileId,
    #[error("a persona name must be 1-256 printable characters")]
    InvalidProfileName,
    #[error("device revocation requires explicit confirmation")]
    DeviceRevocationConfirmationRequired,
    #[error("carry authority is not configured")]
    CarryUnavailable,
    #[error("device revocation failed ({0:?})")]
    DeviceRevocation(std::io::ErrorKind),
    #[error("vault command failed: {0}")]
    VaultCommand(String),
}

pub enum VaultCommandOutput {
    Text(String),
    Enrollment {
        target: String,
        script: String,
        confirmation: String,
    },
}

impl From<IdentityError> for IdentityIntentError {
    fn from(error: IdentityError) -> Self {
        match error {
            IdentityError::Locked => Self::Locked,
            error => Self::Identity(error),
        }
    }
}

pub use dramatis::receipts::*;

pub struct PersonaeHost<S: IdentityStorage> {
    vault: Arc<Mutex<IdentityVault<S>>>,
    data_root: Option<PathBuf>,
    vault_dir: Option<PathBuf>,
    protection: VaultProtectionView,
    lock: Arc<ResidentLock<S>>,
    retained: Mutex<Vec<Arc<RetainedKeys>>>,
    old_wallets: Vec<PathBuf>,
    carry: Mutex<Option<crate::custody::wallet::CarryStatus>>,
    device_label: Mutex<Option<String>>,
}

#[derive(Clone)]
struct KeptView {
    profiles: Vec<ProfileView>,
}

struct ResidentLock<S: IdentityStorage> {
    vault: Arc<Mutex<IdentityVault<S>>>,
    holders: Mutex<Vec<Arc<dyn VaultLockHolder>>>,
    state: watch::Sender<VaultLockView>,
    kept: Mutex<Option<KeptView>>,
    persisted: Mutex<Option<PathBuf>>,
    generation: AtomicU64,
}

impl<S: IdentityStorage + 'static> ResidentLock<S> {
    fn lock(&self) -> Result<(), IdentityError> {
        let mut vault = self.vault.lock().unwrap();
        if !vault.is_locked() {
            let kept = public_views(&vault).ok();
            vault.lock()?;
            self.generation.fetch_add(1, Ordering::SeqCst);
            let holders = self.holders.lock().unwrap().clone();
            for holder in &holders {
                holder.lock();
            }
            *self.kept.lock().unwrap() = kept;
        }
        let persistence = self
            .persisted
            .lock()
            .unwrap()
            .as_deref()
            .map(crate::custody::persist_lock)
            .transpose();
        self.state.send_replace(VaultLockView::Locked);
        if let Err(error) = persistence {
            tracing::error!(%error, "vault memory is locked; durable restart barrier failed");
            return Err(error);
        }
        tracing::info!("vault locked with its configured restart barrier");
        Ok(())
    }

    fn unlock(&self, method: UnlockMethod<'_>) -> Result<(), IdentityError> {
        let mut vault = self.vault.lock().unwrap();
        if !vault.is_locked() {
            return Ok(());
        }
        vault.unlock(method)?;
        self.generation.fetch_add(1, Ordering::SeqCst);
        let holders = self.holders.lock().unwrap().clone();
        for holder in &holders {
            let restored = match holder.key_profile() {
                Some(id) => vault.storage().load_profile(id).and_then(|profile| {
                    holder.unlock(&profile.master.provider()?)
                }),
                None => holder.unlock(&*vault),
            };
            if let Err(error) = restored {
                tracing::error!(holder = holder.name(), %error, "holder could not re-derive; relocking");
                for holder in &holders {
                    holder.lock();
                }
                if let Err(relock) = vault.lock() {
                    tracing::error!(%relock, "the vault could not relock");
                }
                return Err(error);
            }
        }
        *self.kept.lock().unwrap() = None;
        if let Some(dir) = self.persisted.lock().unwrap().as_deref() {
            if let Err(error) = crate::custody::clear_persisted_lock(dir) {
                for holder in &holders {
                    holder.lock();
                }
                vault.lock()?;
                self.generation.fetch_add(1, Ordering::SeqCst);
                self.state.send_replace(VaultLockView::Locked);
                if let Err(rollback) = crate::custody::persist_lock(dir) {
                    tracing::error!(%rollback, "unlock failed and the restart barrier could not be restored");
                }
                return Err(error);
            }
        }
        self.state.send_replace(VaultLockView::Unlocked);
        tracing::info!(holders = holders.len(), "vault unlocked");
        Ok(())
    }

    fn register(&self, holder: Arc<dyn VaultLockHolder>) {
        let vault = self.vault.lock().unwrap();
        if vault.is_locked() {
            holder.lock();
        }
        self.holders.lock().unwrap().push(holder);
    }
}

fn public_views<S: IdentityStorage>(vault: &IdentityVault<S>) -> io::Result<KeptView> {
    let profile = vault.current_profile().map_err(io::Error::other)?;
    let current_id = profile.id.0.clone();
    let mut profiles: Vec<_> = vault
        .storage()
        .list_profiles()
        .unwrap_or_default()
        .into_iter()
        .map(|summary| ProfileView {
            selected: summary.id == profile.id,
            id: summary.id.0,
            display_name: summary.display_name,
            slot_count: summary.slot_count,
            master_public_fingerprint: "unknown until profile is selected".to_string(),
        })
        .collect();

    let master_fingerprint = format!(
        "blake3:{}",
        blake3::hash(&profile.master.public_key().to_bytes()).to_hex()
    );
    if let Some(current) = profiles.iter_mut().find(|entry| entry.selected) {
        current.master_public_fingerprint = master_fingerprint.clone();
    } else {
        profiles.push(ProfileView {
            id: current_id.clone(),
            display_name: profile.display_name.clone(),
            selected: true,
            slot_count: profile.slots.len(),
            master_public_fingerprint: master_fingerprint,
        });
    }
    profiles.sort_by(|left, right| left.id.cmp(&right.id));

    Ok(KeptView { profiles })
}

fn bare_view<S: IdentityStorage>(vault: &IdentityVault<S>) -> KeptView {
    let public = vault.public_profile();
    KeptView {
        profiles: vec![ProfileView {
            id: public.id.0.clone(),
            display_name: public.display_name.clone(),
            selected: true,
            slot_count: public.slots.len(),
            master_public_fingerprint: format!(
                "blake3:{}",
                blake3::hash(&public.master_public_key.to_bytes()).to_hex()
            ),
        }],
    }
}

impl<S: IdentityStorage + 'static> PersonaeHost<S> {
    pub fn revoke_device(
        &self,
        request: RevokeDeviceIntentV1,
    ) -> Result<DeviceRevocationReceipt, IdentityIntentError> {
        if !request.confirmed {
            return Err(IdentityIntentError::DeviceRevocationConfirmationRequired);
        }
        self.ensure_unlocked()?;
        let data_root = self
            .data_root
            .as_deref()
            .ok_or(IdentityIntentError::CarryUnavailable)?;
        let outcome = revoke_remote_auth_device(data_root, DeviceId::from_uuid(request.device_id), self)
            .map_err(|error| IdentityIntentError::DeviceRevocation(error.kind()))?;
        Ok(DeviceRevocationReceipt {
            device_id: outcome.device_id.as_uuid().to_string(),
            already_revoked: outcome.already_revoked,
            rotated_personas: outcome
                .rotated_personas
                .into_iter()
                .map(|persona| persona.as_uuid().to_string())
                .collect(),
            refreshed_devices: outcome
                .refreshed_devices
                .into_iter()
                .map(|device| device.as_uuid().to_string())
                .collect(),
        })
    }

    pub fn snapshot(&self) -> std::io::Result<IdentitySurfaceSnapshot> {
        let vault = self.vault.lock().unwrap();
        let (lock, view) = match vault.is_locked() {
            true => (
                VaultLockView::Locked,
                self.lock
                    .kept
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| bare_view(&vault)),
            ),
            false => (VaultLockView::Unlocked, public_views(&vault)?),
        };
        drop(vault);

        let carry = match &self.data_root {
            Some(data_root) => load_carry_view(data_root)?,
            None => CarryView {
                unavailable: vec!["carry data root is not configured".to_string()],
                ..CarryView::default()
            },
        };

        Ok(IdentitySurfaceSnapshot {
            vault: VaultView {
                protection: self.protection,
                lock,
                profile_mismatch: None,
            },
            profiles: view.profiles,
            carry,
        })
    }
}

impl<S: IdentityStorage + 'static> IdentityProvider for PersonaeHost<S> {
    fn master_public_key(&self) -> Ed25519PublicKey {
        IdentityProvider::master_public_key(&*self.vault.lock().unwrap())
    }

    fn persona_public_key(&self) -> Ed25519PublicKey {
        IdentityProvider::persona_public_key(&*self.vault.lock().unwrap())
    }

    fn derive_keypair(&self, salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        self.vault.lock().unwrap().derive_keypair(salt)
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<DerivedKeyAttestation, IdentityError> {
        self.vault.lock().unwrap().attest_derived_key(salt)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "authority_lock_tests.rs"]
mod lock_tests;

mod credentials;

mod profiles;

mod lifecycle;
