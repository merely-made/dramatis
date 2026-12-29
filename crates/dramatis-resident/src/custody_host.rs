use std::path::{Path, PathBuf};
use std::sync::Arc;

use dramatis::authentication::PassphraseChangeFailureV1;
use dramatis::intents::{CreateProfileIntentV1, SwitchProfileIntentV1};
use castellan_client::custody::{
    CustodyRefusal, DeviceEntry, EpochKeyRequest, KeySource, PairingCall, PairingMade,
    PersonaDocuments, ReleasedDeviceKey,
    RefreshInstalled, ReleasedEpochKey, ReleasedSecret, ResidentStatus, SharedKeyAct,
    SharedKeyState, StationGrantRequest, TakenDocument,
};
pub use custody_wire::contract::{ReadingProof, SharedKeyEntry, SharedKeyOutcome};
pub use custody_wire::Bytes as ProofBytes;
use castellan_client::custody_payload::{PayloadRequest, PayloadResult};
use dramatis::view::{IdentitySurfaceSnapshot, VaultLockView};
use notochord::permits::{Access, Permit};
use personae::recovery_phrase::RecoveryPhrase;
use personae::{IdentityError, IdentityProvider, PersonaId, ProfileId, RetainedKeys};

use crate::identity_ui::NativeIdentityUi;

mod device_keys;
#[cfg(feature = "in-process-custody")]
pub mod in_process;
pub mod remote;

pub use device_keys::ResidentDeviceKeys;

pub trait LockHolder: Send + Sync {
    fn name(&self) -> &str;

    fn key_profile(&self) -> Option<&ProfileId> {
        None
    }

    fn lock(&self);

    fn unlock(&self, vault: &dyn IdentityProvider) -> Result<(), IdentityError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersonaKeys {
    pub root: [u8; 32],
    pub persona: [u8; 32],
}

pub enum VaultOutput {
    Text(String),
    Enrollment {
        target: String,
        script: String,
        confirmation: String,
    },
}

pub trait ResidentCustody: IdentityProvider + Send + Sync + 'static {
    fn custody_epoch(
        &self,
    ) -> Result<Option<castellan_client::custody::CustodyEpoch>, CustodyRefusal> {
        Ok(None)
    }
    fn snapshot(&self) -> std::io::Result<IdentitySurfaceSnapshot>;
    fn wallet_dir(&self) -> Option<std::path::PathBuf> {
        None
    }
    fn wallet_carry(&self) -> Option<String> {
        None
    }
    fn device_label(&self) -> Option<String> {
        None
    }
    fn name_device(&self, _label: Option<String>) {}
    fn application_status(
        &self,
        wallet_root: Option<&Path>,
    ) -> Result<ResidentStatus, CustodyRefusal> {
        let custody_epoch = self.custody_epoch()?;
        let snapshot = self.snapshot().map_err(|error| CustodyRefusal::Failed {
            reason: error.to_string(),
        })?;
        let unlocked = snapshot.vault.lock == VaultLockView::Unlocked && snapshot.vault.profile_mismatch.is_none();
        let status = ResidentStatus {
            lock: snapshot.vault.lock,
            protection: snapshot.vault.protection,
            profile: snapshot.profiles.into_iter().find(|profile| profile.selected)
                .map(|profile| ProfileId(profile.id)),
            persona_public_key: unlocked.then(|| self.persona_public_key().to_bytes()),
            root_public_key: unlocked
                .then(|| self.master_public_key())
                .filter(|root| *root != self.persona_public_key())
                .map(|root| root.to_bytes()),
            wallet_public_key: if unlocked {
                self.root_public_key(KeySource::Wallet, None).ok()
            } else {
                None
            },
            wallet_root: wallet_root.map(Path::to_owned),
            custody_epoch,
            wallet_carry: self.wallet_carry(),
            profile_mismatch: snapshot.vault.profile_mismatch,
        };
        if self.custody_epoch()? != status.custody_epoch {
            return Err(CustodyRefusal::Refused {
                reason: "custody changed during status observation".into(),
            });
        }
        Ok(status)
    }
    fn is_locked(&self) -> bool;
    /// Refuses while the open profile is not the one this process was asked for.
    fn settled(&self) -> Result<(), CustodyRefusal> {
        Ok(())
    }
    fn lock_state(&self) -> tokio::sync::watch::Receiver<VaultLockView>;
    fn lock_vault(&self) -> Result<(), String>;
    fn unlock_with_passphrase(&self, passphrase: &[u8]) -> Result<(), String>;
    fn unlock_with_presence(&self, ui: &dyn NativeIdentityUi) -> Option<Result<(), String>> {
        let _ = ui;
        None
    }
    fn register_lock_holder(&self, holder: Arc<dyn LockHolder>);
    fn retained_keys(&self, salts: &[Vec<u8>]) -> Result<Arc<RetainedKeys>, IdentityError>;
    fn current_profile_id(&self) -> ProfileId;
    fn has_profile(&self, profile: &ProfileId) -> Result<bool, IdentityError>;
    fn apply_intent(&self, intent: &str, payload: &[u8]) -> Result<(), String>;
    fn switch_profile(&self, intent: SwitchProfileIntentV1) -> Result<(), String>;
    fn create_profile(&self, intent: CreateProfileIntentV1) -> Result<(), String>;
    fn seat_persona(&self, profile: &ProfileId, display_name: &str, phrase: &RecoveryPhrase) -> Result<[u8; 32], CustodyRefusal> {
        let _ = (profile, display_name, phrase);
        Err(CustodyRefusal::Refused { reason: "this custody host makes no persona from words".into() })
    }
    fn release(&self, source: KeySource, profile: Option<&ProfileId>, salts: &[Vec<u8>]) -> Result<([u8; 32], Vec<ReleasedSecret>), CustodyRefusal>;
    fn attest(&self, source: KeySource, profile: Option<&ProfileId>, salt: &[u8]) -> Result<insigne::DerivedKeyAttestation, CustodyRefusal>;
    fn sign(&self, source: KeySource, profile: Option<&ProfileId>, salt: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal>;
    fn sign_delegation(&self, audience: &str, salt: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal>;
    fn sign_reading_grant(
        &self,
        _proof: ReadingProof,
        _grant: insigne::delegation::DelegationCertificate,
    ) -> Result<insigne::delegation::SignedDelegationCertificate, CustodyRefusal> {
        Err(CustodyRefusal::NotServed)
    }
    fn sign_named_delegation(&self, _profile: &ProfileId, _audience: &str, _salt: &[u8], _message: &[u8])
        -> Result<([u8; 32], Vec<u8>), CustodyRefusal> { Err(CustodyRefusal::NotReleasable) }
    fn root_public_key(&self, source: KeySource, profile: Option<&ProfileId>) -> Result<[u8; 32], CustodyRefusal>;
    fn persona_keys(&self, profile: Option<&ProfileId>) -> Result<PersonaKeys, CustodyRefusal> {
        let root = self.root_public_key(KeySource::Persona, profile)?;
        Ok(PersonaKeys { root, persona: root })
    }
    fn vault_command(&self, profile: &ProfileId, command: &str, args: &[String]) -> Result<VaultOutput, CustodyRefusal>;
    fn change_passphrase(&self, old: &[u8], new: &[u8]) -> Result<(), PassphraseChangeFailureV1>;
    fn epoch_keys(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, requests: &[EpochKeyRequest]) -> Result<Vec<ReleasedEpochKey>, CustodyRefusal>;
    fn device_carrier_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<ReleasedDeviceKey, CustodyRefusal>;
    fn device_agreement_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<ReleasedDeviceKey, CustodyRefusal>;
    fn device_author_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<[u8; 32], CustodyRefusal>;
    fn device_author_sign(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal>;
    /// This machine's own permission over all of the persona's shared data, given only
    /// where the main key is held. Other machines' permissions are narrowed from it.
    fn shared_data_permit(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8], access: Access) -> Result<Permit, CustodyRefusal> {
        let _ = (wallet_root, persona, device_label, label, access);
        Err(CustodyRefusal::Refused { reason: "this custody host gives no permissions".into() })
    }
    fn unassociated_key(&self, owner: &str) -> Result<[u8; 32], CustodyRefusal> {
        let _ = owner;
        Err(CustodyRefusal::Refused { reason: "this custody host holds no unassociated keys".into() })
    }
    fn unassociated_sign(&self, owner: &str, public_key: [u8; 32], message: &[u8]) -> Result<[u8; 64], CustodyRefusal> {
        let _ = (owner, public_key, message);
        Err(CustodyRefusal::Refused { reason: "this custody host holds no unassociated keys".into() })
    }
    fn shared_key(&self, profile: Option<&ProfileId>, salt: &[u8], act: &SharedKeyAct) -> Result<SharedKeyState, CustodyRefusal> {
        let _ = (profile, salt, act);
        Err(CustodyRefusal::Refused { reason: "this custody host keeps no shared keys".into() })
    }
    /// Every key the persona's machines share that is held here, each with its sealed copy.
    fn shared_keys(&self, wallet_root: &Path, persona: PersonaId) -> Result<Vec<SharedKeyEntry>, CustodyRefusal> {
        let _ = (wallet_root, persona);
        Err(CustodyRefusal::Refused { reason: "this custody host keeps no shared keys".into() })
    }
    /// Takes a sealed copy made on another of the persona's machines.
    fn take_shared_key(&self, wallet_root: &Path, persona: PersonaId, copy: &[u8]) -> Result<SharedKeyOutcome, CustodyRefusal> {
        let _ = (wallet_root, persona, copy);
        Err(CustodyRefusal::Refused { reason: "this custody host keeps no shared keys".into() })
    }
    fn roster_device_id(&self, wallet_root: &Path) -> Result<Option<uuid::Uuid>, CustodyRefusal>;
    fn documents(&self, wallet_root: &Path, persona: Option<PersonaId>) -> Result<PersonaDocuments, CustodyRefusal>;
    fn publish_device_entries(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, entries: &[DeviceEntry]) -> Result<PersonaDocuments, CustodyRefusal>;
    fn take_persona_document(&self, wallet_root: &Path, document: &str) -> Result<TakenDocument, CustodyRefusal> {
        let _ = (wallet_root, document);
        Err(CustodyRefusal::Refused { reason: "this custody host takes no persona document".into() })
    }
    fn pairing(&self, step: PairingCall) -> Result<PairingMade, CustodyRefusal> {
        let _ = step;
        Err(CustodyRefusal::Refused { reason: "this custody host holds no pairing".into() })
    }
    fn station_grant(&self, wallet_root: &Path, request: &StationGrantRequest, issuer: [u8; 32]) -> Result<personae::carry::DeviceGrantSet, CustodyRefusal>;
    fn revoke_device(&self, wallet_root: &Path, device: uuid::Uuid) -> Result<personae::carry::RemoteAuthRevocationOutcome, CustodyRefusal>;
    fn make_refresh(&self, device: uuid::Uuid) -> Result<Vec<u8>, CustodyRefusal> {
        let _ = device;
        Err(CustodyRefusal::Refused { reason: "this custody host makes no refresh".into() })
    }
    fn install_refresh(&self, message: &[u8]) -> Result<RefreshInstalled, CustodyRefusal> {
        let _ = message;
        Err(CustodyRefusal::Refused { reason: "this custody host takes no refresh".into() })
    }
    fn wallet_public(&self, wallet_root: &Path) -> Result<WalletPublic, CustodyRefusal>;
    fn payload(&self, wallet_root: &Path, persona: PersonaId, request: PayloadRequest, scope: Vec<u8>) -> Result<PayloadResult, CustodyRefusal>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct WalletPublic {
    pub personas: Vec<PersonaId>,
    pub roster: Option<sporran::DeviceRoster>,
}

pub trait PersonaIndex: Send + Sync {
    fn personas(&self) -> Result<Vec<PersonaId>, String>;
}

pub struct CustodyPersonas {
    pub custody: Arc<dyn ResidentCustody>,
    pub wallet_root: PathBuf,
}

impl PersonaIndex for CustodyPersonas {
    fn personas(&self) -> Result<Vec<PersonaId>, String> {
        self.custody.wallet_public(&self.wallet_root).map(|public| public.personas).map_err(|refusal| format!("custody refused the persona index: {refusal:?}"))
    }
}

pub async fn resolve_persona(index: Arc<dyn PersonaIndex>, explicit: Option<PersonaId>) -> Result<PersonaId, String> {
    if let Some(persona) = explicit {
        return Ok(persona);
    }
    let personas = tokio::task::spawn_blocking(move || index.personas()).await.map_err(|error| error.to_string())??;
    match personas.as_slice() {
        [only] => Ok(*only),
        [] => Err("no persona wallet exists in custody yet; pair this device first, or name a persona".into()),
        _ => Err(format!(
            "several personas live in custody's wallet; name one of: {}",
            personas.iter().map(|persona| persona.as_uuid().to_string()).collect::<Vec<_>>().join(", ")
        )),
    }
}

pub(crate) fn wire_entries(entries: &[DeviceEntry]) -> Vec<custody_wire::DeviceEntry> {
    let service = |service: &castellan_client::custody::DeviceService| custody_wire::DeviceService {
        carrier: service.carrier.clone(),
        kind: service.kind.clone(),
        endpoint: service.endpoint.clone(),
    };
    entries
        .iter()
        .map(|entry| custody_wire::DeviceEntry {
            label: entry.label.clone(),
            author: entry.author,
            carrier: entry.carrier,
            agree: entry.agree,
            services: entry.services.iter().map(service).collect(),
        })
        .collect()
}

pub(crate) fn refusal(code: &str) -> CustodyRefusal {
    match code {
        "locked" => CustodyRefusal::Locked,
        "no-wallet" => CustodyRefusal::NoWallet,
        "no-persona" => CustodyRefusal::NoPersona,
        "no-master" => CustodyRefusal::no_main_key(),
        "operation-or-scope" | "operation-denied" => CustodyRefusal::NotReleasable,
        "words-refused" => CustodyRefusal::Refused {
            reason: "these are not 12 words that belong together".into(),
        },
        "profile-refused" => CustodyRefusal::Refused {
            reason: "that profile name is taken, or this machine already has that persona".into(),
        },
        "clock-behind" => CustodyRefusal::Refused {
            reason: "this machine's clock is behind what it has already signed".into(),
        },
        "root-replaced" => CustodyRefusal::Refused {
            reason: "this persona was restored elsewhere, and this machine no longer signs for it".into(),
        },
        "shared-key-missing" => CustodyRefusal::Refused {
            reason: "this machine has not been passed that key yet".into(),
        },
        "shared-key-no-epoch" => CustodyRefusal::Refused {
            reason: "that key is sealed for machines that stayed after this one left".into(),
        },
        "no-device-identity" => CustodyRefusal::Refused {
            reason: "this machine has no device name yet: set the app's device label".into(),
        },
        other => CustodyRefusal::Refused {
            reason: format!("the custodian refused: {other}"),
        },
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_persons_no_is_told_apart_from_a_missing_main_key() {
        assert!(super::refusal("no-master").is_no_main_key());
        for other in ["consent-denied", "consent-unavailable", "locked", "operation-denied"] {
            assert!(!super::refusal(other).is_no_main_key(), "{other}");
        }
    }
}
