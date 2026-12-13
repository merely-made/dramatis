// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Djinn's one view of custody (custody isolation plan, H2).
//!
//! Every vault use in Djinn goes through [`ResidentCustody`]: public reads,
//! lock and unlock, profile intents, root and root-derived acts, the
//! wallet's epochs and grants, and retained-payload sealing. A production build has exactly one implementation,
//! [`remote::RemoteHost`], a client of the independently launched
//! custodian; it links no castellan and opens no vault. The
//! `in-process-custody` feature adds [`in_process`], Castellan's host in
//! this process, for the test suites and receipt hosts that predate the
//! custodian. It is never a fallback: a build either has the feature or it
//! does not, and the resident never chooses it because a custodian refused.
//!
//! Releases hand Djinn derived keys only, each checked against its
//! attestation; a root never crosses. Acts that must not release their key
//! (`sign`, `attest`) are performed where the key is.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dramatis::authentication::PassphraseChangeFailureV1;
use dramatis::intents::{CreateProfileIntentV1, SwitchProfileIntentV1};
use castellan_client::custody::{
    CustodyRefusal, DeviceEntry, EpochKeyRequest, KeySource, PairingCall, PairingMade,
    PersonaDocuments, ReleasedDeviceKey,
    RefreshInstalled, ReleasedEpochKey, ReleasedSecret, ResidentStatus, StationGrantRequest,
    TakenDocument,
};
use castellan_client::custody_payload::{PayloadRequest, PayloadResult};
use dramatis::view::{IdentitySurfaceSnapshot, VaultLockView};
use personae::{IdentityError, IdentityProvider, PersonaId, ProfileId, RetainedKeys};

use crate::identity_ui::NativeIdentityUi;

mod device_keys;
#[cfg(feature = "in-process-custody")]
pub mod in_process;
pub mod remote;

pub use device_keys::ResidentDeviceKeys;

/// Something in Djinn that keeps keys derived from the vault. It forgets
/// them when the custodian reports a lock (or is lost) and re-derives them
/// through the custodian after an unlock.
pub trait LockHolder: Send + Sync {
    /// What the log calls it.
    fn name(&self) -> &str;

    /// The persona that sealed this holder's data, when fixed.
    fn key_profile(&self) -> Option<&ProfileId> {
        None
    }

    /// Drop every vault-derived key now.
    fn lock(&self);

    /// Re-derive the keys from the identity just unlocked. An error leaves
    /// the holder locked.
    fn unlock(&self, vault: &dyn IdentityProvider) -> Result<(), IdentityError>;
}

/// What a terminal vault command answered: public text or CA installation
/// material, never a secret.
pub enum VaultOutput {
    Text(String),
    Enrollment {
        target: String,
        script: String,
        confirmation: String,
    },
}

/// Custody, as Djinn reaches it.
pub trait ResidentCustody: IdentityProvider + Send + Sync + 'static {
    /// None identifies a legacy/test host without authoritative transition
    /// evidence. A private consumer must not upgrade it to a synthetic epoch.
    fn custody_epoch(
        &self,
    ) -> Result<Option<castellan_client::custody::CustodyEpoch>, CustodyRefusal> {
        Ok(None)
    }
    /// The public identity read model, answerable while locked.
    fn snapshot(&self) -> std::io::Result<IdentitySurfaceSnapshot>;
    /// The wallet this host holds in-process, beside its vault (D24). A
    /// custodian holds its own and names none here.
    fn wallet_dir(&self) -> Option<std::path::PathBuf> {
        None
    }
    /// Why a persona was or was not carried into this host's wallet (D25).
    fn wallet_carry(&self) -> Option<String> {
        None
    }
    /// The name the resident's setting gives this machine; it mints the
    /// device identity when there is none (persona document D97).
    fn device_label(&self) -> Option<String> {
        None
    }
    /// Set [`Self::device_label`] from the resident's settings.
    fn name_device(&self, _label: Option<String>) {}
    /// Public identity for an application opening a custody session.
    fn application_status(
        &self,
        wallet_root: Option<&Path>,
    ) -> Result<ResidentStatus, CustodyRefusal> {
        let custody_epoch = self.custody_epoch()?;
        let snapshot = self.snapshot().map_err(|error| CustodyRefusal::Failed {
            reason: error.to_string(),
        })?;
        // A profile mismatch keeps identity pending: no keys are named.
        let unlocked = snapshot.vault.lock == VaultLockView::Unlocked && snapshot.vault.profile_mismatch.is_none();
        let status = ResidentStatus {
            lock: snapshot.vault.lock,
            protection: snapshot.vault.protection,
            profile: snapshot.profiles.into_iter().find(|profile| profile.selected)
                .map(|profile| ProfileId(profile.id)),
            persona_public_key: unlocked.then(|| self.master_public_key().to_bytes()),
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
    /// The lock as observers see it (a UI, the status route).
    fn lock_state(&self) -> tokio::sync::watch::Receiver<VaultLockView>;
    fn lock_vault(&self) -> Result<(), String>;
    /// Unlock with a passphrase the owner typed on Djinn's own surface: the
    /// documented terminal-unlock exception toward a custodian.
    fn unlock_with_passphrase(&self, passphrase: &[u8]) -> Result<(), String>;
    /// OS presence (Windows Hello) unlock, available only where the vault
    /// is OS-sealed in this process.
    fn unlock_with_presence(&self, ui: &dyn NativeIdentityUi) -> Option<Result<(), String>> {
        let _ = ui;
        None
    }
    fn register_lock_holder(&self, holder: Arc<dyn LockHolder>);
    /// A restricted provider for exactly `salts`, kept through every lock.
    fn retained_keys(&self, salts: &[Vec<u8>]) -> Result<Arc<RetainedKeys>, IdentityError>;
    fn current_profile_id(&self) -> ProfileId;
    fn has_profile(&self, profile: &ProfileId) -> Result<bool, IdentityError>;
    /// One typed identity intent.
    fn apply_intent(&self, intent: &str, payload: &[u8]) -> Result<(), String>;
    fn switch_profile(&self, intent: SwitchProfileIntentV1) -> Result<(), String>;
    fn create_profile(&self, intent: CreateProfileIntentV1) -> Result<(), String>;
    /// The secret bytes of `salts` from `source` (the open or a named
    /// persona, or the wallet), and that root's public key; never a keypair
    /// (persona document D93).
    fn release(&self, source: KeySource, profile: Option<&ProfileId>, salts: &[Vec<u8>]) -> Result<([u8; 32], Vec<ReleasedSecret>), CustodyRefusal>;
    fn attest(&self, source: KeySource, profile: Option<&ProfileId>, salt: &[u8]) -> Result<insigne::DerivedKeyAttestation, CustodyRefusal>;
    /// Sign with the key `salt` derives, where the key is.
    fn sign(&self, source: KeySource, profile: Option<&ProfileId>, salt: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal>;
    /// Sign one delegation statement in `audience`, checked where signed.
    fn sign_delegation(&self, audience: &str, salt: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal>;
    /// Checked delegation for one explicit profile. Hosts without this operation refuse it.
    fn sign_named_delegation(&self, _profile: &ProfileId, _audience: &str, _salt: &[u8], _message: &[u8])
        -> Result<([u8; 32], Vec<u8>), CustodyRefusal> { Err(CustodyRefusal::NotReleasable) }
    /// The public key of `source`'s root.
    fn root_public_key(&self, source: KeySource, profile: Option<&ProfileId>) -> Result<[u8; 32], CustodyRefusal>;
    fn vault_command(&self, profile: &ProfileId, command: &str, args: &[String]) -> Result<VaultOutput, CustodyRefusal>;
    fn change_passphrase(&self, old: &[u8], new: &[u8]) -> Result<(), PassphraseChangeFailureV1>;
    /// Keys derived from a persona wallet's current private epoch.
    fn epoch_keys(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, requests: &[EpochKeyRequest]) -> Result<Vec<ReleasedEpochKey>, CustodyRefusal>;
    /// This machine's carrier key for `persona` under `label` (persona
    /// document D3); `device_label` mints the device identity when none.
    ///
    /// # Errors
    ///
    /// Locked, not releasable, or the custodian's other refusals.
    fn device_carrier_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<ReleasedDeviceKey, CustodyRefusal>;
    /// This machine's X25519 key-agreement key for `persona` under `label` (D39).
    ///
    /// # Errors
    ///
    /// As [`Self::device_carrier_key`].
    fn device_agreement_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<ReleasedDeviceKey, CustodyRefusal>;
    /// The public key of this machine's author key under `label`; the key stays where it is.
    ///
    /// # Errors
    ///
    /// Locked, not releasable, or the custodian's other refusals.
    fn device_author_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<[u8; 32], CustodyRefusal>;
    /// Sign with this machine's author key under `label`: its public key and the signature.
    ///
    /// # Errors
    ///
    /// Locked, not releasable, or the custodian's other refusals.
    fn device_author_sign(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal>;
    /// This machine's id in the wallet's device roster; absent when unenrolled.
    ///
    /// # Errors
    ///
    /// Locked, or the custodian's other refusals.
    fn roster_device_id(&self, wallet_root: &Path) -> Result<Option<uuid::Uuid>, CustodyRefusal>;
    /// A persona's signed documents as custody holds them (persona document
    /// plan, phase Pub); absent, the persona in use. Answered while locked.
    ///
    /// # Errors
    ///
    /// The custodian's refusals.
    fn documents(&self, wallet_root: &Path, persona: Option<PersonaId>) -> Result<PersonaDocuments, CustodyRefusal>;
    /// Set this machine's entries in its device document for `persona`
    /// (D34); the documents as they then stand.
    ///
    /// # Errors
    ///
    /// Locked, not releasable, or the custodian's other refusals.
    fn publish_device_entries(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, entries: &[DeviceEntry]) -> Result<PersonaDocuments, CustodyRefusal>;
    /// Hand custody a signed persona document for a persona whose document
    /// it holds; the later of the two stands. Answered while locked.
    ///
    /// # Errors
    ///
    /// The custodian's refusal by name; a host that keeps none refuses.
    fn take_persona_document(&self, wallet_root: &Path, document: &str) -> Result<TakenDocument, CustodyRefusal> {
        let _ = (wallet_root, document);
        Err(CustodyRefusal::Refused { reason: "this custody host takes no persona document".into() })
    }
    /// One step of enrolling a second machine (persona document D40). The
    /// custodian holds the pairing; a host that holds none refuses.
    ///
    /// # Errors
    ///
    /// Locked, or the custodian's refusal by name.
    fn pairing(&self, step: PairingCall) -> Result<PairingMade, CustodyRefusal> {
        let _ = step;
        Err(CustodyRefusal::Refused { reason: "this custody host holds no pairing".into() })
    }
    fn station_grant(&self, wallet_root: &Path, request: &StationGrantRequest, issuer: [u8; 32]) -> Result<personae::carry::DeviceGrantSet, CustodyRefusal>;
    fn revoke_device(&self, wallet_root: &Path, device: uuid::Uuid) -> Result<personae::carry::RemoteAuthRevocationOutcome, CustodyRefusal>;
    /// The refresh message for a device this machine enrolled, for the open
    /// persona (persona document D47 to D49). A host that keeps no
    /// enrolments refuses.
    ///
    /// # Errors
    ///
    /// Locked, or the custodian's refusal by name.
    fn make_refresh(&self, device: uuid::Uuid) -> Result<Vec<u8>, CustodyRefusal> {
        let _ = device;
        Err(CustodyRefusal::Refused { reason: "this custody host makes no refresh".into() })
    }
    /// Install a refresh message made for this machine.
    ///
    /// # Errors
    ///
    /// Locked, or the custodian's refusal by name.
    fn install_refresh(&self, message: &[u8]) -> Result<RefreshInstalled, CustodyRefusal> {
        let _ = message;
        Err(CustodyRefusal::Refused { reason: "this custody host takes no refresh".into() })
    }
    /// The wallet's public records: its persona index and device roster. A
    /// custodian discloses them; Djinn never opens a wallet file, which a
    /// custodian keeps beside the seed. Only an in-process host reads
    /// `wallet_root` itself.
    fn wallet_public(&self, wallet_root: &Path) -> Result<WalletPublic, CustodyRefusal>;
    /// Seal or unseal one retained payload, admitted to the open profile.
    fn payload(&self, wallet_root: &Path, persona: PersonaId, request: PayloadRequest, scope: Vec<u8>) -> Result<PayloadResult, CustodyRefusal>;
}

/// The wallet's public records, as custody discloses them: no seed, epoch or
/// device secret.
#[derive(Clone, Debug, PartialEq)]
pub struct WalletPublic {
    /// The personas that hold a wallet manifest, sorted by UUID.
    pub personas: Vec<PersonaId>,
    /// The device roster, absent when the wallet has none.
    pub roster: Option<sporran::DeviceRoster>,
}

/// Where the wallet's persona index comes from. The index is custody's to
/// disclose; a caller never lists wallet files itself.
pub trait PersonaIndex: Send + Sync {
    fn personas(&self) -> Result<Vec<PersonaId>, String>;
}

/// The persona index through a custody host.
pub struct CustodyPersonas {
    pub custody: Arc<dyn ResidentCustody>,
    /// Read only by an in-process host.
    pub wallet_root: PathBuf,
}

impl PersonaIndex for CustodyPersonas {
    fn personas(&self) -> Result<Vec<PersonaId>, String> {
        self.custody.wallet_public(&self.wallet_root).map(|public| public.personas).map_err(|refusal| format!("custody refused the persona index: {refusal:?}"))
    }
}

/// The wallet persona to act for: `explicit` when given, otherwise the sole
/// persona in the index. Zero or several are refused with what exists,
/// because guessing among real identities is how a document gets sealed to
/// somebody else.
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

/// Map a custodian or local refusal code onto the custody route's refusal.
/// An application's entries as the custodian's wire carries them.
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
        "operation-or-scope" | "operation-denied" => CustodyRefusal::NotReleasable,
        "no-device-identity" => CustodyRefusal::Refused {
            reason: "this machine has no device name yet: set the app's device label".into(),
        },
        other => CustodyRefusal::Refused {
            reason: format!("the custodian refused: {other}"),
        },
    }
}
