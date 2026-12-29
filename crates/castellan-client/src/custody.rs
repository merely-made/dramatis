use std::path::PathBuf;

use dramatis::roster::Roster;
use dramatis::view::{VaultLockView, VaultProtectionView};
use insigne::DerivedKeyAttestation;
use personae::ProfileId;
use personae::carry::{DeviceGrantSet, RemoteAuthRevocationOutcome};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use ostiary::declaration::{AppAuthority, AuthorityRefusal, CustodyOperation, SaltSource};

pub const CUSTODY_ROUTE: &str = "custody";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    Persona,
    Wallet,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "call", rename_all = "snake_case")]
pub enum CustodyCall {
    Payload(super::custody_payload::PayloadRequest),
    UnlockNative,
    ChangePassphraseNative(dramatis::authentication::ChangePassphraseIntentV1),
    LockVault,
    Status,
    Roster,
    VaultCommand {
        profile: ProfileId,
        command: String,
        args: Vec<String>,
    },
    ChooseProfile { profile: ProfileId },
    CreateProfile {
        profile: ProfileId,
        display_name: String,
    },
    Release {
        source: KeySource,
        #[serde(with = "b64_list")]
        salts: Vec<Vec<u8>>,
    },
    Attest {
        source: KeySource,
        #[serde(with = "b64")]
        salt: Vec<u8>,
    },
    Sign {
        source: KeySource,
        #[serde(with = "b64")]
        salt: Vec<u8>,
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
    IssueStationGrant {
        request: StationGrantRequest,
        #[serde(with = "b64_32")]
        issuer_public_key: [u8; 32],
    },
    RevokeDevice { device_id: Uuid },
    WatchLock { seen: VaultLockView },
    ReleaseEpochKeys {
        persona: Uuid,
        device_label: Option<String>,
        keys: Vec<EpochKeyRequest>,
    },
    AsProfile {
        profile: ProfileId,
        inner: Box<CustodyCall>,
    },
    DeviceCarrierKey {
        persona: Uuid,
        device_label: Option<String>,
        #[serde(with = "b64")]
        label: Vec<u8>,
    },
    DeviceAgreementKey {
        persona: Uuid,
        device_label: Option<String>,
        #[serde(with = "b64")]
        label: Vec<u8>,
    },
    DeviceAuthorKey {
        persona: Uuid,
        device_label: Option<String>,
        #[serde(with = "b64")]
        label: Vec<u8>,
    },
    DeviceAuthorSign {
        persona: Uuid,
        device_label: Option<String>,
        #[serde(with = "b64")]
        label: Vec<u8>,
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
    Documents { persona: Option<Uuid> },
    RosterDeviceId,
    UnassociatedKey,
    UnassociatedSign {
        #[serde(with = "b64_32")]
        public_key: [u8; 32],
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
    PublishDeviceEntries {
        persona: Uuid,
        device_label: Option<String>,
        entries: Vec<DeviceEntry>,
    },
    Pairing(PairingCall),
    TakePersonaDocument { document: String },
    MakeRefresh { device_id: Uuid },
    InstallRefresh {
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
    SharedKey {
        #[serde(with = "b64")]
        salt: Vec<u8>,
        act: SharedKeyAct,
    },
    CreatePersonaWithWords {
        profile: ProfileId,
        display_name: String,
    },
    RestorePersonaFromWords {
        profile: ProfileId,
        display_name: String,
    },
}

impl CustodyCall {
    pub fn unwrapped(&self) -> &Self {
        match self {
            Self::AsProfile { inner, .. } => inner.unwrapped(),
            call => call,
        }
    }

    pub fn operation(&self) -> CustodyOperation {
        match self.unwrapped() {
            Self::Payload(_) => CustodyOperation::Payload,
            Self::UnlockNative => CustodyOperation::UnlockNative,
            Self::ChangePassphraseNative(_) => CustodyOperation::ChangePassphraseNative,
            Self::LockVault => CustodyOperation::LockVault,
            Self::Status => CustodyOperation::Status,
            Self::Roster => CustodyOperation::Roster,
            Self::VaultCommand { .. } => CustodyOperation::VaultCommand,
            Self::ChooseProfile { .. } => CustodyOperation::ChooseProfile,
            Self::CreateProfile { .. } => CustodyOperation::CreateProfile,
            Self::Release { .. } => CustodyOperation::Release,
            Self::Attest { .. } => CustodyOperation::Attest,
            Self::SharedKey { act: SharedKeyAct::OpenLogin | SharedKeyAct::BringLogin { .. }, .. } => CustodyOperation::Release,
            Self::Sign { .. } | Self::SharedKey { .. } => CustodyOperation::Sign,
            Self::IssueStationGrant { .. } => CustodyOperation::IssueStationGrant,
            Self::RevokeDevice { .. } => CustodyOperation::RevokeDevice,
            Self::WatchLock { .. } => CustodyOperation::WatchLock,
            Self::ReleaseEpochKeys { .. } => CustodyOperation::ReleaseEpochKeys,
            Self::DeviceCarrierKey { .. } => CustodyOperation::DeviceCarrierKey,
            Self::DeviceAgreementKey { .. } => CustodyOperation::DeviceAgreementKey,
            Self::DeviceAuthorKey { .. } => CustodyOperation::DeviceAuthorKey,
            Self::DeviceAuthorSign { .. } => CustodyOperation::DeviceAuthorSign,
            Self::Documents { .. } => CustodyOperation::Documents,
            Self::RosterDeviceId => CustodyOperation::RosterDeviceId,
            Self::UnassociatedKey => CustodyOperation::UnassociatedKey,
            Self::UnassociatedSign { .. } => CustodyOperation::UnassociatedSign,
            Self::PublishDeviceEntries { .. } => CustodyOperation::PublishDeviceEntries,
            Self::Pairing(step) => step.operation(),
            Self::TakePersonaDocument { .. } => CustodyOperation::TakePersonaDocument,
            Self::MakeRefresh { .. } => CustodyOperation::MakeRefresh,
            Self::InstallRefresh { .. } => CustodyOperation::InstallRefresh,
            Self::CreatePersonaWithWords { .. } => CustodyOperation::CreatePersonaWithWords,
            Self::RestorePersonaFromWords { .. } => CustodyOperation::RestorePersonaFromWords,
            Self::AsProfile { .. } => unreachable!("unwrapped above"),
        }
    }

    pub fn answers_as_profile(&self) -> bool {
        matches!(
            self,
            Self::Status
                | Self::SharedKey { .. }
                | Self::Release {
                    source: KeySource::Persona,
                    ..
                }
                | Self::Attest {
                    source: KeySource::Persona,
                    ..
                }
                | Self::Sign {
                    source: KeySource::Persona,
                    ..
                }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidentStatus {
    pub lock: VaultLockView,
    pub protection: VaultProtectionView,
    pub profile: Option<ProfileId>,
    #[serde(default, with = "b64_32_opt")]
    pub persona_public_key: Option<[u8; 32]>,
    #[serde(default, with = "b64_32_opt", skip_serializing_if = "Option::is_none")]
    pub root_public_key: Option<[u8; 32]>,
    #[serde(default, with = "b64_32_opt")]
    pub wallet_public_key: Option<[u8; 32]>,
    pub wallet_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_epoch: Option<CustodyEpoch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_carry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_mismatch: Option<dramatis::view::ProfileMismatch>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyEpoch {
    pub instance: String,
    pub generation: u64,
}

impl CustodyEpoch {
    pub fn valid(&self) -> bool {
        !self.instance.is_empty() && self.instance.len() <= 256
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum CustodyAnswer {
    PassphraseChange {
        receipt: dramatis::authentication::PassphraseChangeReceiptV1,
    },
    Payload {
        result: super::custody_payload::PayloadResult,
    },
    VaultEnrollment {
        target: String,
        script: String,
        confirmation: String,
    },
    VaultOutput {
        text: String,
    },
    Status(ResidentStatus),
    Roster(Roster),
    Done,
    Secrets {
        #[serde(with = "b64_32")]
        master: [u8; 32],
        secrets: Vec<ReleasedSecret>,
    },
    Attestation(DerivedKeyAttestation),
    Signature {
        #[serde(with = "b64_32")]
        public_key: [u8; 32],
        #[serde(with = "b64")]
        signature: Vec<u8>,
    },
    StationGrant(DeviceGrantSet),
    Revoked(RemoteAuthRevocationOutcome),
    Lock(VaultLockView),
    EpochKeys {
        keys: Vec<ReleasedEpochKey>,
    },
    DeviceCarrierKey(ReleasedDeviceKey),
    DeviceAgreementKey(ReleasedDeviceKey),
    DeviceAuthorKey {
        #[serde(with = "b64_32")]
        public_key: [u8; 32],
    },
    UnassociatedKey {
        #[serde(with = "b64_32")]
        public_key: [u8; 32],
    },
    Documents(PersonaDocuments),
    RosterDeviceId { device_id: Option<Uuid> },
    Pairing(PairingMade),
    DocumentTaken(TakenDocument),
    Refresh {
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
    Refreshed(RefreshInstalled),
    SharedKey(SharedKeyState),
    PersonaSeated {
        #[serde(with = "b64_32")]
        persona_public_key: [u8; 32],
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasedDeviceKey {
    #[serde(with = "b64_32")]
    pub public_key: [u8; 32],
    #[serde(with = "b64_32")]
    pub seed: [u8; 32],
}

impl std::fmt::Debug for ReleasedDeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedDeviceKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl Drop for ReleasedDeviceKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seed);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum CustodyRefusal {
    #[error("this host does not serve custody")]
    NotServed,
    #[error("the identity is locked")]
    Locked,
    #[error("djinn does not release this key")]
    NotReleasable,
    #[error("the resident has no wallet")]
    NoWallet,
    #[error("the wallet holds no such persona")]
    NoPersona,
    #[error("refused: {reason}")]
    Refused { reason: String },
    #[error("failed: {reason}")]
    Failed { reason: String },
    #[error("undeclared: {what}")]
    Undeclared { what: String },
    #[error("not granted: {what}")]
    NotGranted { what: String },
}

const NO_MAIN_KEY: &str = "this machine holds no main key";

impl CustodyRefusal {
    /// What a joined machine's custody answers when asked for the main key's work.
    pub fn no_main_key() -> Self {
        Self::Refused { reason: NO_MAIN_KEY.into() }
    }

    /// Tells that answer from every other, such as a person saying no.
    pub fn is_no_main_key(&self) -> bool {
        matches!(self, Self::Refused { reason } if reason == NO_MAIN_KEY)
    }
}

impl From<AuthorityRefusal> for CustodyRefusal {
    fn from(refusal: AuthorityRefusal) -> Self {
        match refusal {
            AuthorityRefusal::Undeclared { what, .. } => Self::Undeclared { what },
            AuthorityRefusal::NotGranted { what, .. } => Self::NotGranted { what },
        }
    }
}

impl CustodyCall {
    pub fn admitted_by(&self, authority: &AppAuthority) -> Result<(), CustodyRefusal> {
        if let CustodyCall::SharedKey { salt, act } = self.unwrapped() {
            return shared_key::admitted(authority, salt, act);
        }
        authority.custody_operation(self.operation())?;
        match self.unwrapped() {
            CustodyCall::ReleaseEpochKeys { keys, .. } => {
                for key in keys {
                    authority.epoch(&key.context, key.device_bound, key.public_only)?;
                    let vault = key.context == "mere.knot.persona-vault.root.v1";
                    if (vault && authority.app().as_str() != "knot-editor")
                        || (key.unmarked.is_some() && (!vault || keys.len() != 1
                            || key.generation.is_some() || key.device_bound || key.public_only
                            || !matches!(key.unmarked, Some(KeyMatch::Item { .. }))))
                    {
                        return Err(CustodyRefusal::NotReleasable);
                    }
                }
            },
            CustodyCall::Release { source, salts } => {
                for salt in salts {
                    authority.salt((*source).into(), salt, true)?;
                }
            },
            CustodyCall::Attest { source, salt } | CustodyCall::Sign { source, salt, .. } => {
                authority.salt((*source).into(), salt, false)?;
            },
            CustodyCall::DeviceCarrierKey { label, .. }
            | CustodyCall::DeviceAgreementKey { label, .. }
            | CustodyCall::DeviceAuthorKey { label, .. }
            | CustodyCall::DeviceAuthorSign { label, .. } => authority.device_label(label)?,
            CustodyCall::PublishDeviceEntries { entries, .. } => {
                for entry in entries {
                    authority.device_label(entry.label.as_bytes())?;
                }
            },
            _ => {},
        }
        Ok(())
    }
}

impl From<KeySource> for SaltSource {
    fn from(source: KeySource) -> Self {
        match source {
            KeySource::Persona => Self::Persona,
            KeySource::Wallet => Self::Wallet,
        }
    }
}

mod material;
pub use dramatis::epoch::{KeyMatch, UnmarkedKind};
pub use material::{EpochKeyRequest, ReleasedEpochKey, ReleasedSecret, StationGrantRequest};

mod documents;
pub use documents::{
    DeviceEntry, DeviceService, PersonaDocuments, RefreshInstalled, TakenDocument,
};

mod shared_key;
pub use shared_key::{BroughtKey, GeminiLogin, SharedKeyAct, SharedKeyState};

mod pairing;
pub use pairing::{PairingCall, PairingMade};

mod codec;
pub(super) use codec::b64;
use codec::{b64_32, b64_32_opt, b64_list};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod envelope_tests;
