use serde::{Deserialize, Serialize};

use crate::secret::{Bytes, Secret, fixed, fixed_opt};

mod reading;
pub use reading::ReadingProof;
mod unassociated;
pub use unassociated::UnassociatedAction;
mod shared_key;
pub use shared_key::{SharedKeyAct, SharedKeyEntry, SharedKeyOutcome};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ClientMessage {
    Hello { version: u32, nonce: String },
    Request {
        id: u64,
        instance: String,
        generation: u64,
        operation: Operation,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Operation {
    Status {},
    Sign {
        profile: String,
        purpose: Purpose,
        salt: Bytes,
        message: Bytes,
    },
    Release { profile: String, salts: Vec<Bytes> },
    Lock {},
    Unlock { passphrase: Secret },
    Revoke { principal: String },
    Derive {
        source: Source,
        profile: Option<String>,
        salts: Vec<Bytes>,
    },
    Attest {
        source: Source,
        profile: Option<String>,
        salt: Bytes,
    },
    SignDerived {
        source: Source,
        profile: Option<String>,
        salt: Bytes,
        message: Bytes,
    },
    Unassociated { action: UnassociatedAction },
    PublicKey {
        source: Source,
        profile: Option<String>,
    },
    Snapshot {},
    WalletPublic {},
    RosterDeviceId {},
    Intent { intent: String, payload: Bytes },
    HasProfile { profile: String },
    ChangePassphrase { old: Secret, new: Secret },
    VaultCommand {
        profile: String,
        command: String,
        args: Vec<String>,
    },
    EpochKeys {
        persona: String,
        device_label: Option<String>,
        keys: Vec<EpochKeyRequest>,
    },
    StationGrant {
        request: serde_json::Value,
        issuer_public_key: Bytes,
    },
    RevokeDevice { device_id: String },
    Payload {
        profile: String,
        persona: String,
        master: Bytes,
        scope: Bytes,
        content_hash: String,
        operation: PayloadOperation,
    },
    MintSshCertificate {
        profile: Option<String>,
        public_key: String,
        principals: Vec<String>,
        valid_for_secs: u64,
    },
    DeviceCarrierKey {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
    },
    DeviceAgreementKey {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
    },
    DeviceAuthorKey {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
    },
    DeviceAuthorSign {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
        message: Bytes,
    },
    SharedDataPermit {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
        write: bool,
    },
    Documents { persona: Option<String> },
    PublishDeviceEntries {
        persona: String,
        device_label: Option<String>,
        entries: Vec<DeviceEntry>,
    },
    Pairing { step: crate::pairing::PairingStep },
    TakePersonaDocument { document: String },
    MakeRefresh { device_id: String },
    SharedKey {
        profile: Option<String>,
        salt: Bytes,
        act: SharedKeyAct,
    },
    SharedKeys { persona: String },
    TakeSharedKey { persona: String, copy: Bytes },
    InstallRefresh { message: Bytes },
    SeatPersona { profile: String, display_name: String, words: Secret },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEntry {
    pub label: String,
    pub author: bool,
    pub carrier: bool,
    pub agree: bool,
    pub services: Vec<DeviceService>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceService {
    pub carrier: String,
    pub kind: String,
    pub endpoint: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Persona,
    Wallet,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochKeyRequest {
    pub context: String,
    pub device_bound: bool,
    pub public_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmarked: Option<dramatis::epoch::KeyMatch>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PayloadOperation {
    Seal { bytes: Bytes },
    Unseal { bytes: Bytes, marker: serde_json::Value },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "purpose", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Purpose {
    Delegation { audience: String },
    Reading { proof: Box<ReadingProof> },
    Root {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ServerMessage {
    Opened(Session),
    Refused { code: String },
    Outcome {
        request: u64,
        generation: u64,
        outcome: Outcome,
    },
    Fact(Fact),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub version: u32,
    pub instance: String,
    pub generation: u64,
    pub locked: bool,
    pub principal: String,
    pub peer: crate::peer::Peer,
    pub scopes: Vec<Scope>,
    pub limits: Limits,
    pub nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub profile: String,
    pub operation: String,
    pub namespace: String,
    pub consent: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_frame_bytes: u32,
    pub max_queued_operations: u32,
    pub noninteractive_ms: u64,
    pub consent_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Outcome {
    Success { answer: Answer },
    Refused { code: String },
    Degraded { code: String, answer: Option<Answer> },
    Unknown { code: String },
}

impl Outcome {
    pub fn refused(code: &str) -> Self {
        Self::Refused { code: code.into() }
    }

    pub fn unknown(code: &str) -> Self {
        Self::Unknown { code: code.into() }
    }

    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Success { .. } => None,
            Self::Refused { code } | Self::Degraded { code, .. } | Self::Unknown { code } => {
                Some(code)
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Answer {
    Status {
        status: Status,
    },
    Signature {
        #[serde(with = "fixed")]
        public_key: [u8; 32],
        #[serde(with = "fixed")]
        signature: [u8; 64],
        attestation: Option<AttestationParts>,
    },
    Secrets {
        #[serde(with = "fixed")]
        master_public_key: [u8; 32],
        secrets: Vec<ReleasedSecret>,
    },
    Seed {
        #[serde(with = "fixed")]
        public_key: [u8; 32],
        seed: Secret,
    },
    Lock {
        report: LockReport,
    },
    Unlocked {
        generation: u64,
    },
    Revoked {
        generation: u64,
    },
    Done {},
    PublicKey {
        #[serde(with = "fixed")]
        key: [u8; 32],
        #[serde(with = "fixed_opt", default, skip_serializing_if = "Option::is_none")]
        persona: Option<[u8; 32]>,
    },
    Bool {
        value: bool,
    },
    Attestation {
        attestation: AttestationParts,
    },
    Snapshot {
        snapshot: Box<dramatis::view::IdentitySurfaceSnapshot>,
    },
    WalletPublic {
        personas: Vec<String>,
        roster: Option<serde_json::Value>,
    },
    RosterDeviceId {
        device_id: Option<String>,
    },
    Value {
        value: serde_json::Value,
    },
    VaultOutput {
        text: String,
    },
    VaultEnrollment {
        target: String,
        script: String,
        confirmation: String,
    },
    EpochKeys {
        keys: Vec<ReleasedEpochKey>,
    },
    SshCertificate {
        certificate: String,
    },
    Documents {
        persona: Option<String>,
        devices: Vec<String>,
        tag: Option<String>,
    },
    Payload {
        bytes: Bytes,
        marker: Option<serde_json::Value>,
    },
    Pairing {
        message: Option<Bytes>,
        code: Option<String>,
    },
    DocumentTaken { stored: bool, listed: Option<bool> },
    Refresh { message: Bytes },
    SharedKey {
        public_key: Option<[u8; 32]>,
        rivals: Vec<[u8; 32]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login: Option<(Secret, Secret)>,
    },
    SharedKeys { keys: Vec<SharedKeyEntry> },
    SharedKeyTaken { outcome: SharedKeyOutcome },
    Permit { bytes: Bytes },
    Refreshed {
        persona: String,
        rotation: u64,
        stored: bool,
        listed: Option<bool>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasedEpochKey {
    pub request: EpochKeyRequest,
    pub generation: [u8; 16],
    pub key: Secret,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub instance: String,
    pub generation: u64,
    pub locked: bool,
    pub profile: Option<String>,
    #[serde(with = "fixed_opt")]
    pub master_public_key: Option<[u8; 32]>,
    pub protection: String,
    #[serde(with = "fixed_opt", default)]
    pub wallet_public_key: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_carry: Option<String>,
    #[serde(with = "fixed_opt", default, skip_serializing_if = "Option::is_none")]
    pub persona_public_key: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasedSecret {
    pub salt: Bytes,
    pub secret: Secret,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationParts {
    #[serde(with = "fixed")]
    pub master: [u8; 32],
    #[serde(with = "fixed")]
    pub derived: [u8; 32],
    pub signature: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockReport {
    pub generation: u64,
    pub memory_locked: bool,
    pub drained: bool,
    pub durable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FactCause {
    Lock,
    Unlock,
    Revoke,
    ProfileChanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    pub instance: String,
    pub generation: u64,
    pub cause: FactCause,
    pub locked: bool,
    pub report: Option<LockReport>,
    pub revoked: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Petition {
    pub request: u64,
    pub digest: String,
    pub generation: u64,
    pub principal: String,
    pub operation: String,
    pub profile: String,
    pub namespace: String,
    pub payload_digest: String,
    pub expires_in_ms: u64,
}
