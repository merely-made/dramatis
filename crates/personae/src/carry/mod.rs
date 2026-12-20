use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    Ed25519Keypair, Ed25519PublicKey, IdentityError, PersonaId,
};

pub const WALLET_SCHEMA_VERSION: u32 = 1;

mod grant;
mod refs;
mod scope;

pub use grant::{
    DeviceGrantSet, device_grant_nonce, issue_device_grant, issue_device_grant_set,
    issue_persona_device_grant, issue_remote_auth_grant, issue_self_grant, revoke_device_grant_set,
};
pub use refs::{CarryHashFn, CarryRef, CarryRefParseError};
pub use scope::{
    ACTION_IDENTITY_ACT, ACTION_PRIVATE_READ, ACTION_SSH_AGENT_FORWARD, ACTION_SSH_LOGIN,
    ACTION_SSH_PORT_FORWARD, ACTION_SSH_PTY, ACTION_TRANSPORT_EGRESS, DEVICE_AUTHORITY_DOMAIN,
    DEVICE_SCOPE_PATH, device_capability_scope, is_persona_scoped_action, partition_actions,
};

use insigne::delegation::SignedDelegationRevocation;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthRevocationOutcome {
    pub device_id: DeviceId,
    pub already_revoked: bool,
    pub rotated_personas: Vec<PersonaId>,
    pub refreshed_devices: Vec<DeviceId>,
    pub statements: Vec<SignedDelegationRevocation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub Uuid);

impl DeviceId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    pub fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl Default for DeviceId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyEpochId(pub Uuid);

impl KeyEpochId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for KeyEpochId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DevicePublicKey(pub [u8; 32]);

impl DevicePublicKey {
    pub fn to_public_key(self) -> Result<Ed25519PublicKey, IdentityError> {
        Ed25519PublicKey::from_bytes(&self.0)
    }
}

impl From<Ed25519PublicKey> for DevicePublicKey {
    fn from(value: Ed25519PublicKey) -> Self {
        Self(value.to_bytes())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PersonaChainRoot(pub [u8; 32]);

impl PersonaChainRoot {
    pub fn persona_id(&self) -> PersonaId {
        PersonaId::for_master(&self.0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceMode {
    Copy,
    #[default]
    RemoteAuth,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CarriagePolicy {
    #[default]
    None,
    Leased {
        max_ttl_ms: u64,
        graph: [u8; 32],
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceExposure {
    #[default]
    HiddenClient,
    ExposedEgress,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryPolicy {
    #[default]
    SeedAndDeviceHandover,
    SeedPhraseOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaWalletRef {
    pub persona_id: PersonaId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrantRef {
    pub device_id: DeviceId,
    #[serde(default)]
    pub grant_ref: Option<CarryRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityWalletManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub device_roster_ref: Option<CarryRef>,
    #[serde(default)]
    pub recovery_policy: RecoveryPolicy,
    #[serde(default)]
    pub personas: Vec<PersonaWalletRef>,
    #[serde(default)]
    pub grant_index: Vec<DeviceGrantRef>,
}

impl Default for IdentityWalletManifest {
    fn default() -> Self {
        Self {
            schema_version: WALLET_SCHEMA_VERSION,
            device_roster_ref: None,
            recovery_policy: RecoveryPolicy::default(),
            personas: Vec::new(),
            grant_index: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateRoots {
    #[serde(default)]
    pub primary_root: Option<CarryRef>,
    #[serde(default)]
    pub typed_roots: BTreeMap<String, CarryRef>,
    #[serde(default)]
    pub restore_cursor: Option<CarryRef>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicRoots {
    #[serde(default)]
    pub primary_root: Option<CarryRef>,
    #[serde(default)]
    pub typed_roots: BTreeMap<String, CarryRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySlotRef {
    pub slot_id: String,
    #[serde(default)]
    pub grant_ref: Option<CarryRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaWalletManifest {
    pub schema_version: u32,
    pub persona_id: PersonaId,
    pub chain_root: PersonaChainRoot,
    pub private_epoch_head: KeyEpochId,
    #[serde(default)]
    pub rotation: u64,
    #[serde(default)]
    pub epoch_history_ref: Option<CarryRef>,
    #[serde(default)]
    pub private_roots: PrivateRoots,
    #[serde(default)]
    pub public_roots: PublicRoots,
    #[serde(default)]
    pub capability_slots: Vec<CapabilitySlotRef>,
}

impl PersonaWalletManifest {
    pub fn new(
        persona_id: PersonaId,
        chain_root: PersonaChainRoot,
        private_epoch_head: KeyEpochId,
    ) -> Self {
        Self {
            schema_version: WALLET_SCHEMA_VERSION,
            persona_id,
            chain_root,
            private_epoch_head,
            rotation: 0,
            epoch_history_ref: None,
            private_roots: PrivateRoots::default(),
            public_roots: PublicRoots::default(),
            capability_slots: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateEpochRecord {
    pub epoch_id: KeyEpochId,
    pub epoch_secret: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaEpochBridge {
    pub schema_version: u32,
    pub persona_id: PersonaId,
    #[serde(default)]
    pub epochs: Vec<PrivateEpochRecord>,
}

impl PersonaEpochBridge {
    pub fn new(persona_id: PersonaId) -> Self {
        Self {
            schema_version: WALLET_SCHEMA_VERSION,
            persona_id,
            epochs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRoster {
    pub schema_version: u32,
    #[serde(default)]
    pub devices: Vec<DeviceRecord>,
    #[serde(default)]
    pub revoked: Vec<DeviceId>,
}

impl DeviceRoster {
    pub fn new() -> Self {
        Self {
            schema_version: WALLET_SCHEMA_VERSION,
            devices: Vec::new(),
            revoked: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: DeviceId,
    pub device_pubkey: DevicePublicKey,
    pub label: String,
    pub mode: DeviceMode,
    pub exposure: DeviceExposure,
    #[serde(default)]
    pub carriage: CarriagePolicy,
    #[serde(default)]
    pub grant_ref: Option<CarryRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub document_tags: BTreeMap<PersonaId, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDeviceIdentity {
    pub schema_version: u32,
    pub device_id: DeviceId,
    pub device_seed: [u8; 32],
    pub label: String,
}

impl LocalDeviceIdentity {
    pub fn new(device_id: DeviceId, device_seed: [u8; 32], label: String) -> Self {
        Self {
            schema_version: WALLET_SCHEMA_VERSION,
            device_id,
            device_seed,
            label,
        }
    }

    pub fn keypair(&self) -> Ed25519Keypair {
        Ed25519Keypair::from_seed(self.device_seed)
    }

    pub fn public_key(&self) -> DevicePublicKey {
        DevicePublicKey::from(self.keypair().public_key())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthWrappingKeyRecord {
    pub device_id: DeviceId,
    #[serde(default)]
    pub ticket_id: Option<Uuid>,
    pub wrapping_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthWrappingKeyBridge {
    pub schema_version: u32,
    #[serde(default)]
    pub keys: Vec<RemoteAuthWrappingKeyRecord>,
}

impl RemoteAuthWrappingKeyBridge {
    pub fn new() -> Self {
        Self {
            schema_version: WALLET_SCHEMA_VERSION,
            keys: Vec::new(),
        }
    }
}

impl Default for RemoteAuthWrappingKeyBridge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
