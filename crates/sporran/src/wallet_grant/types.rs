use personae::carry::DeviceGrantSet;

use super::{BlindedEpochIndex, WrappedEpochRecord};
use personae::PersonaId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    DeviceExposure, DeviceId, DevicePublicKey,
    KeyEpochId, PersonaWalletManifest, REMOTE_AUTH_PAIRING_SECRET_LEN,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedEpochMaterial {
    pub index: BlindedEpochIndex,
    pub wrap_format: String,
    pub wrapped_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochCarriage {
    pub persona_id: PersonaId,
    pub material: WrappedEpochMaterial,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteAuthGrantSpec {
    pub device_id: DeviceId,
    pub delegatee_pubkey: DevicePublicKey,
    pub label: String,
    pub exposure: DeviceExposure,
    pub issued_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub personas: Vec<PersonaId>,
    pub scopes: Vec<String>,
    pub attenuations: Vec<String>,
    pub wrapped_private_epochs: Vec<EpochCarriage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateEpochPlaintext {
    pub persona_id: PersonaId,
    pub epoch_id: KeyEpochId,
    pub epoch_secret: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteAuthPairingTicketRequest {
    pub issued_at_ms: u64,
    pub pair_by_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub personas: Vec<PersonaId>,
    pub scopes: Vec<String>,
    pub attenuations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthPairingTicket {
    pub schema_version: u32,
    pub ticket_id: Uuid,
    pub issued_at_ms: u64,
    pub pair_by_ms: u64,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub personas: Vec<PersonaId>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub attenuations: Vec<String>,
    pub pairing_secret: [u8; REMOTE_AUTH_PAIRING_SECRET_LEN],
    pub commitment: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthPairingResponse {
    pub ticket_id: Uuid,
    pub device_id: DeviceId,
    pub delegatee_pubkey: DevicePublicKey,
    pub label: String,
    pub exposure: DeviceExposure,
    pub exchange_key: [u8; 32],
    #[serde(default)]
    pub documents: Vec<PairingDeviceDocument>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingDeviceDocument {
    pub persona_id: PersonaId,
    pub tag: String,
    pub key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthPairingReveal {
    pub ticket_id: Uuid,
    pub exchange_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthPairingBundle {
    pub body: Vec<u8>,
    pub mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingBundleBody {
    pub ticket_id: Uuid,
    pub enrollment: RemoteAuthEnrollmentBundle,
    #[serde(default)]
    pub persona_documents: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthEnrollmentBundle {
    pub schema_version: u32,
    #[serde(default)]
    pub ticket_id: Option<Uuid>,
    pub grant: DeviceGrantSet,
    #[serde(default)]
    pub epochs: Vec<WrappedEpochRecord>,
    #[serde(default)]
    pub persona_wallets: Vec<PersonaWalletManifest>,
    /// Epochs before a persona's newest that the device is handed too (machine joining D22).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier_epochs: Vec<EarlierEpoch>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlierEpoch {
    pub persona_id: PersonaId,
    pub epoch_id: KeyEpochId,
}

