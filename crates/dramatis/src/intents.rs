use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub fn encode_payload<T: Serialize>(value: &T) -> Result<Vec<u8>, PayloadError> {
    cbor_core::Value::serialized(value)
        .map(|value| value.encode())
        .map_err(|error| PayloadError(error.to_string()))
}

pub fn decode_payload<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PayloadError> {
    cbor_core::DecodeOptions::new()
        .decode(bytes)
        .map_err(|error| PayloadError(error.to_string()))?
        .deserialized()
        .map_err(|error| PayloadError(error.to_string()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadError(pub String);

impl std::fmt::Display for PayloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PayloadError {}

pub const DEVICE_REVOKE_INTENT: &str = "castellan.device.revoke";
pub const DEVICE_REVOKE_SCHEMA: &str = "castellan.device.revoke/v1";
pub const PROFILE_SWITCH_INTENT: &str = "castellan.profile.switch";
pub const PROFILE_SWITCH_SCHEMA: &str = "castellan.profile.switch/v1";
pub const PROFILE_CREATE_INTENT: &str = "castellan.profile.create";
pub const PROFILE_CREATE_SCHEMA: &str = "castellan.profile.create/v1";
pub const VAULT_LOCK_INTENT: &str = "castellan.vault.lock";
pub const VAULT_LOCK_SCHEMA: &str = "castellan.vault.lock/v1";
pub const VAULT_UNLOCK_INTENT: &str = "castellan.vault.unlock";
pub const VAULT_UNLOCK_SCHEMA: &str = "castellan.vault.unlock/v1";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockVaultIntentV1 {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeDeviceIntentV1 {
    pub device_id: Uuid,
    pub confirmed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProfileIntentV1 {
    pub id: String,
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchProfileIntentV1 {
    pub profile: String,
}
