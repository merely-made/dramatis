use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultProtectionView {
    OsProtected,
    Passphrase,
    Ephemeral,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultLockView {
    Locked,
    Unlocked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultView {
    pub protection: VaultProtectionView,
    pub lock: VaultLockView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_mismatch: Option<ProfileMismatch>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMismatch {
    pub held: String,
    pub wanted: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileView {
    pub id: String,
    pub display_name: String,
    pub selected: bool,
    pub slot_count: usize,
    pub master_public_fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceView {
    pub device_id: String,
    pub label: String,
    pub mode: String,
    pub exposure: String,
    pub public_key_fingerprint: String,
    pub revoked: bool,
    pub grant_ref: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrantView {
    pub device_id: String,
    pub grant_ref: Option<String>,
    pub signature_valid: Option<bool>,
    pub issued_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub personas: Vec<String>,
    pub scopes: Vec<String>,
    pub attenuations: Vec<String>,
    pub wrapped_epoch_count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarryView {
    pub recovery_policy: Option<String>,
    pub personas: Vec<String>,
    pub devices: Vec<DeviceView>,
    pub grants: Vec<DeviceGrantView>,
    pub unavailable: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySurfaceSnapshot {
    pub vault: VaultView,
    pub profiles: Vec<ProfileView>,
    pub carry: CarryView,
}

impl IdentitySurfaceSnapshot {
    pub fn to_public_json(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }
}
