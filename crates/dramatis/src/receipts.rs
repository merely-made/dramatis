use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityIntentOutcome {
    DeviceRevocation(DeviceRevocationReceipt),
    ProfileSwitch(ProfileSwitchReceipt),
    ProfileCreated(ProfileCreatedReceipt),
    VaultLocked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileCreatedReceipt {
    pub id: String,
    pub display_name: String,
    pub master_public_fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSwitchReceipt {
    pub profile: String,
    pub remembered: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevocationReceipt {
    pub device_id: String,
    pub already_revoked: bool,
    pub rotated_personas: Vec<String>,
    pub refreshed_devices: Vec<String>,
}
