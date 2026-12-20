use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::codec::{b64, b64_32};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochKeyRequest {
    pub context: String,
    pub device_bound: bool,
    pub public_only: bool,
}

impl EpochKeyRequest {
    pub fn secret(context: impl Into<String>, device_bound: bool) -> Self {
        Self {
            context: context.into(),
            device_bound,
            public_only: false,
        }
    }

    pub fn public(context: impl Into<String>, device_bound: bool) -> Self {
        Self {
            context: context.into(),
            device_bound,
            public_only: true,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasedEpochKey {
    pub request: EpochKeyRequest,
    #[serde(with = "b64_32")]
    pub key: [u8; 32],
}

impl std::fmt::Debug for ReleasedEpochKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedEpochKey")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl Drop for ReleasedEpochKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationGrantRequest {
    pub device_id: Uuid,
    #[serde(with = "b64_32")]
    pub station_ed25519_public_key: [u8; 32],
    pub label: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasedSecret {
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    #[serde(with = "b64_32")]
    pub secret: [u8; 32],
}

impl std::fmt::Debug for ReleasedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedSecret")
            .field("salt_len", &self.salt.len())
            .finish_non_exhaustive()
    }
}

impl Drop for ReleasedSecret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}
