use std::collections::BTreeSet;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use uuid::Uuid;

use personae::carry::DeviceId;

use crate::wallet_store::{
    CarryRef, DeviceExposure, DeviceMode, DevicePublicKey, KeyEpochId, PersonaWalletManifest,
};

pub fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, cbor_core::SerdeError> {
    cbor_core::Value::serialized(value).map(|value| value.encode())
}

pub fn decode_cbor<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, CborError> {
    cbor_core::DecodeOptions::new()
        .decode(bytes)
        .map_err(CborError::Malformed)?
        .deserialized()
        .map_err(CborError::Value)
}

#[derive(Debug)]
pub enum CborError {
    Malformed(cbor_core::Error),
    Value(cbor_core::SerdeError),
}

impl std::fmt::Display for CborError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "malformed CBOR: {e}"),
            Self::Value(e) => write!(f, "unexpected CBOR value: {e}"),
        }
    }
}

impl std::error::Error for CborError {}

mod certificate;
mod enroll;
mod epochs;
mod errors;
mod old_grant;
mod pairing;
mod records;
mod refresh;
mod revocation;
#[cfg(test)]
mod test_support;
mod trust;
mod types;
mod validate;

pub const DEVICE_GRANT_SCHEMA_VERSION: u32 = 1;
pub const WRAPPED_PRIVATE_EPOCH_FORMAT_V1: &str = "xchacha20poly1305-v1";
pub const REMOTE_AUTH_PAIRING_WRAP_INFO: &str = "DRAMATIS_PAIRING_WRAP";
pub const REMOTE_AUTH_PAIRING_MAC_INFO: &str = "DRAMATIS_PAIRING_MAC";
pub const REMOTE_AUTH_PAIRING_SAS_INFO: &str = "DRAMATIS_PAIRING_SAS";
pub const REMOTE_AUTH_PAIRING_TICKET_SCHEMA_VERSION: u32 = 2;
pub const REMOTE_AUTH_PAIRING_SECRET_LEN: usize = 16;
pub const REMOTE_AUTH_ENROLLMENT_BUNDLE_SCHEMA_VERSION: u32 = 1;

pub fn unix_time_ms() -> io::Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| io::Error::other(format!("system clock before unix epoch: {err}")))?;
    u64::try_from(now.as_millis()).map_err(|_| io::Error::other("unix time overflowed u64"))
}

pub fn is_expired(expires_at_ms: Option<u64>, now_ms: u64) -> bool {
    matches!(expires_at_ms, Some(expires_at_ms) if expires_at_ms <= now_ms)
}

pub fn check_grant_set(set: &personae::carry::DeviceGrantSet, context: &str) -> io::Result<()> {
    for certificate in set.certificates() {
        certificate.check().map_err(|fault| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{context} failed signature verification: {fault}"),
            )
        })?;
    }
    Ok(())
}

pub fn remote_auth_capability_slot_id(device_id: DeviceId) -> String {
    format!("device-grant:{}", device_id.as_uuid())
}

pub use epochs::wrapped_epoch_aad;
pub use records::{
    upsert_grant_index, upsert_local_remote_auth_record, upsert_remote_auth_device_record,
};
pub use validate::{
    validate_pairing_epochs, validate_remote_auth_enrollment_bundle,
    validate_remote_auth_spec,
};

pub use certificate::{
    WrappedEpochRecord, certificate_device_id, check_epoch_carriage, decode_certificate,
    decode_device_grant_set, decode_epoch_record, device_certificate_path, device_grant_set_ref,
    device_scope_certificate_path, encode_certificate, encode_device_grant_set,
    encode_epoch_record, load_device_certificate, load_device_grant_set, load_wrapped_epoch_record,
    remove_wrapped_epoch_record, requires_epoch_material, save_device_certificate,
    save_device_grant_set, save_wrapped_epoch_record, wrapped_epoch_record_path,
};
pub use enroll::{
    build_remote_auth_enrollment_bundle, decode_remote_auth_enrollment_bundle,
    encode_remote_auth_enrollment_bundle,
};
pub use epochs::{
    BlindedEpochIndex, BlindedSlotId, blinded_epoch_index, blinded_slot_id,
    unwrap_private_epoch_material, wrap_private_epoch_material,
};
pub use errors::{
    DeviceGrantError, EnrollmentBundleError, PairingError, PairingTicketError, WrappedEpochError,
};
pub use old_grant::legacy_grant_hint;
pub use pairing::{
    ConfirmedPairing, Paired, PairingAnswer, PairingClaims, PairingMessage, PairingOffer,
    decode_remote_auth_pairing_ticket, encode_remote_auth_pairing_ticket,
};
pub use refresh::{
    REMOTE_AUTH_REFRESH_SCHEMA_VERSION, RefreshError, RemoteAuthRefresh, RemoteAuthRefreshBody,
    decode_remote_auth_refresh, encode_remote_auth_refresh, open_remote_auth_refresh,
    seal_remote_auth_refresh,
};
pub use revocation::{
    device_is_fully_revoked, fold_revocations, load_revocation_ledger, revocation_ledger_path,
    revoke_device_certificates, revoked_certificate_count, save_revocation_ledger,
};
pub use trust::{GrantStanding, assess_device_grant, wallet_trusted_roots};
pub use types::{
    EarlierEpoch, EpochCarriage, PairingBundleBody, PairingDeviceDocument, PrivateEpochPlaintext,
    RemoteAuthEnrollmentBundle, RemoteAuthGrantSpec, RemoteAuthPairingBundle,
    RemoteAuthPairingResponse, RemoteAuthPairingReveal,
    RemoteAuthPairingTicket, RemoteAuthPairingTicketRequest, WrappedEpochMaterial,
};
