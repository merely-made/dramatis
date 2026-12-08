// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Signed device-grant vocabulary for the wallet carry layer.
//!
//! This is the next slice after the wallet manifest store: a typed remote-auth
//! grant that lives under `identity/grants/<device_id>.cbor`, with canonical
//! CBOR bytes, a signed delegation payload, and verification helpers. Pairing
//! UX, wrapped-key generation, and revocation flow still layer on top.
//!
//! The flows that sign with the wallet's seed or touch its secrets (issuing,
//! refreshing and revoking remote-auth grants, the wrapping keys, installing an
//! enrollment bundle, re-issuing a legacy grant) moved to castellan in the
//! dramatis repo plan's DR-B (ruling D8). This module keeps the grant
//! vocabulary: types, certificates, codecs, pairing, trust and revocation
//! records, and the helpers those flows call.
//!
//! Split 2026-08-10 (wallet carry fold-in plan, W3). The envelope codec stays
//! here rather than moving into `personae::carry`: personae already owns a
//! delegation model, and a second one beside it would be duplication, not a
//! fold-in. See the plan's W3 ruling.

use std::collections::BTreeSet;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use uuid::Uuid;

use personae::carry::DeviceId;

use crate::wallet_store::{
    CarryRef, DeviceExposure, DeviceMode, DevicePublicKey, KeyEpochId, PersonaWalletManifest,
};

/// Canonical CBOR::Core through cbor-core (Mere engine split D209). Records
/// ciborium wrote, fields in declaration order, are refused (D239).
pub fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, cbor_core::SerdeError> {
    cbor_core::Value::serialized(value).map(|value| value.encode())
}

/// Decode one canonical CBOR item strictly: non-canonical or trailing bytes
/// are refused.
pub fn decode_cbor<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, CborError> {
    cbor_core::DecodeOptions::new()
        .decode(bytes)
        .map_err(CborError::Malformed)?
        .deserialized()
        .map_err(CborError::Value)
}

/// Why bytes did not decode as a grant record.
#[derive(Debug)]
pub enum CborError {
    /// Not exactly one canonical CBOR::Core item.
    Malformed(cbor_core::Error),
    /// A canonical item that is not the expected type.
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

/// Current schema version for typed device grants.
pub const DEVICE_GRANT_SCHEMA_VERSION: u32 = 1;
/// Current wrap format for private-epoch material in remote-auth grants.
pub const WRAPPED_PRIVATE_EPOCH_FORMAT_V1: &str = "xchacha20poly1305-v1";
/// What begins the HKDF info of a pairing's wrapping key.
pub const REMOTE_AUTH_PAIRING_WRAP_INFO: &str = "DRAMATIS_PAIRING_WRAP";
/// What begins the info of the MAC over what a confirmed pairing sends.
pub const REMOTE_AUTH_PAIRING_MAC_INFO: &str = "DRAMATIS_PAIRING_MAC";
/// What begins the HKDF info of a pairing's compared code.
pub const REMOTE_AUTH_PAIRING_SAS_INFO: &str = "DRAMATIS_PAIRING_SAS";
/// Schema version for remote-auth pairing tickets; 2 carries a commitment.
pub const REMOTE_AUTH_PAIRING_TICKET_SCHEMA_VERSION: u32 = 2;
/// Random secret bytes carried by a remote-auth pairing ticket.
pub const REMOTE_AUTH_PAIRING_SECRET_LEN: usize = 16;
/// Schema version for a typed remote-auth enrollment bundle.
pub const REMOTE_AUTH_ENROLLMENT_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Milliseconds since the Unix epoch, from the system clock.
pub fn unix_time_ms() -> io::Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| io::Error::other(format!("system clock before unix epoch: {err}")))?;
    u64::try_from(now.as_millis()).map_err(|_| io::Error::other("unix time overflowed u64"))
}

/// Whether `expires_at_ms` has passed at `now_ms`.
pub fn is_expired(expires_at_ms: Option<u64>, now_ms: u64) -> bool {
    matches!(expires_at_ms, Some(expires_at_ms) if expires_at_ms <= now_ms)
}

/// Check every certificate in a grant set, keeping the first fault in the
/// error so a refusal says which step failed.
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

/// The capability-slot id a remote-auth device occupies in a persona wallet.
///
/// The `device-grant:` prefix is a persisted key: it is matched when slots are
/// upserted and when a revocation clears them, so changing it would orphan
/// every slot already written.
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
    EpochCarriage, PairingBundleBody, PairingDeviceDocument, PrivateEpochPlaintext,
    RemoteAuthEnrollmentBundle, RemoteAuthGrantSpec, RemoteAuthPairingBundle,
    RemoteAuthPairingResponse, RemoteAuthPairingReveal,
    RemoteAuthPairingTicket, RemoteAuthPairingTicketRequest, WrappedEpochMaterial,
};
