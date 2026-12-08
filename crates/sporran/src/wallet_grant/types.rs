// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The wire shapes: grant payloads and signatures, pairing tickets,
//! responses and reveals, enrollment bundles, and the specs the flows take
//! as input.

use personae::carry::DeviceGrantSet;

use super::{BlindedEpochIndex, WrappedEpochRecord};
use personae::PersonaId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    DeviceExposure, DeviceId, DevicePublicKey,
    KeyEpochId, PersonaWalletManifest, REMOTE_AUTH_PAIRING_SECRET_LEN,
};

/// One wrapped private-epoch bundle handed to a remote-auth device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedEpochMaterial {
    /// Which persona and epoch this entry serves, legible only to a holder of
    /// the device's wrapping key.
    ///
    /// The identifiers used to sit here in plaintext, which meant a replicated
    /// record disclosed which personas existed, which devices served them, and
    /// how often epochs rotated. See the epoch carriage replication decision.
    /// They were only ever a lookup convenience: the ciphertext is already
    /// bound to the same pair through its AEAD associated data, so blinding
    /// them costs nothing cryptographically.
    pub index: BlindedEpochIndex,
    /// The wrap algorithm/version tag. v1 keeps this stringly-typed so the
    /// storage seam can land before the concrete wrap mechanism hardens.
    pub wrap_format: String,
    /// Opaque wrapped key bytes. The pairing flow fills these later.
    pub wrapped_key: Vec<u8>,
}

/// One epoch's wrapped material, with the routing the *issuer* still knows.
///
/// The issuing side names the persona plainly, because it is deciding where
/// the material goes. Only the stored, replicable record is blinded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochCarriage {
    /// The persona whose private lane this material opens.
    pub persona_id: PersonaId,
    /// The wrapped material itself.
    pub material: WrappedEpochMaterial,
}

/// Inputs for issuing and persisting one remote-auth device grant.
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

/// One plaintext private-epoch bundle the delegator wraps during pairing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateEpochPlaintext {
    pub persona_id: PersonaId,
    pub epoch_id: KeyEpochId,
    pub epoch_secret: Vec<u8>,
}

/// Parameters the delegator chooses before showing a QR or typed pairing code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteAuthPairingTicketRequest {
    pub issued_at_ms: u64,
    /// When the pairing closes: both machines refuse every step after it
    /// (persona document D42).
    pub pair_by_ms: u64,
    /// When the grant the pairing issues expires.
    pub expires_at_ms: Option<u64>,
    pub personas: Vec<PersonaId>,
    pub scopes: Vec<String>,
    pub attenuations: Vec<String>,
}

/// The pairing ticket the first machine shows as a QR and the second machine
/// reads before it answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthPairingTicket {
    pub schema_version: u32,
    pub ticket_id: Uuid,
    pub issued_at_ms: u64,
    /// When the pairing closes (D42).
    pub pair_by_ms: u64,
    /// When the grant the pairing issues expires.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub personas: Vec<PersonaId>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub attenuations: Vec<String>,
    pub pairing_secret: [u8; REMOTE_AUTH_PAIRING_SECRET_LEN],
    /// The first machine's commitment to its exchange key: SHA-256 over the
    /// key's unpadded base64, then every other field here (D38).
    pub commitment: [u8; 32],
}

/// The second machine's response after reading the ticket: who it is, and
/// its exchange key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthPairingResponse {
    pub ticket_id: Uuid,
    pub device_id: DeviceId,
    pub delegatee_pubkey: DevicePublicKey,
    pub label: String,
    pub exposure: DeviceExposure,
    /// The second machine's X25519 exchange key.
    pub exchange_key: [u8; 32],
    /// Its tag and document key for each persona the ticket names, for the
    /// persona document to list (persona document D17).
    #[serde(default)]
    pub documents: Vec<PairingDeviceDocument>,
}

/// One persona's name for the second machine: its tag and the key that
/// signs its device document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingDeviceDocument {
    pub persona_id: PersonaId,
    pub tag: String,
    pub key: [u8; 32],
}

/// The first machine's exchange key, sent once the response is in hand.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthPairingReveal {
    pub ticket_id: Uuid,
    pub exchange_key: [u8; 32],
}

/// The first machine's last pairing message: what it sends once it has
/// issued, under the pairing's MAC (D38).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthPairingBundle {
    /// Canonical CBOR of a [`PairingBundleBody`], checked as received.
    pub body: Vec<u8>,
    /// The pairing's MAC over `body`, as unpadded base64.
    pub mac: String,
}

/// What a pairing bundle carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingBundleBody {
    pub ticket_id: Uuid,
    pub enrollment: RemoteAuthEnrollmentBundle,
    /// The signed persona document of each persona enrolled, now listing
    /// the second machine (persona document D17).
    #[serde(default)]
    pub persona_documents: Vec<String>,
}

/// Typed handoff bundle the delegator gives the delegatee after accepting a
/// remote-auth pairing response: the signed grant plus the persona wallet roots
/// that let the new device restore those personas' public state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthEnrollmentBundle {
    pub schema_version: u32,
    /// The pairing ticket this bundle completes.
    #[serde(default)]
    pub ticket_id: Option<Uuid>,
    pub grant: DeviceGrantSet,
    /// The wrapped epoch records the grant's persona certificates authorise.
    ///
    /// Carried beside the certificates rather than inside them, so the
    /// delegatee receives key material without the capability statement having
    /// to be re-signed every time an epoch rotates.
    #[serde(default)]
    pub epochs: Vec<WrappedEpochRecord>,
    #[serde(default)]
    pub persona_wallets: Vec<PersonaWalletManifest>,
}

