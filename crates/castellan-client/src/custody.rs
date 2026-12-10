// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The custody route's wire: what an application asks djinn for, and what it
//! hears back (dramatis repo plan, rulings D5, D11, D12, D17).
//!
//! Every application reaches identity and secrets by calling djinn on the
//! first-party door, never by opening a vault, storage or wallet (D5). The
//! route is [`CUSTODY_ROUTE`]; the server half is the resident's
//! `ResidentIdentity::custody` (in Graphshell's `native::resident_identity`),
//! the client half [`super::custody_client`]. Both name these types, so they
//! cannot drift.
//!
//! The split follows D11 ("Mixed"): root-level acts ([`CustodyCall::Attest`],
//! [`CustodyCall::Sign`], [`CustodyCall::IssueStationGrant`],
//! [`CustodyCall::RevokeDevice`]) happen inside djinn and only their results
//! cross. The one thing that crosses as a secret is a namespaced derived key
//! an application needs continuously ([`CustodyCall::Release`]): djinn checks
//! the salt against its release policy, never releases the master, and a lock
//! revokes what it released ([`CustodyCall::WatchLock`]).

use std::path::PathBuf;

use dramatis::roster::Roster;
use dramatis::view::{VaultLockView, VaultProtectionView};
use insigne::DerivedKeyAttestation;
use personae::ProfileId;
use personae::carry::{DeviceGrantSet, RemoteAuthRevocationOutcome};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use ostiary::declaration::{AppAuthority, AuthorityRefusal, CustodyOperation, SaltSource};

/// The resident route custody is served on.
pub const CUSTODY_ROUTE: &str = "custody";

/// Which root a derived key, attestation or signature comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    /// The vault persona in use: transport and sealing keys, mesh authors,
    /// session keys.
    Persona,
    /// The wallet's identity seed: device grants and the stations they
    /// commission (D8, D17).
    Wallet,
}

/// One request on the custody route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "call", rename_all = "snake_case")]
pub enum CustodyCall {
    /// Retained-content encryption through the current profile's custodian.
    /// No epoch key is released. The resident checks app and profile binding.
    Payload(super::custody_payload::PayloadRequest),
    /// Ask the resident to render its own native unlock prompt.
    UnlockNative,
    /// Local Dramatis authentication update; credentials are collected by Djinn.
    ChangePassphraseNative(dramatis::authentication::ChangePassphraseIntentV1),
    /// Lock authority without supplying a secret.
    LockVault,
    /// The lock, the protection and the public roots. Answered Locked or
    /// not; an application uses it to decide whether to show the identity
    /// as pending (D12).
    Status,
    /// The vault's personas, as a picker shows them.
    Roster,
    /// Terminal vault operations run inside djinn. Only public output crosses.
    VaultCommand {
        profile: ProfileId,
        command: String,
        args: Vec<String>,
    },
    /// Switch the persona in use.
    ChooseProfile { profile: ProfileId },
    /// Mint a persona and switch to it.
    CreateProfile {
        profile: ProfileId,
        display_name: String,
    },
    /// Release the derived keys for `salts`, with an attestation for each
    /// (D11). Refused for any salt outside djinn's release policy.
    Release {
        source: KeySource,
        #[serde(with = "b64_list")]
        salts: Vec<Vec<u8>>,
    },
    /// The master's attestation of the key `salt` derives. Signed inside
    /// djinn; no key crosses.
    Attest {
        source: KeySource,
        #[serde(with = "b64")]
        salt: Vec<u8>,
    },
    /// Sign `message` with the key `salt` derives, inside djinn.
    Sign {
        source: KeySource,
        #[serde(with = "b64")]
        salt: Vec<u8>,
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
    /// Issue a sited station's narrow RemoteAuth grant with the wallet's
    /// seed (D17). `issuer_public_key` is the root the station's material
    /// was derived under, checked against the wallet.
    IssueStationGrant {
        request: StationGrantRequest,
        #[serde(with = "b64_32")]
        issuer_public_key: [u8; 32],
    },
    /// Revoke one delegated device in the wallet.
    RevokeDevice { device_id: Uuid },
    /// Wait until the lock leaves `seen`, then answer the new state. An
    /// application holding released keys drops them when this answers
    /// Locked.
    WatchLock { seen: VaultLockView },
    /// Release keys derived from a persona wallet's current private epoch
    /// (D11), for a store whose keys must match on every device of the
    /// persona. The epoch itself never crosses. Refused for any derivation
    /// outside djinn's release policy.
    ReleaseEpochKeys {
        persona: Uuid,
        /// Mint this device's identity under this label if it has none.
        /// Absent, a device-bound key with no device identity is refused.
        device_label: Option<String>,
        keys: Vec<EpochKeyRequest>,
    },
    /// Answer `call` as persona `profile` without switching to it: for an
    /// application whose own identity djinn adopted as a persona apart from
    /// the one in use (D13). Only a status, or a persona release,
    /// attestation or signature, answers this way.
    AsProfile {
        profile: ProfileId,
        inner: Box<CustodyCall>,
    },
    /// This machine's carrier key for wallet `persona` under `label`, made
    /// from its own device seed (persona document D3). `device_label` mints
    /// the device identity when there is none, as for epoch keys.
    DeviceCarrierKey {
        persona: Uuid,
        device_label: Option<String>,
        #[serde(with = "b64")]
        label: Vec<u8>,
    },
    /// This machine's X25519 key-agreement key under `label` (D39).
    DeviceAgreementKey {
        persona: Uuid,
        device_label: Option<String>,
        #[serde(with = "b64")]
        label: Vec<u8>,
    },
    /// The public key of this machine's author key under `label`.
    DeviceAuthorKey {
        persona: Uuid,
        device_label: Option<String>,
        #[serde(with = "b64")]
        label: Vec<u8>,
    },
    /// Sign `message` with this machine's author key under `label`, in djinn.
    DeviceAuthorSign {
        persona: Uuid,
        device_label: Option<String>,
        #[serde(with = "b64")]
        label: Vec<u8>,
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
    /// The signed documents of wallet `persona`; absent, the persona in
    /// use. Public, and answered while locked.
    Documents { persona: Option<Uuid> },
    /// Set this machine's entries in its device document for `persona`
    /// (persona document D34): djinn's custodian derives every key, signs
    /// and stores. A label named with nothing is removed; labels not named
    /// are untouched.
    PublishDeviceEntries {
        persona: Uuid,
        device_label: Option<String>,
        entries: Vec<DeviceEntry>,
    },
    /// One step of enrolling a second machine (persona document D40).
    Pairing(PairingCall),
    /// Hand djinn's custodian a signed persona document for a persona whose
    /// document it holds; the later of the two stands (D36). Public, and
    /// answered while locked.
    TakePersonaDocument { document: String },
    /// After a rotation, on the machine that enrolled `device_id`: that
    /// device's refresh message, sealed for it (persona document D47).
    MakeRefresh { device_id: Uuid },
    /// On the enrolled machine: install a refresh message made for it.
    InstallRefresh {
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
}

impl CustodyCall {
    /// The call a named-persona wrapper carries, or this call.
    pub fn unwrapped(&self) -> &Self {
        match self {
            Self::AsProfile { inner, .. } => inner.unwrapped(),
            call => call,
        }
    }

    /// Which operation this call is, for declarations and grants.
    pub fn operation(&self) -> CustodyOperation {
        match self.unwrapped() {
            Self::Payload(_) => CustodyOperation::Payload,
            Self::UnlockNative => CustodyOperation::UnlockNative,
            Self::ChangePassphraseNative(_) => CustodyOperation::ChangePassphraseNative,
            Self::LockVault => CustodyOperation::LockVault,
            Self::Status => CustodyOperation::Status,
            Self::Roster => CustodyOperation::Roster,
            Self::VaultCommand { .. } => CustodyOperation::VaultCommand,
            Self::ChooseProfile { .. } => CustodyOperation::ChooseProfile,
            Self::CreateProfile { .. } => CustodyOperation::CreateProfile,
            Self::Release { .. } => CustodyOperation::Release,
            Self::Attest { .. } => CustodyOperation::Attest,
            Self::Sign { .. } => CustodyOperation::Sign,
            Self::IssueStationGrant { .. } => CustodyOperation::IssueStationGrant,
            Self::RevokeDevice { .. } => CustodyOperation::RevokeDevice,
            Self::WatchLock { .. } => CustodyOperation::WatchLock,
            Self::ReleaseEpochKeys { .. } => CustodyOperation::ReleaseEpochKeys,
            Self::DeviceCarrierKey { .. } => CustodyOperation::DeviceCarrierKey,
            Self::DeviceAgreementKey { .. } => CustodyOperation::DeviceAgreementKey,
            Self::DeviceAuthorKey { .. } => CustodyOperation::DeviceAuthorKey,
            Self::DeviceAuthorSign { .. } => CustodyOperation::DeviceAuthorSign,
            Self::Documents { .. } => CustodyOperation::Documents,
            Self::PublishDeviceEntries { .. } => CustodyOperation::PublishDeviceEntries,
            Self::Pairing(step) => step.operation(),
            Self::TakePersonaDocument { .. } => CustodyOperation::TakePersonaDocument,
            Self::MakeRefresh { .. } => CustodyOperation::MakeRefresh,
            Self::InstallRefresh { .. } => CustodyOperation::InstallRefresh,
            Self::AsProfile { .. } => unreachable!("unwrapped above"),
        }
    }

    /// Whether this call can be answered as a named persona
    /// ([`CustodyCall::AsProfile`]).
    pub fn answers_as_profile(&self) -> bool {
        matches!(
            self,
            Self::Status
                | Self::Release {
                    source: KeySource::Persona,
                    ..
                }
                | Self::Attest {
                    source: KeySource::Persona,
                    ..
                }
                | Self::Sign {
                    source: KeySource::Persona,
                    ..
                }
        )
    }
}

/// One key derived from a persona's current private epoch: blake3's
/// `derive_key` under `context`, over the epoch secret followed by this
/// device's public root when `device_bound`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochKeyRequest {
    pub context: String,
    pub device_bound: bool,
    /// Answer only the Ed25519 public key the derived bytes seed.
    pub public_only: bool,
}

impl EpochKeyRequest {
    /// A secret derivation.
    pub fn secret(context: impl Into<String>, device_bound: bool) -> Self {
        Self {
            context: context.into(),
            device_bound,
            public_only: false,
        }
    }

    /// The Ed25519 public half of a derivation.
    pub fn public(context: impl Into<String>, device_bound: bool) -> Self {
        Self {
            context: context.into(),
            device_bound,
            public_only: true,
        }
    }
}

/// One released epoch key, answering the request it echoes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasedEpochKey {
    pub request: EpochKeyRequest,
    /// The derived secret, or its Ed25519 public key when the request was
    /// `public_only`.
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

/// A sited station's grant request, as plain fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationGrantRequest {
    pub device_id: Uuid,
    #[serde(with = "b64_32")]
    pub station_ed25519_public_key: [u8; 32],
    pub label: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// What the resident knows about its identity, public parts only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidentStatus {
    pub lock: VaultLockView,
    pub protection: VaultProtectionView,
    /// The persona in use, absent before the vault has one.
    pub profile: Option<ProfileId>,
    /// The persona's master public key, absent while Locked.
    #[serde(default, with = "b64_32_opt")]
    pub persona_public_key: Option<[u8; 32]>,
    /// The wallet root's public key, absent with no wallet or while Locked.
    #[serde(default, with = "b64_32_opt")]
    pub wallet_public_key: Option<[u8; 32]>,
    /// Where the wallet's public records live, for an application that reads
    /// already-public state (grant sets, the device roster) itself.
    pub wallet_root: Option<PathBuf>,
    /// Authoritative transition evidence when supplied by a separate custodian.
    /// Absence is a legacy capability, never a synthetic generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_epoch: Option<CustodyEpoch>,
    /// Why a persona was or was not carried from an old wallet (persona
    /// document D25), a sentence a host can show; absent with nothing to say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_carry: Option<String>,
    /// The resident was started for one profile and the custodian holds
    /// another; identity stays pending until the profile intent switches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_mismatch: Option<dramatis::view::ProfileMismatch>,
}

/// Authoritative custodian lifetime and invalidation generation. It is public
/// transition evidence, not a key, grant or proof of a completed effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyEpoch {
    pub instance: String,
    pub generation: u64,
}

impl CustodyEpoch {
    pub fn valid(&self) -> bool {
        !self.instance.is_empty() && self.instance.len() <= 256
    }
}

/// One released secret: its salt and 32 bytes, never a keypair (persona
/// document D93).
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

/// djinn's answer to one call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum CustodyAnswer {
    PassphraseChange {
        receipt: dramatis::authentication::PassphraseChangeReceiptV1,
    },
    Payload {
        result: super::custody_payload::PayloadResult,
    },
    /// Public CA installation material. The terminal executes SSH after the
    /// keeper releases its mutex, allowing the resident agent to authenticate.
    VaultEnrollment {
        target: String,
        script: String,
        confirmation: String,
    },
    /// Public terminal text produced by a keeper-owned command.
    VaultOutput {
        text: String,
    },
    Status(ResidentStatus),
    Roster(Roster),
    /// The call changed state and has nothing to report.
    Done,
    /// The secrets asked for, and the persona they come from.
    Secrets {
        #[serde(with = "b64_32")]
        master: [u8; 32],
        secrets: Vec<ReleasedSecret>,
    },
    Attestation(DerivedKeyAttestation),
    Signature {
        #[serde(with = "b64_32")]
        public_key: [u8; 32],
        #[serde(with = "b64")]
        signature: Vec<u8>,
    },
    StationGrant(DeviceGrantSet),
    Revoked(RemoteAuthRevocationOutcome),
    Lock(VaultLockView),
    /// The epoch keys asked for, in request order.
    /// A struct variant: the internal `answer` tag cannot sit beside a bare
    /// sequence.
    EpochKeys {
        keys: Vec<ReleasedEpochKey>,
    },
    /// A released device carrier key.
    DeviceCarrierKey(ReleasedDeviceKey),
    /// A released device key-agreement key: its X25519 public half, and its
    /// secret in `seed`.
    DeviceAgreementKey(ReleasedDeviceKey),
    /// A device author key's public half; the key stays in djinn.
    DeviceAuthorKey {
        #[serde(with = "b64_32")]
        public_key: [u8; 32],
    },
    /// A persona's signed documents, as text.
    Documents(PersonaDocuments),
    /// What a pairing step made.
    Pairing(PairingMade),
    /// What custody did with a persona document handed to it.
    DocumentTaken(TakenDocument),
    /// A refresh message for an app to carry; it reads nothing inside.
    Refresh {
        #[serde(with = "b64")]
        message: Vec<u8>,
    },
    /// What an installed refresh left.
    Refreshed(RefreshInstalled),
}

/// A released device key: a carrier key's public half and seed, or a
/// key-agreement key's X25519 public half and secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasedDeviceKey {
    #[serde(with = "b64_32")]
    pub public_key: [u8; 32],
    #[serde(with = "b64_32")]
    pub seed: [u8; 32],
}

impl std::fmt::Debug for ReleasedDeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedDeviceKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl Drop for ReleasedDeviceKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seed);
    }
}

/// Why djinn did not answer a call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum CustodyRefusal {
    /// This host serves no custody route.
    #[error("this host does not serve custody")]
    NotServed,
    /// The vault (or the wallet) is locked: the identity is pending (D12).
    #[error("the identity is locked")]
    Locked,
    /// The salt is outside the release policy; the key stays in djinn.
    #[error("djinn does not release this key")]
    NotReleasable,
    /// The resident has no wallet to act with.
    #[error("the resident has no wallet")]
    NoWallet,
    /// The wallet holds no such persona.
    #[error("the wallet holds no such persona")]
    NoPersona,
    /// The request itself was refused, with the reason.
    #[error("refused: {reason}")]
    Refused { reason: String },
    /// The act failed inside djinn.
    #[error("failed: {reason}")]
    Failed { reason: String },
    /// The application's declaration does not name this; nothing was tried.
    #[error("undeclared: {what}")]
    Undeclared { what: String },
    /// The application declared this, and its owner has not granted it.
    #[error("not granted: {what}")]
    NotGranted { what: String },
}

impl From<AuthorityRefusal> for CustodyRefusal {
    fn from(refusal: AuthorityRefusal) -> Self {
        match refusal {
            AuthorityRefusal::Undeclared { what, .. } => Self::Undeclared { what },
            AuthorityRefusal::NotGranted { what, .. } => Self::NotGranted { what },
        }
    }
}

impl CustodyCall {
    /// Whether `authority` lets this connection make this call: its
    /// operation, each epoch derivation it asks for, and each salt it
    /// releases, attests or signs with, declared and granted. The resident's
    /// floors (never the master, its own special scopes) still apply after
    /// this.
    pub fn admitted_by(&self, authority: &AppAuthority) -> Result<(), CustodyRefusal> {
        authority.custody_operation(self.operation())?;
        match self.unwrapped() {
            CustodyCall::ReleaseEpochKeys { keys, .. } => {
                for key in keys {
                    authority.epoch(&key.context, key.device_bound, key.public_only)?;
                }
            },
            CustodyCall::Release { source, salts } => {
                for salt in salts {
                    authority.salt((*source).into(), salt, true)?;
                }
            },
            CustodyCall::Attest { source, salt } | CustodyCall::Sign { source, salt, .. } => {
                authority.salt((*source).into(), salt, false)?;
            },
            CustodyCall::DeviceCarrierKey { label, .. }
            | CustodyCall::DeviceAgreementKey { label, .. }
            | CustodyCall::DeviceAuthorKey { label, .. }
            | CustodyCall::DeviceAuthorSign { label, .. } => authority.device_label(label)?,
            CustodyCall::PublishDeviceEntries { entries, .. } => {
                for entry in entries {
                    authority.device_label(entry.label.as_bytes())?;
                }
            },
            _ => {},
        }
        Ok(())
    }
}

impl From<KeySource> for SaltSource {
    fn from(source: KeySource) -> Self {
        match source {
            KeySource::Persona => Self::Persona,
            KeySource::Wallet => Self::Wallet,
        }
    }
}

mod documents;
pub use documents::{
    DeviceEntry, DeviceService, PersonaDocuments, RefreshInstalled, TakenDocument,
};

mod pairing;
pub use pairing::{PairingCall, PairingMade};

mod codec;
pub(super) use codec::b64;
use codec::{b64_32, b64_32_opt, b64_list};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod envelope_tests;
