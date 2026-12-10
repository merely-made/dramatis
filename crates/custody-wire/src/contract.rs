// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The messages of §5.6. Every decoder refuses unknown fields, so an extra
//! `approved` or `principal` on a request is an invalid request rather than
//! an ignored hint. Local decisions require the trusted consent channel.

use serde::{Deserialize, Serialize};

use crate::secret::{Bytes, Secret, fixed, fixed_opt};

/// Client to custodian.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ClientMessage {
    /// The first frame. `nonce` correlates this session's replies; it is not
    /// an identity and grants nothing.
    Hello { version: u32, nonce: String },
    /// One typed operation, bound to the session's instance and the
    /// generation the client last observed.
    Request {
        id: u64,
        instance: String,
        generation: u64,
        operation: Operation,
    },
}

/// The operations a principal may be granted. Profile scope is requested
/// explicitly and never implied by the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Operation {
    /// Public status, answerable while locked. Empty braces, not a unit
    /// variant: serde ignores extra fields on internally tagged unit variants.
    Status {},
    /// Sign inside custody. `salt` names the derived key; an empty salt with
    /// [`Purpose::Root`] is the profile master itself.
    Sign {
        profile: String,
        purpose: Purpose,
        salt: Bytes,
        message: Bytes,
    },
    /// The secret bytes of each of `salts`, granted as secrets: never a
    /// keypair, an attestation or the master (persona document D92, D93).
    Release { profile: String, salts: Vec<Bytes> },
    /// Lock now. Admission closes before the reply.
    Lock {},
    /// The documented unlock exception (§5.3): a passphrase over the
    /// mutually authenticated channel, accepted only from a principal granted
    /// unlock. The passphrase is itself the credential.
    Unlock { passphrase: Secret },
    /// Withdraw a named principal's grants until the custodian restarts.
    Revoke { principal: String },
    /// The secret bytes of `salts` from the persona (`profile`, or the open
    /// one) or the wallet's identity seed. H2's general form of
    /// [`Self::Release`].
    Derive {
        source: Source,
        profile: Option<String>,
        salts: Vec<Bytes>,
    },
    /// The root's attestation of the key `salt` derives; no key crosses.
    Attest {
        source: Source,
        profile: Option<String>,
        salt: Bytes,
    },
    /// Sign with the key `salt` derives from `source`, inside custody.
    SignDerived {
        source: Source,
        profile: Option<String>,
        salt: Bytes,
        message: Bytes,
    },
    /// A key born outside every root's derivation tree (release log D3),
    /// created, stored sealed and used inside custody.
    Unassociated { action: UnassociatedAction },
    /// The public key of `source`'s root (a named persona or the wallet).
    PublicKey {
        source: Source,
        profile: Option<String>,
    },
    /// The public identity read model, answerable while locked.
    Snapshot {},
    /// The wallet's public records, answerable while locked: the persona
    /// index and the device roster. No seed, epoch or device secret is in
    /// either, and none of those files is ever opened by the caller.
    WalletPublic {},
    /// One typed identity intent (dramatis names).
    Intent { intent: String, payload: Bytes },
    /// Whether the vault holds `profile`.
    HasProfile { profile: String },
    /// Replace the passphrase; both are credentials, over the checked channel.
    ChangePassphrase { old: Secret, new: Secret },
    /// A terminal vault command run inside custody; public output only.
    VaultCommand {
        profile: String,
        command: String,
        args: Vec<String>,
    },
    /// Keys derived from a persona wallet's current private epoch.
    EpochKeys {
        persona: String,
        device_label: Option<String>,
        keys: Vec<EpochKeyRequest>,
    },
    /// Issue a sited station's RemoteAuth grant with the wallet seed.
    StationGrant {
        request: serde_json::Value,
        issuer_public_key: Bytes,
    },
    /// Revoke one delegated device in the wallet.
    RevokeDevice { device_id: String },
    /// Seal or unseal one retained payload under a persona's current epoch.
    Payload {
        profile: String,
        persona: String,
        master: Bytes,
        scope: Bytes,
        /// The payload's canonical content hash, in eidetic's text form.
        content_hash: String,
        operation: PayloadOperation,
    },
    /// A user SSH certificate for `public_key` (OpenSSH text), signed inside
    /// custody by the certificate authority of `profile` (absent: the open
    /// persona), under that persona's faces; answered as
    /// [`Answer::SshCertificate`]. At most twelve hours, principals the face
    /// carries; the authority's key never leaves.
    MintSshCertificate {
        profile: Option<String>,
        public_key: String,
        principals: Vec<String>,
        valid_for_secs: u64,
    },
    /// This machine's carrier key for wallet `persona` under `label`, made
    /// from its own device seed; answered as [`Answer::Seed`]. A
    /// `device_label` mints the device identity when there is none.
    DeviceCarrierKey {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
    },
    /// This machine's X25519 key-agreement key for `persona` under `label`
    /// (persona document D39); answered as [`Answer::Seed`], the seed being
    /// the X25519 secret.
    DeviceAgreementKey {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
    },
    /// The public key of this machine's author key for `persona` under
    /// `label`; answered as [`Answer::PublicKey`]. The key never leaves.
    DeviceAuthorKey {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
    },
    /// Sign `message` with this machine's author key for `persona` under
    /// `label`, inside custody; answered as [`Answer::Signature`].
    DeviceAuthorSign {
        persona: String,
        device_label: Option<String>,
        label: Bytes,
        message: Bytes,
    },
    /// The signed documents custody holds for wallet `persona` (absent: the
    /// open persona, or the wallet's only one): its persona document and
    /// every device document, each the JSON text that was signed; answered
    /// as [`Answer::Documents`]. Public, and answerable while locked.
    Documents { persona: Option<String> },
    /// Set this machine's entries in its device document for `persona`
    /// (persona document D34): for each label named, custody derives the
    /// author, carrier and agreement keys asked for and takes the services as given,
    /// replacing what that label held; a label named with nothing is
    /// removed, and labels not named are untouched. Custody signs and stores
    /// the document; answered as [`Answer::Documents`].
    PublishDeviceEntries {
        persona: String,
        device_label: Option<String>,
        entries: Vec<DeviceEntry>,
    },
    /// One step of enrolling a second machine (persona document D40);
    /// answered as [`Answer::Pairing`].
    Pairing { step: crate::pairing::PairingStep },
    /// Take a signed persona document for a persona whose document custody
    /// already holds; the later of the two stands (D36). Answered as
    /// [`Answer::DocumentTaken`]. Public, and answerable while locked.
    TakePersonaDocument { document: String },
    /// Make the refresh message for a device this machine enrolled, for the
    /// open persona, after a rotation (persona document D47 to D49).
    /// Answered as [`Answer::Refresh`]; an app carries it.
    MakeRefresh { device_id: String },
    /// Install a refresh message on the machine it was made for; answered
    /// as [`Answer::Refreshed`].
    InstallRefresh { message: Bytes },
}

/// What one label lists in a device's document. `label` is a plain name
/// (lowercase letters, digits and `-`); its bytes are the device-key label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEntry {
    pub label: String,
    /// List the author key (`assertionMethod`).
    pub author: bool,
    /// List the carrier key (`authentication`).
    pub carrier: bool,
    /// List the key-agreement key (`keyAgreement`, D39).
    pub agree: bool,
    pub services: Vec<DeviceService>,
}

/// One address under a label: the carrier's plain name, the service `type`
/// and the `serviceEndpoint`, the last two the caller's text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceService {
    pub carrier: String,
    pub kind: String,
    pub endpoint: String,
}

/// Which root a derivation, attestation or signature comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Persona,
    Wallet,
}

/// One epoch derivation: blake3's `derive_key` under `context` over the epoch
/// secret, followed by this device's public root when `device_bound`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochKeyRequest {
    pub context: String,
    pub device_bound: bool,
    pub public_only: bool,
}

/// One retained-payload operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PayloadOperation {
    Seal { bytes: Bytes },
    Unseal { bytes: Bytes, marker: serde_json::Value },
}

/// What a signature is for, checked against the bytes signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "purpose", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Purpose {
    /// A delegation certificate or revocation in `audience`'s domain, signed
    /// by that domain's scope key (insigne's delegation statements).
    Delegation { audience: String },
    /// The profile master signs `message` directly.
    Root {},
}

/// Custodian to client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ServerMessage {
    /// The session is admitted.
    Opened(Session),
    /// The hello was refused; the connection closes.
    Refused { code: String },
    /// The outcome of one request.
    Outcome {
        request: u64,
        generation: u64,
        outcome: Outcome,
    },
    /// A monotonic lock, unlock, revocation or restart fact.
    Fact(Fact),
}

/// An admitted session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub version: u32,
    /// Fresh per custodian start.
    pub instance: String,
    pub generation: u64,
    pub locked: bool,
    /// The principal's policy name and the OS fact it was matched on.
    pub principal: String,
    pub peer: crate::peer::Peer,
    pub scopes: Vec<Scope>,
    pub limits: Limits,
    /// The hello's nonce, echoed.
    pub nonce: String,
}

/// One granted scope, as the session reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub profile: String,
    pub operation: String,
    pub namespace: String,
    pub consent: String,
}

/// Finite session limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_frame_bytes: u32,
    pub max_queued_operations: u32,
    pub noninteractive_ms: u64,
    pub consent_ms: u64,
}

/// A typed outcome. A client that loses its connection reports
/// [`Outcome::Unknown`]: an ambiguous mutation is never retried as success.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Outcome {
    Success { answer: Answer },
    Refused { code: String },
    /// Partly done: the answer says what is true.
    Degraded { code: String, answer: Option<Answer> },
    Unknown { code: String },
}

impl Outcome {
    /// A refusal with a stable code.
    pub fn refused(code: &str) -> Self {
        Self::Refused { code: code.into() }
    }

    /// An unknown outcome with a stable code.
    pub fn unknown(code: &str) -> Self {
        Self::Unknown { code: code.into() }
    }

    /// The refusal or unknown code, if any.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Success { .. } => None,
            Self::Refused { code } | Self::Degraded { code, .. } | Self::Unknown { code } => {
                Some(code)
            },
        }
    }
}

/// What a principal may do with an unassociated key. The master stays out of
/// reach: the key shares nothing with it, and the store is sealed under a key
/// only the unlocked custodian derives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum UnassociatedAction {
    /// Mint a fresh key; answers its public key.
    Create {},
    /// Sign inside custody with the key `public_key` names.
    Sign { public_key: Bytes, message: Bytes },
}

/// What a successful operation answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Answer {
    Status {
        status: Status,
    },
    Signature {
        #[serde(with = "fixed")]
        public_key: [u8; 32],
        #[serde(with = "fixed")]
        signature: [u8; 64],
        /// The master's attestation of a derived signing key; absent for a
        /// root signature.
        attestation: Option<AttestationParts>,
    },
    /// The secret bytes of each salt asked for, in order, and the public key
    /// of the root they come from (D93).
    Secrets {
        #[serde(with = "fixed")]
        master_public_key: [u8; 32],
        secrets: Vec<ReleasedSecret>,
    },
    /// A released device carrier key: its public half and seed. For a
    /// device key-agreement key, its X25519 public half and secret.
    Seed {
        #[serde(with = "fixed")]
        public_key: [u8; 32],
        seed: Secret,
    },
    Lock {
        report: LockReport,
    },
    Unlocked {
        generation: u64,
    },
    Revoked {
        generation: u64,
    },
    /// The mutation is done; nothing to report.
    Done {},
    PublicKey {
        #[serde(with = "fixed")]
        key: [u8; 32],
    },
    Bool {
        value: bool,
    },
    Attestation {
        attestation: AttestationParts,
    },
    Snapshot {
        snapshot: Box<dramatis::view::IdentitySurfaceSnapshot>,
    },
    /// The wallet's public records. `personas` are the persona UUIDs that
    /// hold a wallet manifest, sorted; `roster` is the device roster as
    /// stored, absent when the wallet has none.
    WalletPublic {
        personas: Vec<String>,
        roster: Option<serde_json::Value>,
    },
    /// A public result record (intent outcome, grant, revocation, cards,
    /// receipts), carried as JSON.
    Value {
        value: serde_json::Value,
    },
    VaultOutput {
        text: String,
    },
    VaultEnrollment {
        target: String,
        script: String,
        confirmation: String,
    },
    EpochKeys {
        keys: Vec<ReleasedEpochKey>,
    },
    /// An OpenSSH user certificate, in text form.
    SshCertificate {
        certificate: String,
    },
    /// A persona's signed documents as custody holds them: the persona
    /// document, every device document, and this machine's own tag when
    /// custody is unlocked. Each text carries its own proof; the reader
    /// checks it.
    Documents {
        persona: Option<String>,
        devices: Vec<String>,
        tag: Option<String>,
    },
    Payload {
        bytes: Bytes,
        marker: Option<serde_json::Value>,
    },
    /// What one pairing step made: the message to carry to the other
    /// machine, and the code to compare once both keys are in hand.
    Pairing {
        message: Option<Bytes>,
        code: Option<String>,
    },
    /// What taking a persona document did: whether it replaced the one
    /// held, and whether the one that stands lists this machine for the
    /// persona (absent while locked or with no device identity).
    DocumentTaken { stored: bool, listed: Option<bool> },
    /// A refresh message, sealed for one device.
    Refresh { message: Bytes },
    /// What an installed refresh left: the persona, the rotation count now
    /// held, and of the persona document it carried what
    /// [`Answer::DocumentTaken`] says.
    Refreshed {
        persona: String,
        rotation: u64,
        stored: bool,
        listed: Option<bool>,
    },
}

/// One released epoch key: the request it answers and the derived secret,
/// or the Ed25519 public key it seeds when the request was public-only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasedEpochKey {
    pub request: EpochKeyRequest,
    pub key: Secret,
}

/// Public status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub instance: String,
    pub generation: u64,
    pub locked: bool,
    pub profile: Option<String>,
    #[serde(with = "fixed_opt")]
    pub master_public_key: Option<[u8; 32]>,
    /// What protects the vault, for the owner to read.
    pub protection: String,
    /// The wallet root's public key, absent with no wallet or while locked.
    #[serde(with = "fixed_opt", default)]
    pub wallet_public_key: Option<[u8; 32]>,
    /// Why a persona was or was not carried from an old wallet (D25), for
    /// the owner to read; absent when there is nothing to say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_carry: Option<String>,
}

/// One released secret: the salt and its 32 bytes, the seed a derived key
/// would have; never its public half or an attestation (D93).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasedSecret {
    pub salt: Bytes,
    pub secret: Secret,
}

/// A derived-key attestation as plain parts, so the wire needs no identity
/// crate. Clients rebuild insigne's attestation and check it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationParts {
    #[serde(with = "fixed")]
    pub master: [u8; 32],
    #[serde(with = "fixed")]
    pub derived: [u8; 32],
    pub signature: Bytes,
}

/// The three separate lock facts of §5.4.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockReport {
    pub generation: u64,
    /// The root and every grant are gone from memory.
    pub memory_locked: bool,
    /// In-flight operations finished or were refused within the drain budget.
    pub drained: bool,
    /// The persisted restart barrier was written and synced.
    pub durable: bool,
}

/// Why the generation moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FactCause {
    Lock,
    Unlock,
    Revoke,
    /// The active profile or master changed. Older strict version-1 decoders
    /// disconnect on this fact and must reconnect using this supplier cohort.
    ProfileChanged,
}

/// A monotonic invalidation fact. Honest clients forget released keys of
/// every earlier generation on receipt; a later unlock cannot clear the fact
/// that the generation advanced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    pub instance: String,
    pub generation: u64,
    pub cause: FactCause,
    pub locked: bool,
    pub report: Option<LockReport>,
    pub revoked: Option<String>,
}

/// A consent petition: custodian-generated digest and public summary, no
/// secret payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Petition {
    pub request: u64,
    pub digest: String,
    pub generation: u64,
    /// The authenticated principal asking, by policy name.
    pub principal: String,
    pub operation: String,
    pub profile: String,
    pub namespace: String,
    /// BLAKE3 of the bytes to be signed or the salts to be released.
    pub payload_digest: String,
    pub expires_in_ms: u64,
}
