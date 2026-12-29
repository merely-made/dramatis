use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[cfg(feature = "verify")]
use crate::attestation::CheckedAttestation;
use crate::attestation::DerivedKeyAttestation;
#[cfg(feature = "verify")]
use crate::check::CheckFault;

const CERTIFICATE_VERSION: u16 = 1;
const REVOCATION_VERSION: u16 = 1;
const CERTIFICATE_DOMAIN: &[u8] = b"personae/delegation-certificate/v1";
const REVOCATION_DOMAIN: &[u8] = b"personae/delegation-revocation/v1";
const SIGNING_KEY_DOMAIN: &[u8] = b"personae/delegation-signing-key/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DelegationId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelegationParent {
    Root([u8; 32]),
    Certificate(DelegationId),
}

/// A member's writer and carrier, borrowed from one checked place document.
/// Never a wire claim: the receiving place supplies its own current directory.
#[derive(Clone, Copy)]
pub struct PlaceLink<'a> {
    member: &'a [u8; 32],
    writer: &'a [u8; 32],
    carrier: &'a [u8; 32],
    place: [u8; 32],
}

impl<'a> PlaceLink<'a> {
    /// The label under which a place publishes both keys.
    pub fn label(place: [u8; 32]) -> String {
        let hex: String = place.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("place-{hex}")
    }

    /// Resolve both roles from this exact listing, not two lookups by persona.
    #[cfg(feature = "document")]
    pub fn listed(place: [u8; 32], entry: crate::document::directory::Listed<'a>) -> Option<Self> {
        use crate::document::Role;
        let device = entry.device();
        if entry.label() != Self::label(place)
            || device.keys(Role::Author).len() != 1
            || device.keys(Role::Carrier).len() != 1
            || !device.keys(Role::Agree).is_empty()
            || !device.services().is_empty()
        {
            return None;
        }
        Some(Self {
            member: entry.master(),
            writer: entry.key(Role::Author)?,
            carrier: entry.key(Role::Carrier)?,
            place,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityScope {
    pub domain: String,
    pub resource: Vec<u8>,
    pub path_prefix: String,
    pub actions: BTreeSet<String>,
}

impl CapabilityScope {
    pub fn attenuates(&self, parent: &Self) -> bool {
        self.is_well_formed()
            && parent.is_well_formed()
            && self.domain == parent.domain
            && self.resource == parent.resource
            && path_covers(&parent.path_prefix, &self.path_prefix)
            && self.actions.is_subset(&parent.actions)
    }

    fn is_well_formed(&self) -> bool {
        !self.domain.is_empty()
            && !self.resource.is_empty()
            && !self.path_prefix.is_empty()
            && !self.actions.is_empty()
            && self.actions.iter().all(|action| !action.is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationCertificate {
    version: u16,
    pub parent: DelegationParent,
    pub issuer: [u8; 32],
    pub subject: [u8; 32],
    pub scope: CapabilityScope,
    pub not_before_ms: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub remaining_delegation_depth: u16,
    pub nonce: [u8; 32],
}

impl DelegationCertificate {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        parent: DelegationParent,
        issuer: [u8; 32],
        subject: [u8; 32],
        scope: CapabilityScope,
        issued_at_ms: u64,
        not_before_ms: u64,
        expires_at_ms: Option<u64>,
        remaining_delegation_depth: u16,
        nonce: [u8; 32],
    ) -> Self {
        Self {
            version: CERTIFICATE_VERSION,
            parent,
            issuer,
            subject,
            scope,
            issued_at_ms,
            not_before_ms,
            expires_at_ms,
            remaining_delegation_depth,
            nonce,
        }
    }

    #[cfg(feature = "digest")]
    pub fn id(&self) -> DelegationId {
        DelegationId(*blake3::hash(&self.signing_bytes()).as_bytes())
    }

    pub fn is_well_formed(&self) -> bool {
        self.version == CERTIFICATE_VERSION
            && self.issuer != [0; 32]
            && self.subject != [0; 32]
            && self.scope.is_well_formed()
            && self.issued_at_ms <= self.not_before_ms
            && self
                .expires_at_ms
                .is_none_or(|expires| expires >= self.not_before_ms)
    }

    #[cfg(feature = "digest")]
    pub fn attenuates(&self, parent: &Self) -> bool {
        self.issuer == parent.subject && self.narrows(parent)
    }

    /// Only a transport leaf under this member's direct place invitation.
    /// Signatures, trusted root, current time and withdrawal are chain checks.
    #[cfg(feature = "digest")]
    pub fn attenuates_in_place(&self, parent: &Self, link: PlaceLink<'_>) -> bool {
        parent.subject == *link.member
            && parent.scope.resource == link.place
            && parent.remaining_delegation_depth == 1
            && self.issuer == *link.writer
            && self.subject == *link.carrier
            && self.remaining_delegation_depth == 0
            && self.narrows(parent)
    }

    #[cfg(feature = "digest")]
    fn narrows(&self, parent: &Self) -> bool {
        self.is_well_formed()
            && parent.is_well_formed()
            && self.parent == DelegationParent::Certificate(parent.id())
            && self.scope.attenuates(&parent.scope)
            && self.not_before_ms >= parent.not_before_ms
            && expiry_within(self.expires_at_ms, parent.expires_at_ms)
            && parent.remaining_delegation_depth > 0
            && self.remaining_delegation_depth < parent.remaining_delegation_depth
    }

    pub fn covers(&self, path: &str, action: &str, at_ms: u64) -> bool {
        self.is_well_formed()
            && at_ms >= self.not_before_ms
            && self.expires_at_ms.is_none_or(|expires| at_ms <= expires)
            && path_covers(&self.scope.path_prefix, path)
            && self.scope.actions.contains(action)
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        push_bytes(&mut bytes, CERTIFICATE_DOMAIN);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        match self.parent {
            DelegationParent::Root(id) => {
                bytes.push(0);
                bytes.extend_from_slice(&id);
            },
            DelegationParent::Certificate(id) => {
                bytes.push(1);
                bytes.extend_from_slice(&id.0);
            },
        }
        bytes.extend_from_slice(&self.issuer);
        bytes.extend_from_slice(&self.subject);
        push_scope(&mut bytes, &self.scope);
        bytes.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        bytes.extend_from_slice(&self.not_before_ms.to_le_bytes());
        push_expiry(&mut bytes, self.expires_at_ms);
        bytes.extend_from_slice(&self.remaining_delegation_depth.to_le_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDelegationCertificate {
    pub certificate: DelegationCertificate,
    pub signer: DerivedKeyAttestation,
    signature: Vec<u8>,
}

impl SignedDelegationCertificate {
    pub fn from_parts(
        certificate: DelegationCertificate,
        signer: DerivedKeyAttestation,
        signature: Vec<u8>,
    ) -> Self {
        Self {
            certificate,
            signer,
            signature,
        }
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    #[cfg(feature = "verify")]
    pub fn check(&self) -> Result<CheckedCertificate<'_>, CheckFault> {
        let certificate = &self.certificate;
        let signer = check_signed(
            certificate.is_well_formed(),
            &certificate.scope,
            &certificate.issuer,
            &self.signer,
            &self.signature,
            &certificate.signing_bytes(),
        )?;
        Ok(CheckedCertificate {
            signed: self,
            signer,
        })
    }
}

#[cfg(feature = "verify")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedCertificate<'a> {
    signed: &'a SignedDelegationCertificate,
    signer: CheckedAttestation<'a>,
}

#[cfg(feature = "verify")]
impl<'a> CheckedCertificate<'a> {
    pub fn signed(&self) -> &'a SignedDelegationCertificate {
        self.signed
    }

    pub fn certificate(&self) -> &'a DelegationCertificate {
        &self.signed.certificate
    }

    pub fn signer(&self) -> CheckedAttestation<'a> {
        self.signer
    }

    pub fn id(&self) -> DelegationId {
        self.signed.certificate.id()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationRevocation {
    version: u16,
    pub certificate: DelegationId,
    pub issuer: [u8; 32],
    pub scope: CapabilityScope,
    pub nonce: [u8; 32],
    pub at_ms: u64,
}

impl DelegationRevocation {
    pub fn new(
        certificate: DelegationId,
        issuer: [u8; 32],
        scope: CapabilityScope,
        at_ms: u64,
        nonce: [u8; 32],
    ) -> Self {
        Self {
            version: REVOCATION_VERSION,
            certificate,
            issuer,
            scope,
            at_ms,
            nonce,
        }
    }

    pub fn is_well_formed(&self) -> bool {
        self.version == REVOCATION_VERSION && self.scope.is_well_formed()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        push_bytes(&mut bytes, REVOCATION_DOMAIN);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.certificate.0);
        bytes.extend_from_slice(&self.issuer);
        push_scope(&mut bytes, &self.scope);
        bytes.extend_from_slice(&self.at_ms.to_le_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDelegationRevocation {
    pub revocation: DelegationRevocation,
    pub signer: DerivedKeyAttestation,
    signature: Vec<u8>,
}

impl SignedDelegationRevocation {
    pub fn from_parts(
        revocation: DelegationRevocation,
        signer: DerivedKeyAttestation,
        signature: Vec<u8>,
    ) -> Self {
        Self {
            revocation,
            signer,
            signature,
        }
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    #[cfg(feature = "verify")]
    pub fn check(&self) -> Result<CheckedRevocation<'_>, CheckFault> {
        let revocation = &self.revocation;
        let signer = check_signed(
            revocation.is_well_formed(),
            &revocation.scope,
            &revocation.issuer,
            &self.signer,
            &self.signature,
            &revocation.signing_bytes(),
        )?;
        Ok(CheckedRevocation {
            signed: self,
            signer,
        })
    }
}

#[cfg(feature = "verify")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedRevocation<'a> {
    signed: &'a SignedDelegationRevocation,
    signer: CheckedAttestation<'a>,
}

#[cfg(feature = "verify")]
impl<'a> CheckedRevocation<'a> {
    pub fn signed(&self) -> &'a SignedDelegationRevocation {
        self.signed
    }

    pub fn revocation(&self) -> &'a DelegationRevocation {
        &self.signed.revocation
    }

    pub fn signer(&self) -> CheckedAttestation<'a> {
        self.signer
    }
}

#[cfg(feature = "verify")]
fn check_signed<'a>(
    well_formed: bool,
    scope: &CapabilityScope,
    issuer: &[u8; 32],
    signer: &'a DerivedKeyAttestation,
    signature: &[u8],
    signing_bytes: &[u8],
) -> Result<CheckedAttestation<'a>, CheckFault> {
    if !well_formed {
        return Err(CheckFault::Malformed);
    }
    let signer = signer
        .check(&delegation_signing_salt(scope))
        .map_err(|_| CheckFault::BadAttestation)?;
    if signer.master() != issuer {
        return Err(CheckFault::WrongIssuer);
    }
    if !crate::check::ed25519(signer.derived(), signature, signing_bytes) {
        return Err(CheckFault::BadSignature);
    }
    Ok(signer)
}

pub fn delegation_signing_salt(scope: &CapabilityScope) -> Vec<u8> {
    let mut bytes = Vec::new();
    push_bytes(&mut bytes, SIGNING_KEY_DOMAIN);
    push_str(&mut bytes, &scope.domain);
    push_bytes(&mut bytes, &scope.resource);
    bytes
}

pub fn delegation_signing_prefix(domain: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    push_bytes(&mut bytes, SIGNING_KEY_DOMAIN);
    push_str(&mut bytes, domain);
    bytes
}

pub fn path_covers(prefix: &str, path: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

#[cfg(feature = "digest")]
fn expiry_within(child: Option<u64>, parent: Option<u64>) -> bool {
    match (child, parent) {
        (_, None) => true,
        (Some(child), Some(parent)) => child <= parent,
        (None, Some(_)) => false,
    }
}

pub(crate) fn push_scope(bytes: &mut Vec<u8>, scope: &CapabilityScope) {
    push_str(bytes, &scope.domain);
    push_bytes(bytes, &scope.resource);
    push_str(bytes, &scope.path_prefix);
    bytes.extend_from_slice(&(scope.actions.len() as u64).to_le_bytes());
    for action in &scope.actions {
        push_str(bytes, action);
    }
}

pub(crate) fn push_str(bytes: &mut Vec<u8>, value: &str) {
    push_bytes(bytes, value.as_bytes());
}

pub(crate) fn push_bytes(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
    bytes.extend_from_slice(value);
}

pub(crate) fn push_expiry(bytes: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(value) => {
            bytes.push(1);
            bytes.extend_from_slice(&value.to_le_bytes());
        },
        None => bytes.push(0),
    }
}
