use serde::{Deserialize, Serialize};

#[cfg(feature = "verify")]
use crate::check::CheckFault;
use crate::delegation::{CapabilityScope, path_covers, push_bytes, push_expiry, push_scope};

const CLAIM_VERSION: u16 = 1;
const CLAIM_DOMAIN: &[u8] = b"insigne/association-claim/v1";
const REVOCATION_DOMAIN: &[u8] = b"insigne/association-revocation/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AssociationId(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssociationClaim {
    version: u16,
    pub subject: [u8; 32],
    pub associate: [u8; 32],
    pub scope: CapabilityScope,
    pub issued_at_ms: u64,
    pub not_before_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub nonce: [u8; 32],
}

impl AssociationClaim {
    pub fn new(
        subject: [u8; 32],
        associate: [u8; 32],
        scope: CapabilityScope,
        issued_at_ms: u64,
        not_before_ms: u64,
        expires_at_ms: Option<u64>,
        nonce: [u8; 32],
    ) -> Self {
        Self {
            version: CLAIM_VERSION,
            subject,
            associate,
            scope,
            issued_at_ms,
            not_before_ms,
            expires_at_ms,
            nonce,
        }
    }

    pub fn is_well_formed(&self) -> bool {
        self.version == CLAIM_VERSION
            && self.subject != [0; 32]
            && self.associate != [0; 32]
            && self.subject != self.associate
            && self.scope.attenuates(&self.scope)
            && self.issued_at_ms <= self.not_before_ms
            && self
                .expires_at_ms
                .is_none_or(|end| end >= self.not_before_ms)
    }

    pub fn active_at(&self, at_ms: u64) -> bool {
        self.is_well_formed()
            && at_ms >= self.not_before_ms
            && self.expires_at_ms.is_none_or(|end| at_ms <= end)
    }

    pub fn covers(&self, path: &str, action: &str, at_ms: u64) -> bool {
        self.active_at(at_ms)
            && path_covers(&self.scope.path_prefix, path)
            && self.scope.actions.contains(action)
    }

    #[cfg(feature = "digest")]
    pub fn id(&self) -> AssociationId {
        AssociationId(*blake3::hash(&self.signing_bytes()).as_bytes())
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        push_bytes(&mut bytes, CLAIM_DOMAIN);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.subject);
        bytes.extend_from_slice(&self.associate);
        push_scope(&mut bytes, &self.scope);
        bytes.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        bytes.extend_from_slice(&self.not_before_ms.to_le_bytes());
        push_expiry(&mut bytes, self.expires_at_ms);
        bytes.extend_from_slice(&self.nonce);
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAssociationClaim {
    pub claim: AssociationClaim,
    signature: Vec<u8>,
}

impl SignedAssociationClaim {
    pub fn from_parts(claim: AssociationClaim, signature: Vec<u8>) -> Self {
        Self { claim, signature }
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    #[cfg(feature = "verify")]
    pub fn check(&self) -> Result<CheckedAssociation<'_>, CheckFault> {
        if !self.claim.is_well_formed() {
            return Err(CheckFault::Malformed);
        }
        if !crate::check::ed25519(
            &self.claim.subject,
            &self.signature,
            &self.claim.signing_bytes(),
        ) {
            return Err(CheckFault::BadSignature);
        }
        Ok(CheckedAssociation { signed: self })
    }
}

#[cfg(feature = "verify")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedAssociation<'a> {
    signed: &'a SignedAssociationClaim,
}

#[cfg(feature = "verify")]
impl<'a> CheckedAssociation<'a> {
    pub fn claim(&self) -> &'a AssociationClaim {
        &self.signed.claim
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssociationRevocation {
    version: u16,
    pub claim: AssociationId,
    pub subject: [u8; 32],
    pub at_ms: u64,
    pub nonce: [u8; 32],
}

impl AssociationRevocation {
    pub fn new(claim: AssociationId, subject: [u8; 32], at_ms: u64, nonce: [u8; 32]) -> Self {
        Self {
            version: CLAIM_VERSION,
            claim,
            subject,
            at_ms,
            nonce,
        }
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        push_bytes(&mut bytes, REVOCATION_DOMAIN);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.claim.0);
        bytes.extend_from_slice(&self.subject);
        bytes.extend_from_slice(&self.at_ms.to_le_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAssociationRevocation {
    pub revocation: AssociationRevocation,
    signature: Vec<u8>,
}

impl SignedAssociationRevocation {
    pub fn from_parts(revocation: AssociationRevocation, signature: Vec<u8>) -> Self {
        Self {
            revocation,
            signature,
        }
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    #[cfg(feature = "verify")]
    pub fn check_for(&self, claim: &AssociationClaim) -> Result<(), CheckFault> {
        let revocation = &self.revocation;
        if revocation.version != CLAIM_VERSION
            || revocation.claim != claim.id()
            || revocation.subject != claim.subject
        {
            return Err(CheckFault::Malformed);
        }
        if !crate::check::ed25519(
            &revocation.subject,
            &self.signature,
            &revocation.signing_bytes(),
        ) {
            return Err(CheckFault::BadSignature);
        }
        Ok(())
    }
}
