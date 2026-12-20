use insigne::{DerivedKeyAttestation, SignedDelegationCertificate, TypedKey};
use serde::{Deserialize, Serialize};

use crate::ProofMethod;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyProof {
    Attestation {
        attestation: DerivedKeyAttestation,
        salt: Vec<u8>,
    },
    Delegation(Box<SignedDelegationCertificate>),
    Other {
        method: ProofMethod,
        format: String,
        bytes: Vec<u8>,
    },
}

impl KeyProof {
    pub fn method(&self) -> ProofMethod {
        match self {
            Self::Attestation { .. } | Self::Delegation(_) => ProofMethod::Signature,
            Self::Other { method, .. } => method.clone(),
        }
    }

    pub(crate) fn binds(&self, key: &TypedKey, root: Option<&TypedKey>) -> bool {
        match self {
            Self::Attestation { attestation, .. } => {
                *key == attestation.derived_key() && root == Some(&attestation.master_key())
            },
            Self::Delegation(signed) => {
                *key == TypedKey::ed25519(signed.certificate.subject)
                    && root == Some(&TypedKey::ed25519(signed.certificate.issuer))
            },
            Self::Other { .. } => true,
        }
    }
}

#[cfg(test)]
#[path = "proof_tests.rs"]
mod tests;
