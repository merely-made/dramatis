use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckFault {
    Malformed,
    BadAttestation,
    WrongIssuer,
    BadSignature,
}

impl fmt::Display for CheckFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "statement is malformed",
            Self::BadAttestation => "signer's attestation does not check",
            Self::WrongIssuer => "signer is not the statement's issuer",
            Self::BadSignature => "signature does not check",
        })
    }
}

impl std::error::Error for CheckFault {}

pub(crate) fn ed25519(public_key: &[u8; 32], signature: &[u8], message: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let Ok(signature) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    key.verify(message, &Signature::from_bytes(&signature))
        .is_ok()
}
