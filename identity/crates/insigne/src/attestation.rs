use serde::{Deserialize, Serialize};

#[cfg(feature = "verify")]
use crate::check::CheckFault;
use crate::key::TypedKey;

const ATTESTATION_VERSION: u16 = 1;
const ATTESTATION_DOMAIN: &[u8] = b"personae/derived-key-attestation/v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedKeyAttestation {
    format_version: u16,
    master: [u8; 32],
    derived: [u8; 32],
    signature: Vec<u8>,
}

impl DerivedKeyAttestation {
    pub fn message(master: &[u8; 32], derived: &[u8; 32], salt: &[u8]) -> Vec<u8> {
        message(ATTESTATION_VERSION, master, derived, salt)
    }

    pub fn from_parts(master: [u8; 32], derived: [u8; 32], signature: Vec<u8>) -> Self {
        Self {
            format_version: ATTESTATION_VERSION,
            master,
            derived,
            signature,
        }
    }

    pub fn master(&self) -> &[u8; 32] {
        &self.master
    }

    pub fn derived(&self) -> &[u8; 32] {
        &self.derived
    }

    pub fn master_key(&self) -> TypedKey {
        TypedKey::ed25519(self.master)
    }

    pub fn derived_key(&self) -> TypedKey {
        TypedKey::ed25519(self.derived)
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    #[cfg(feature = "verify")]
    pub fn check(&self, salt: &[u8]) -> Result<CheckedAttestation<'_>, CheckFault> {
        if self.format_version != ATTESTATION_VERSION {
            return Err(CheckFault::Malformed);
        }
        let message = message(self.format_version, &self.master, &self.derived, salt);
        if !crate::check::ed25519(&self.master, &self.signature, &message) {
            return Err(CheckFault::BadSignature);
        }
        Ok(CheckedAttestation { attestation: self })
    }
}

#[cfg(feature = "verify")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedAttestation<'a> {
    attestation: &'a DerivedKeyAttestation,
}

#[cfg(feature = "verify")]
impl<'a> CheckedAttestation<'a> {
    pub fn attestation(&self) -> &'a DerivedKeyAttestation {
        self.attestation
    }

    pub fn master(&self) -> &'a [u8; 32] {
        &self.attestation.master
    }

    pub fn derived(&self) -> &'a [u8; 32] {
        &self.attestation.derived
    }

    pub fn master_key(&self) -> TypedKey {
        self.attestation.master_key()
    }

    pub fn derived_key(&self) -> TypedKey {
        self.attestation.derived_key()
    }
}

fn message(version: u16, master: &[u8; 32], derived: &[u8; 32], salt: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(ATTESTATION_DOMAIN.len() + 2 + 8 + salt.len() + 32 + 32);
    message.extend_from_slice(ATTESTATION_DOMAIN);
    message.extend_from_slice(&version.to_le_bytes());
    message.extend_from_slice(&(salt.len() as u64).to_le_bytes());
    message.extend_from_slice(salt);
    message.extend_from_slice(master);
    message.extend_from_slice(derived);
    message
}
