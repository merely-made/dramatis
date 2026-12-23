use crate::{DerivedKeypair, Ed25519Keypair, Ed25519PublicKey, IdentityError};

use insigne::DerivedKeyAttestation;
use zeroize::Zeroizing;

pub trait AttestationKeys {
    fn master_public_key(&self) -> Result<Ed25519PublicKey, IdentityError>;

    fn derived_public_key(&self) -> Result<Ed25519PublicKey, IdentityError>;
}

impl AttestationKeys for DerivedKeyAttestation {
    fn master_public_key(&self) -> Result<Ed25519PublicKey, IdentityError> {
        Ed25519PublicKey::from_bytes(self.master())
    }

    fn derived_public_key(&self) -> Result<Ed25519PublicKey, IdentityError> {
        Ed25519PublicKey::from_bytes(self.derived())
    }
}

pub trait IdentityProvider: Send + Sync {
    fn master_public_key(&self) -> Ed25519PublicKey;

    fn persona_public_key(&self) -> Ed25519PublicKey {
        self.master_public_key()
    }

    fn derive_keypair(&self, salt: &[u8]) -> Result<Ed25519Keypair, IdentityError>;

    fn derived_keypair(&self, salt: &[u8]) -> Result<DerivedKeypair, IdentityError> {
        self.derive_keypair(salt).map(DerivedKeypair::new)
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<DerivedKeyAttestation, IdentityError>;

    fn derived_public_key(&self, salt: &[u8]) -> Result<Ed25519PublicKey, IdentityError> {
        self.derive_keypair(salt).map(|key| key.public_key())
    }

    fn sign_derived(
        &self,
        salt: &[u8],
        message: &[u8],
    ) -> Result<([u8; 32], [u8; 64]), IdentityError> {
        let key = self.derive_keypair(salt)?;
        Ok((key.public_key().to_bytes(), key.sign(message).to_bytes()))
    }

    fn derive_secret(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        self.derive_keypair(salt)
            .map(|key| Zeroizing::new(key.to_seed()))
    }
}

impl<T: IdentityProvider + ?Sized> IdentityProvider for std::sync::Arc<T> {
    fn master_public_key(&self) -> Ed25519PublicKey {
        (**self).master_public_key()
    }

    fn persona_public_key(&self) -> Ed25519PublicKey {
        (**self).persona_public_key()
    }

    fn derive_keypair(&self, salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        (**self).derive_keypair(salt)
    }

    fn derived_keypair(&self, salt: &[u8]) -> Result<DerivedKeypair, IdentityError> {
        (**self).derived_keypair(salt)
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<DerivedKeyAttestation, IdentityError> {
        (**self).attest_derived_key(salt)
    }

    fn derived_public_key(&self, salt: &[u8]) -> Result<Ed25519PublicKey, IdentityError> {
        (**self).derived_public_key(salt)
    }

    fn sign_derived(
        &self,
        salt: &[u8],
        message: &[u8],
    ) -> Result<([u8; 32], [u8; 64]), IdentityError> {
        (**self).sign_derived(salt, message)
    }

    fn derive_secret(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        (**self).derive_secret(salt)
    }
}

pub fn attest_derived_key(master: &Ed25519Keypair, salt: &[u8]) -> DerivedKeyAttestation {
    let master_key = master.public_key().to_bytes();
    let derived = master.derive_child(salt).public_key().to_bytes();
    let signature = master
        .sign(&DerivedKeyAttestation::message(&master_key, &derived, salt))
        .to_bytes()
        .to_vec();
    DerivedKeyAttestation::from_parts(master_key, derived, signature)
}

pub struct InMemoryProvider {
    master: Ed25519Keypair,
    persona: Option<Ed25519PublicKey>,
}

impl InMemoryProvider {
    pub fn random() -> Self {
        Self {
            master: Ed25519Keypair::generate(),
            persona: None,
        }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            master: Ed25519Keypair::from_seed(seed),
            persona: None,
        }
    }

    pub fn under(mut self, persona: Ed25519PublicKey) -> Self {
        self.persona = Some(persona);
        self
    }

    pub fn master_keypair(&self) -> &Ed25519Keypair {
        &self.master
    }
}

impl IdentityProvider for InMemoryProvider {
    fn master_public_key(&self) -> Ed25519PublicKey {
        self.master.public_key()
    }

    fn persona_public_key(&self) -> Ed25519PublicKey {
        self.persona.unwrap_or_else(|| self.master.public_key())
    }

    fn derive_keypair(&self, salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        Ok(self.master.derive_child(salt))
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<DerivedKeyAttestation, IdentityError> {
        Ok(attest_derived_key(&self.master, salt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_keys_sign_and_give_secrets_as_their_keypair_would() {
        let provider = InMemoryProvider::from_seed([0x32; 32]);
        let key = provider.derive_keypair(b"app.author").unwrap();
        assert_eq!(
            provider.derived_public_key(b"app.author").unwrap(),
            key.public_key()
        );
        let (public, signature) = provider.sign_derived(b"app.author", b"op").unwrap();
        assert_eq!(public, key.public_key().to_bytes());
        assert_eq!(signature, key.sign(b"op").to_bytes());
        assert_eq!(*provider.derive_secret(b"app.author").unwrap(), key.to_seed());
    }

    #[test]
    fn derived_key_attestation_binds_master_key_and_salt() {
        let provider = InMemoryProvider::from_seed([0x31; 32]);
        let attestation = provider.attest_derived_key(b"strophe/session/one").unwrap();

        attestation
            .check(b"strophe/session/one")
            .expect("checks under its own salt");
        assert_eq!(
            attestation.check(b"strophe/session/two"),
            Err(insigne::CheckFault::BadSignature)
        );
        assert_eq!(
            attestation.master_public_key().unwrap(),
            provider.master_public_key()
        );
        assert_eq!(
            attestation.derived_public_key().unwrap(),
            provider
                .derive_keypair(b"strophe/session/one")
                .unwrap()
                .public_key()
        );
    }

    #[test]
    fn derived_key_attestation_rejects_tampering() {
        let provider = InMemoryProvider::from_seed([0x31; 32]);
        let attestation = provider.attest_derived_key(b"strophe/session/one").unwrap();
        let mut derived = *attestation.derived();
        derived[0] ^= 1;
        let tampered = DerivedKeyAttestation::from_parts(
            *attestation.master(),
            derived,
            attestation.signature().to_vec(),
        );

        assert_eq!(
            tampered.check(b"strophe/session/one"),
            Err(insigne::CheckFault::BadSignature)
        );
    }
}
