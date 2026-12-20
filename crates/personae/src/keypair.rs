use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::IdentityError;

#[derive(Clone)]
pub struct Ed25519Keypair(Box<SigningKey>);

impl ZeroizeOnDrop for Ed25519Keypair {}

#[derive(Clone)]
pub struct DerivedKeypair(Ed25519Keypair);

impl DerivedKeypair {
    pub(crate) fn new(keypair: Ed25519Keypair) -> Self {
        Self(keypair)
    }

    pub fn into_keypair(self) -> Ed25519Keypair {
        self.0
    }
}

impl std::ops::Deref for DerivedKeypair {
    type Target = Ed25519Keypair;

    fn deref(&self) -> &Ed25519Keypair {
        &self.0
    }
}

impl ZeroizeOnDrop for DerivedKeypair {}

impl Ed25519Keypair {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("OS randomness available");
        let keypair = Self(Box::new(SigningKey::from_bytes(&seed)));
        seed.zeroize();
        keypair
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(Box::new(SigningKey::from_bytes(&seed)))
    }

    pub fn to_seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey(self.0.verifying_key())
    }

    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        Ed25519Signature(self.0.sign(message))
    }

    pub fn derive_child(&self, salt: &[u8]) -> Ed25519Keypair {
        let mut master_seed = self.0.to_bytes();

        let digest = blake3::keyed_hash(&master_seed, salt);
        let child_seed = *digest.as_bytes();

        master_seed.zeroize();

        Ed25519Keypair::from_seed(child_seed)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Ed25519PublicKey(VerifyingKey);

impl Ed25519PublicKey {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, IdentityError> {
        VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| IdentityError::InvalidPublicKey)
    }

    pub fn verify(&self, message: &[u8], signature: &Ed25519Signature) -> bool {
        self.0.verify(message, &signature.0).is_ok()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ed25519Signature(Signature);

impl Ed25519Signature {
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        Self(Signature::from_bytes(bytes))
    }
}
