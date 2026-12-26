#![cfg_attr(doctest, doc = include_str!("../tests/doctests.md"))]
#![doc(html_root_url = "https://docs.rs/personae/0.3.0")]
#![warn(missing_docs)]

pub mod carry;
pub mod delegation;
mod device;
mod device_in_memory;
#[cfg(feature = "ssh")]
pub mod enroll;
mod error;
mod keypair;
mod provider;
#[cfg(feature = "recovery-phrase")]
pub mod recovery_phrase;
mod retained;
pub mod reticulum;
pub mod seal;
pub mod sealed_record_storage;
pub mod sennet;
pub mod shared_key;
#[cfg(feature = "ssh")]
pub mod ssh_ca;
#[cfg(feature = "ssh")]
pub mod ssh_face;
#[cfg(feature = "ssh")]
pub mod ssh_krl;
pub mod startup_unlock;
pub mod tucket;
mod unassociated;
pub mod vault;
pub mod zeroizing_json;

pub use crate::device::{
    DEVICE_AGREE_CONTEXT, DEVICE_AUTHOR_CONTEXT, DEVICE_CARRIER_CONTEXT, DEVICE_DOCUMENT_CONTEXT,
    DEVICE_TAG_CONTEXT, DeviceAgreement, DeviceAuthor, DeviceDocumentKey, DeviceKeyProvider,
    DeviceKeypair, device_tag,
};
pub use crate::device_in_memory::InMemoryDeviceKeys;
pub use crate::error::IdentityError;
pub use crate::keypair::{DerivedKeypair, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature};
pub use crate::provider::{
    AttestationKeys, IdentityProvider, InMemoryProvider, attest_derived_key,
};
pub use crate::retained::{RetainedKeys, RetainedSigner};
pub use crate::seal::{seal_bytes, unseal_bytes};
pub use crate::sealed_record_storage::{
    ResolvedDirectory, SealedRecordChange, SealedRecordStorage,
};
pub use crate::startup_unlock::StartupUnlockMode;
pub use crate::unassociated::{CarrierKeypair, KeyTier, UnassociatedKeypair};
pub use crate::vault::{
    CredentialLineage, ProfileId, ProfileSummary, ProtocolKey, PublicProfile, SlotSummary,
    UnlockTier, default_vault_dir, wallet_dir,
};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct PersonaId(pub uuid::Uuid);

impl PersonaId {
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4())
    }

    pub fn from_uuid(uuid: uuid::Uuid) -> Self {
        Self(uuid)
    }

    pub fn as_uuid(&self) -> &uuid::Uuid {
        &self.0
    }

    pub fn for_master(master: &[u8; 32]) -> Self {
        Self(insigne::persona_uuid(master))
    }

    pub fn default_persona() -> Self {
        Self(uuid::Uuid::from_u128(
            0x0000_0000_0000_0000_0000_0000_0000_0001,
        ))
    }
}

impl Default for PersonaId {
    fn default() -> Self {
        Self::default_persona()
    }
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const STAGE: &str = "pre-alpha";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_provider_signs_and_verifies() {
        let provider = InMemoryProvider::random();
        let kp = provider.derive_keypair(b"test-salt").unwrap();
        let msg = b"hello, mere";
        let sig = kp.sign(msg);
        assert!(kp.public_key().verify(msg, &sig));
    }

    #[test]
    fn derivation_is_deterministic() {
        let seed = [42u8; 32];
        let p1 = InMemoryProvider::from_seed(seed);
        let p2 = InMemoryProvider::from_seed(seed);

        let kp1 = p1.derive_keypair(b"cabal-1").unwrap();
        let kp2 = p2.derive_keypair(b"cabal-1").unwrap();

        assert_eq!(kp1.public_key().to_bytes(), kp2.public_key().to_bytes());
    }

    #[test]
    fn different_salts_yield_different_keys() {
        let p = InMemoryProvider::from_seed([7u8; 32]);
        let k1 = p.derive_keypair(b"cabal-1").unwrap();
        let k2 = p.derive_keypair(b"cabal-2").unwrap();
        assert_ne!(k1.public_key().to_bytes(), k2.public_key().to_bytes());
    }

    #[test]
    fn master_public_key_is_stable() {
        let p = InMemoryProvider::from_seed([13u8; 32]);
        let pk1 = p.master_public_key();
        let pk2 = p.master_public_key();
        assert_eq!(pk1.to_bytes(), pk2.to_bytes());
    }

    #[test]
    fn signature_round_trips_through_bytes() {
        let p = InMemoryProvider::from_seed([0u8; 32]);
        let kp = p.derive_keypair(b"x").unwrap();
        let sig = kp.sign(b"msg");
        let bytes = sig.to_bytes();
        let recovered = Ed25519Signature::from_bytes(&bytes);
        assert!(kp.public_key().verify(b"msg", &recovered));
    }

    #[test]
    fn public_key_round_trips_through_bytes() {
        let p = InMemoryProvider::from_seed([1u8; 32]);
        let pk = p.master_public_key();
        let bytes = pk.to_bytes();
        let recovered = Ed25519PublicKey::from_bytes(&bytes).unwrap();
        assert_eq!(pk.to_bytes(), recovered.to_bytes());
    }

}
