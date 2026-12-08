// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Keys made on the device (persona document D3, D4, D8).
//!
//! A device key comes from this machine's own private `device_seed`, the
//! persona's id and a caller's label, and nothing else: a sibling device or
//! a master holder cannot recompute it. A [`DeviceKeypair`] is a carrier key
//! a transport binds; a [`DeviceAuthor`] signs log operations and never gives
//! up its secret; a [`DeviceAgreement`] is the X25519 key a transport agrees
//! keys with (D39).
//!
//! Per persona and without a label, the same seed gives the device's
//! [`device_tag`] (D13, D18), its name in the persona document, and its
//! [`DeviceDocumentKey`] (D17), which signs the device's own document and
//! never leaves.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::carry::LocalDeviceIdentity;
use crate::{Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, IdentityError, PersonaId};

/// The blake3 context of a device carrier key.
pub const DEVICE_CARRIER_CONTEXT: &str = "dramatis.device.carrier.v1";
/// The blake3 context of a device author key.
pub const DEVICE_AUTHOR_CONTEXT: &str = "dramatis.device.author.v1";

/// The blake3 context of a device key-agreement key.
pub const DEVICE_AGREE_CONTEXT: &str = "dramatis.device.agree.v1";

/// The blake3 context of the key that signs a device's document.
pub const DEVICE_DOCUMENT_CONTEXT: &str = "dramatis.device.document.v1";
/// The blake3 context of a device's tag.
pub const DEVICE_TAG_CONTEXT: &str = "dramatis.device.tag.v1";

/// `derive_key(context, device_seed ‖ persona)`.
fn per_persona(context: &str, device: &LocalDeviceIdentity, persona: PersonaId) -> [u8; 32] {
    let mut material = Zeroizing::new([0u8; 48]);
    material[..32].copy_from_slice(&device.device_seed);
    material[32..].copy_from_slice(persona.as_uuid().as_bytes());
    blake3::derive_key(context, &*material)
}

/// This device's tag for `persona`: the first 80 bits of its derivation as
/// 16 characters of lowercase base32 (RFC 4648, no padding). Public, stable
/// for the persona, and unlinkable across personas on one machine.
pub fn device_tag(device: &LocalDeviceIdentity, persona: PersonaId) -> String {
    let derived = per_persona(DEVICE_TAG_CONTEXT, device, persona);
    data_encoding::BASE32_NOPAD
        .encode(&derived[..10])
        .to_ascii_lowercase()
}

/// The key that signs this device's document for one persona: it answers
/// its public key and signs, and offers no way to read its seed.
pub struct DeviceDocumentKey(Ed25519Keypair);

impl DeviceDocumentKey {
    /// This device's document key for `persona`.
    pub fn new(device: &LocalDeviceIdentity, persona: PersonaId) -> Self {
        let mut seed = per_persona(DEVICE_DOCUMENT_CONTEXT, device, persona);
        let keypair = Ed25519Keypair::from_seed(seed);
        seed.zeroize();
        Self(keypair)
    }

    /// The public key the persona document lists under the device's tag.
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.0.public_key()
    }

    /// Sign `message`; the key stays here.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        self.0.sign(message)
    }
}

impl ZeroizeOnDrop for DeviceDocumentKey {}

/// `derive_key(context, device_seed ‖ persona ‖ u32_le(label.len()) ‖ label)`.
fn derive_seed(
    context: &str,
    device: &LocalDeviceIdentity,
    persona: PersonaId,
    label: &[u8],
) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let length = u32::try_from(label.len())
        .map_err(|_| IdentityError::DerivationFailed("device key label is too long".into()))?;
    let mut material = Zeroizing::new(Vec::with_capacity(52 + label.len()));
    material.extend_from_slice(&device.device_seed);
    material.extend_from_slice(persona.as_uuid().as_bytes());
    material.extend_from_slice(&length.to_le_bytes());
    material.extend_from_slice(label);
    Ok(Zeroizing::new(blake3::derive_key(context, &material)))
}

/// The Ed25519 key of [`derive_seed`].
fn derive(
    context: &str,
    device: &LocalDeviceIdentity,
    persona: PersonaId,
    label: &[u8],
) -> Result<Ed25519Keypair, IdentityError> {
    derive_seed(context, device, persona, label).map(|seed| Ed25519Keypair::from_seed(*seed))
}

/// A carrier key made on this device for one persona and label.
#[derive(Clone)]
pub struct DeviceKeypair(Ed25519Keypair);

impl DeviceKeypair {
    /// This device's carrier key for `persona` under `label`.
    ///
    /// # Errors
    ///
    /// A label longer than `u32::MAX` bytes.
    pub fn carrier(
        device: &LocalDeviceIdentity,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Self, IdentityError> {
        derive(DEVICE_CARRIER_CONTEXT, device, persona, label).map(Self)
    }

    /// A carrier key custody released, as [`DeviceKeyProvider::device_carrier`]
    /// wraps it; nothing outside personae builds one from bytes.
    pub(crate) fn new(keypair: Ed25519Keypair) -> Self {
        Self(keypair)
    }

    /// The keypair itself, for an API that takes a plain one.
    pub fn into_keypair(self) -> Ed25519Keypair {
        self.0
    }
}

impl std::ops::Deref for DeviceKeypair {
    type Target = Ed25519Keypair;

    fn deref(&self) -> &Ed25519Keypair {
        &self.0
    }
}

impl ZeroizeOnDrop for DeviceKeypair {}

/// An author key made on this device: it answers its public key and signs,
/// and offers no way to read its seed.
pub struct DeviceAuthor(Ed25519Keypair);

impl DeviceAuthor {
    /// This device's author key for `persona` under `label`.
    ///
    /// # Errors
    ///
    /// A label longer than `u32::MAX` bytes.
    pub fn new(
        device: &LocalDeviceIdentity,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Self, IdentityError> {
        derive(DEVICE_AUTHOR_CONTEXT, device, persona, label).map(Self)
    }

    /// The public key a log operation verifies under.
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.0.public_key()
    }

    /// Sign `message`; the key stays here.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        self.0.sign(message)
    }
}

impl ZeroizeOnDrop for DeviceAuthor {}

/// An X25519 key-agreement key made on this device for one persona and label
/// (D39). Its secret goes to the transport that agrees keys with it.
pub struct DeviceAgreement(x25519_dalek::StaticSecret);

impl DeviceAgreement {
    /// This device's key-agreement key for `persona` under `label`.
    ///
    /// # Errors
    ///
    /// A label longer than `u32::MAX` bytes.
    pub fn new(
        device: &LocalDeviceIdentity,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Self, IdentityError> {
        derive_seed(DEVICE_AGREE_CONTEXT, device, persona, label)
            .map(|seed| Self::from_secret(*seed))
    }

    /// A key-agreement secret custody released.
    pub fn from_secret(secret: [u8; 32]) -> Self {
        Self(x25519_dalek::StaticSecret::from(secret))
    }

    /// The public half a device's document lists under `agree`.
    pub fn public_key(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&self.0).to_bytes()
    }

    /// The secret, for the transport that binds it.
    pub fn secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }
}

impl ZeroizeOnDrop for DeviceAgreement {}

/// Where an application gets this device's keys: custody in process or over
/// its route. The carrier and key-agreement keys cross; an author key
/// answers only its public key and signatures.
pub trait DeviceKeyProvider {
    /// The released carrier keypair for `persona` under `label`.
    ///
    /// # Errors
    ///
    /// Whatever custody refused: locked, not granted, no such persona.
    fn carrier_keypair(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Ed25519Keypair, IdentityError>;

    /// The carrier key as the type a transport binds.
    ///
    /// # Errors
    ///
    /// As [`Self::carrier_keypair`].
    fn device_carrier(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<DeviceKeypair, IdentityError> {
        self.carrier_keypair(persona, label).map(DeviceKeypair::new)
    }

    /// The released key-agreement key for `persona` under `label` (D39).
    ///
    /// # Errors
    ///
    /// As [`Self::carrier_keypair`].
    fn agreement_key(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<DeviceAgreement, IdentityError>;

    /// The public key of the author key for `persona` under `label`.
    ///
    /// # Errors
    ///
    /// As [`Self::carrier_keypair`].
    fn author_public_key(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Ed25519PublicKey, IdentityError>;

    /// A signature over `message` with that author key, made where it is.
    ///
    /// # Errors
    ///
    /// As [`Self::carrier_keypair`].
    fn author_sign(
        &self,
        persona: PersonaId,
        label: &[u8],
        message: &[u8],
    ) -> Result<Ed25519Signature, IdentityError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CarrierKeypair;
    use crate::KeyTier;
    use crate::carry::DeviceId;

    fn device(seed: u8) -> LocalDeviceIdentity {
        LocalDeviceIdentity::new(DeviceId::new(), [seed; 32], "test".into())
    }

    /// `device_tag` for seed `[7; 32]` and persona `[9; 16]`.
    const PINNED_TAG: &str = "jo5qj6dxwmp6fckd";

    #[test]
    fn the_derivation_is_the_named_blake3_context_over_seed_persona_and_framed_label() {
        let (device, persona) = (device(7), PersonaId::new());
        let mut material = [7u8; 32].to_vec();
        material.extend_from_slice(persona.as_uuid().as_bytes());
        material.extend_from_slice(&4u32.to_le_bytes());
        material.extend_from_slice(b"mesh");
        let expected = |context| {
            Ed25519Keypair::from_seed(blake3::derive_key(context, &material))
                .public_key()
                .to_bytes()
        };
        let carrier = DeviceKeypair::carrier(&device, persona, b"mesh").unwrap();
        let author = DeviceAuthor::new(&device, persona, b"mesh").unwrap();
        assert_eq!(
            carrier.public_key().to_bytes(),
            expected(DEVICE_CARRIER_CONTEXT)
        );
        assert_eq!(
            author.public_key().to_bytes(),
            expected(DEVICE_AUTHOR_CONTEXT)
        );
        assert_ne!(
            carrier.public_key().to_bytes(),
            author.public_key().to_bytes()
        );
    }

    fn fixed_persona() -> PersonaId {
        PersonaId::from_uuid(uuid::Uuid::from_bytes([9; 16]))
    }

    #[test]
    fn a_tag_is_sixteen_lowercase_base32_characters_of_its_own_derivation() {
        let (device, persona) = (device(7), fixed_persona());
        let mut material = [7u8; 32].to_vec();
        material.extend_from_slice(&[9; 16]);
        let derived = blake3::derive_key(DEVICE_TAG_CONTEXT, &material);
        let tag = device_tag(&device, persona);
        assert_eq!(
            tag,
            data_encoding::BASE32_NOPAD
                .encode(&derived[..10])
                .to_ascii_lowercase()
        );
        assert_eq!(tag.len(), 16);
        assert!(
            tag.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
        );
        // The encoding is RFC 4648's: section 10's vector for "fooba".
        assert_eq!(data_encoding::BASE32_NOPAD.encode(b"fooba"), "MZXW6YTB");
        // Pinned, so the derivation cannot move unnoticed.
        assert_eq!(tag, PINNED_TAG);
    }

    #[test]
    fn tags_and_document_keys_differ_by_device_and_by_persona() {
        let (one, other) = (fixed_persona(), PersonaId::new());
        let tags = [
            device_tag(&device(1), one),
            device_tag(&device(2), one),
            device_tag(&device(1), other),
        ];
        assert_ne!(tags[0], tags[1], "two devices of one persona");
        assert_ne!(tags[0], tags[2], "two personas on one device");
        let key = |seed, persona| {
            DeviceDocumentKey::new(&device(seed), persona)
                .public_key()
                .to_bytes()
        };
        assert_ne!(key(1, one), key(2, one));
        assert_ne!(key(1, one), key(1, other));
        assert_eq!(key(1, one), key(1, one));
    }

    #[test]
    fn the_document_key_is_its_own_context_and_signs() {
        let (device, persona) = (device(7), fixed_persona());
        let mut material = [7u8; 32].to_vec();
        material.extend_from_slice(&[9; 16]);
        let expected =
            Ed25519Keypair::from_seed(blake3::derive_key(DEVICE_DOCUMENT_CONTEXT, &material));
        let key = DeviceDocumentKey::new(&device, persona);
        assert_eq!(
            key.public_key().to_bytes(),
            expected.public_key().to_bytes()
        );
        let signature = key.sign(b"a device document's hash data");
        assert!(
            key.public_key()
                .verify(b"a device document's hash data", &signature)
        );
        let carrier = DeviceKeypair::carrier(&device, persona, b"mesh").unwrap();
        assert_ne!(key.public_key().to_bytes(), carrier.public_key().to_bytes());
    }

    /// The agreement public key for seed `[7; 32]`, persona `[9; 16]` and
    /// label `mesh`, as lowercase hex.
    const PINNED_AGREE: &str = "ce7ea90c257740a7f0359b8d861959579c57c9bd4210e6202ee6ebef1526c323";

    #[test]
    fn an_agreement_key_is_x25519_over_its_own_context() {
        let (device, persona) = (device(7), fixed_persona());
        let mut material = [7u8; 32].to_vec();
        material.extend_from_slice(&[9; 16]);
        material.extend_from_slice(&4u32.to_le_bytes());
        material.extend_from_slice(b"mesh");
        let secret = blake3::derive_key(DEVICE_AGREE_CONTEXT, &material);
        let key = DeviceAgreement::new(&device, persona, b"mesh").unwrap();
        assert_eq!(*key.secret(), secret);
        let expected = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
        assert_eq!(key.public_key(), expected.to_bytes());
        assert_eq!(hex::encode(key.public_key()), PINNED_AGREE);
        // RFC 7748 section 6.1: Alice's public key from her private key.
        let alice: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            hex::encode(DeviceAgreement::from_secret(alice).public_key()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        let carrier = DeviceKeypair::carrier(&device, persona, b"mesh").unwrap();
        let author = DeviceAuthor::new(&device, persona, b"mesh").unwrap();
        assert_ne!(key.public_key(), carrier.public_key().to_bytes());
        assert_ne!(key.public_key(), author.public_key().to_bytes());
    }

    #[test]
    fn two_devices_agree_on_one_secret_and_a_third_does_not() {
        let persona = fixed_persona();
        let key = |seed| DeviceAgreement::new(&device(seed), persona, b"mesh").unwrap();
        let shared = |ours: &DeviceAgreement, theirs: &DeviceAgreement| {
            let secret = x25519_dalek::StaticSecret::from(*ours.secret());
            secret
                .diffie_hellman(&x25519_dalek::PublicKey::from(theirs.public_key()))
                .to_bytes()
        };
        let (one, two, three) = (key(1), key(2), key(3));
        assert_eq!(shared(&one, &two), shared(&two, &one));
        assert_ne!(shared(&one, &two), shared(&three, &two));
        assert_ne!(one.public_key(), two.public_key());
        let other = DeviceAgreement::new(&device(1), PersonaId::new(), b"mesh").unwrap();
        assert_ne!(one.public_key(), other.public_key());
    }

    #[test]
    fn a_device_carrier_key_is_a_carrier_of_the_device_tier() {
        fn bind(key: &impl CarrierKeypair) -> KeyTier {
            key.tier()
        }
        let key = DeviceKeypair::carrier(&device(1), PersonaId::new(), b"mesh").unwrap();
        assert_eq!(bind(&key), KeyTier::Device);
        assert_eq!(
            key.keypair().public_key().to_bytes(),
            key.public_key().to_bytes()
        );
    }

    #[test]
    fn the_label_is_framed_so_persona_and_label_bytes_cannot_slide() {
        let (device, persona) = (device(2), PersonaId::new());
        let a = DeviceAuthor::new(&device, persona, b"ab")
            .unwrap()
            .public_key()
            .to_bytes();
        let b = DeviceAuthor::new(&device, persona, b"a")
            .unwrap()
            .public_key()
            .to_bytes();
        assert_ne!(a, b);
    }
}
