use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

use personae::PersonaId;

use serde::{Deserialize, Serialize};

use super::*;

const BLIND_INDEX_CONTEXT: &str = "mere.wallet.private-epoch.blind-index.v1";

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlindedEpochIndex(pub [u8; 32]);

impl std::fmt::Debug for BlindedEpochIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BlindedEpochIndex({})", hex::encode(&self.0[..8]))
    }
}

pub fn blinded_epoch_index(
    persona_id: PersonaId,
    epoch_id: KeyEpochId,
    wrapping_key: [u8; 32],
) -> BlindedEpochIndex {
    let blinding_key = blake3::derive_key(BLIND_INDEX_CONTEXT, &wrapping_key);
    BlindedEpochIndex(
        *blake3::keyed_hash(&blinding_key, &wrapped_epoch_aad(persona_id, epoch_id)).as_bytes(),
    )
}

const BLIND_SLOT_CONTEXT: &str = "mere.wallet.carriage.blind-slot.v1";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BlindedSlotId(pub [u8; 32]);

impl std::fmt::Debug for BlindedSlotId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BlindedSlotId({})", hex::encode(&self.0[..8]))
    }
}

pub fn blinded_slot_id(
    certificate: insigne::delegation::DelegationId,
    wrapping_key: [u8; 32],
) -> BlindedSlotId {
    let blinding_key = blake3::derive_key(BLIND_SLOT_CONTEXT, &wrapping_key);
    BlindedSlotId(*blake3::keyed_hash(&blinding_key, &certificate.0).as_bytes())
}

pub fn wrapped_epoch_aad(persona_id: PersonaId, epoch_id: KeyEpochId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 16 + 30);
    aad.extend_from_slice(b"mere.wallet.private-epoch.v1");
    aad.extend_from_slice(persona_id.as_uuid().as_bytes());
    aad.extend_from_slice(epoch_id.0.as_bytes());
    aad
}

pub fn wrap_private_epoch_material(
    persona_id: PersonaId,
    epoch_id: KeyEpochId,
    epoch_secret: &[u8],
    wrapping_key: [u8; 32],
) -> Result<WrappedEpochMaterial, WrappedEpochError> {
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes).expect("the platform supplies entropy");
    let cipher = XChaCha20Poly1305::new(
        &Key::try_from(&wrapping_key[..]).expect("fixed-length key material"),
    );
    let ciphertext = cipher
        .encrypt(
            &XNonce::try_from(&nonce_bytes[..]).expect("fixed-length key material"),
            Payload {
                msg: epoch_secret,
                aad: &wrapped_epoch_aad(persona_id, epoch_id),
            },
        )
        .map_err(|_| WrappedEpochError::Encrypt)?;
    let mut wrapped_key = nonce_bytes.to_vec();
    wrapped_key.extend_from_slice(&ciphertext);
    Ok(WrappedEpochMaterial {
        index: blinded_epoch_index(persona_id, epoch_id, wrapping_key),
        wrap_format: WRAPPED_PRIVATE_EPOCH_FORMAT_V1.into(),
        wrapped_key,
    })
}

pub fn unwrap_private_epoch_material(
    material: &WrappedEpochMaterial,
    persona_id: PersonaId,
    epoch_id: KeyEpochId,
    wrapping_key: [u8; 32],
) -> Result<Vec<u8>, WrappedEpochError> {
    if material.index != blinded_epoch_index(persona_id, epoch_id, wrapping_key) {
        return Err(WrappedEpochError::WrongEntry);
    }
    if material.wrap_format != WRAPPED_PRIVATE_EPOCH_FORMAT_V1 {
        return Err(WrappedEpochError::UnsupportedWrapFormat(
            material.wrap_format.clone(),
        ));
    }
    if material.wrapped_key.len() < 24 {
        return Err(WrappedEpochError::InvalidWrappedKeyLength);
    }
    let (nonce_bytes, ciphertext) = material.wrapped_key.split_at(24);
    let cipher = XChaCha20Poly1305::new(
        &Key::try_from(&wrapping_key[..]).expect("fixed-length key material"),
    );
    cipher
        .decrypt(
            &XNonce::try_from(&nonce_bytes[..]).expect("fixed-length key material"),
            Payload {
                msg: ciphertext,
                aad: &wrapped_epoch_aad(persona_id, epoch_id),
            },
        )
        .map_err(|_| WrappedEpochError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    #[test]
    fn blinded_slots_do_not_link_devices_and_stay_stable_per_device() {
        let certificate = insigne::delegation::DelegationId([0x42; 32]);
        assert_ne!(
            blinded_slot_id(certificate, [1; 32]),
            blinded_slot_id(certificate, [2; 32])
        );
        assert_eq!(
            blinded_slot_id(certificate, [1; 32]),
            blinded_slot_id(certificate, [1; 32])
        );
        let index = blinded_epoch_index(fixture_persona(), fixture_epoch(), [1; 32]);
        assert_ne!(blinded_slot_id(certificate, [1; 32]).0, index.0);
    }

    #[test]
    fn wrap_private_epoch_material_round_trips() {
        let wrapping_key = [9; 32];
        let epoch_secret = b"persona-private-epoch-secret-v1".to_vec();
        let wrapped = wrap_private_epoch_material(
            fixture_persona(),
            fixture_epoch(),
            &epoch_secret,
            wrapping_key,
        )
        .unwrap();
        assert_eq!(wrapped.wrap_format, WRAPPED_PRIVATE_EPOCH_FORMAT_V1);
        let restored = unwrap_private_epoch_material(
            &wrapped,
            fixture_persona(),
            fixture_epoch(),
            wrapping_key,
        )
        .unwrap();
        assert_eq!(restored, epoch_secret);
    }

    #[test]
    fn wrapped_private_epoch_rejects_wrong_key() {
        let wrapped =
            wrap_private_epoch_material(fixture_persona(), fixture_epoch(), b"secret", [9; 32])
                .unwrap();
        let err =
            unwrap_private_epoch_material(&wrapped, fixture_persona(), fixture_epoch(), [7; 32])
                .unwrap_err();
        assert_eq!(err, WrappedEpochError::WrongEntry);
    }

    #[test]
    fn wrapped_private_epoch_rejects_unknown_format() {
        let material = WrappedEpochMaterial {
            index: blinded_epoch_index(fixture_persona(), fixture_epoch(), [9; 32]),
            wrap_format: "unknown".into(),
            wrapped_key: vec![1, 2, 3],
        };
        let err =
            unwrap_private_epoch_material(&material, fixture_persona(), fixture_epoch(), [9; 32])
                .unwrap_err();
        assert_eq!(
            err,
            WrappedEpochError::UnsupportedWrapFormat("unknown".into())
        );
    }

    #[test]
    fn wrapped_epoch_aad_binds_persona_and_epoch_identity() {
        let wrapping_key = [5; 32];
        let wrapped = wrap_private_epoch_material(
            fixture_persona(),
            fixture_epoch(),
            b"secret",
            wrapping_key,
        )
        .unwrap();
        let err = unwrap_private_epoch_material(
            &wrapped,
            fixture_persona(),
            second_epoch(),
            wrapping_key,
        )
        .unwrap_err();
        assert_eq!(err, WrappedEpochError::WrongEntry);

        let forged = WrappedEpochMaterial {
            index: blinded_epoch_index(fixture_persona(), second_epoch(), wrapping_key),
            wrap_format: wrapped.wrap_format.clone(),
            wrapped_key: wrapped.wrapped_key.clone(),
        };
        let err =
            unwrap_private_epoch_material(&forged, fixture_persona(), second_epoch(), wrapping_key)
                .unwrap_err();
        assert_eq!(err, WrappedEpochError::Decrypt);
    }

    #[test]
    fn two_devices_blind_the_same_persona_differently() {
        let first = blinded_epoch_index(fixture_persona(), fixture_epoch(), [1; 32]);
        let second = blinded_epoch_index(fixture_persona(), fixture_epoch(), [2; 32]);
        assert_ne!(first, second);
    }

    #[test]
    fn a_blinded_index_is_stable_for_one_device() {
        assert_eq!(
            blinded_epoch_index(fixture_persona(), fixture_epoch(), [1; 32]),
            blinded_epoch_index(fixture_persona(), fixture_epoch(), [1; 32])
        );
    }

    #[test]
    fn the_index_separates_personas_and_epochs() {
        let key = [4; 32];
        let base = blinded_epoch_index(fixture_persona(), fixture_epoch(), key);
        assert_ne!(
            base,
            blinded_epoch_index(second_persona(), fixture_epoch(), key)
        );
        assert_ne!(
            base,
            blinded_epoch_index(fixture_persona(), second_epoch(), key)
        );
    }
}
