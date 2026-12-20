use std::collections::HashMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use eidetic::{Hash, PayloadSealer, SealEpochId, SealedBlobRef};

use personae::PersonaId;
use crate::wallet_store::KeyEpochId;

const CODICIL_SEAL_FORMAT_V1: &str = "xchacha20poly1305-v1";
const CODICIL_SEAL_KEY_CONTEXT: &str = "mere.pandect.engram_seal.key.v1";

fn derive_codicil_key(epoch_secret: &[u8]) -> [u8; 32] {
    blake3::derive_key(CODICIL_SEAL_KEY_CONTEXT, epoch_secret)
}

fn epoch_to_seal_id(epoch: KeyEpochId) -> SealEpochId {
    SealEpochId(*epoch.0.as_bytes())
}

pub struct WalletEpochSealer {
    persona: PersonaId,
    current: SealEpochId,
    keys: HashMap<SealEpochId, [u8; 32]>,
    scope: Option<Vec<u8>>,
}

impl WalletEpochSealer {
    pub fn from_epoch(persona: PersonaId, epoch_id: KeyEpochId, epoch_secret: &[u8]) -> Self {
        let current = epoch_to_seal_id(epoch_id);
        let mut keys = HashMap::new();
        keys.insert(current, derive_codicil_key(epoch_secret));
        Self {
            persona,
            current,
            keys,
            scope: None,
        }
    }

    pub fn with_epoch(mut self, epoch_id: KeyEpochId, epoch_secret: &[u8]) -> Self {
        self.keys
            .insert(epoch_to_seal_id(epoch_id), derive_codicil_key(epoch_secret));
        self
    }

    pub fn with_scope(mut self, scope: Vec<u8>) -> Self {
        self.scope = Some(scope);
        self
    }

    fn aad(&self, content_hash: &Hash, epoch: &SealEpochId) -> Vec<u8> {
        let mut aad = Vec::with_capacity(27 + 64 + 16 + 16);
        aad.extend_from_slice(b"mere.eidetic.engram-seal.v1");
        aad.extend_from_slice(content_hash.to_hex().as_bytes());
        aad.extend_from_slice(self.persona.as_uuid().as_bytes());
        aad.extend_from_slice(&epoch.0);
        if let Some(scope) = &self.scope {
            aad.extend_from_slice(b"\0scope.v1");
            aad.extend_from_slice(&(scope.len() as u64).to_le_bytes());
            aad.extend_from_slice(scope);
        }
        aad
    }
}

impl PayloadSealer for WalletEpochSealer {
    fn seal(
        &self,
        content_hash: &Hash,
        cleartext: &[u8],
    ) -> eidetic::Result<(Vec<u8>, SealedBlobRef)> {
        let key = self.keys.get(&self.current).ok_or_else(|| {
            eidetic::Error::new("wallet epoch sealer is missing its current epoch key")
        })?;
        let cipher =
            XChaCha20Poly1305::new(&Key::try_from(&key[..]).expect("fixed-length key material"));
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).expect("the platform supplies entropy");
        let ciphertext = cipher
            .encrypt(
                &XNonce::try_from(&nonce[..]).expect("fixed-length key material"),
                Payload {
                    msg: cleartext,
                    aad: &self.aad(content_hash, &self.current),
                },
            )
            .map_err(|_| eidetic::Error::new("codicil seal encryption failed"))?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&ciphertext);
        Ok((
            sealed,
            SealedBlobRef {
                epoch: self.current,
                format: CODICIL_SEAL_FORMAT_V1.to_string(),
            },
        ))
    }

    fn unseal(
        &self,
        content_hash: &Hash,
        marker: &SealedBlobRef,
        sealed: &[u8],
    ) -> eidetic::Result<Vec<u8>> {
        if marker.format != CODICIL_SEAL_FORMAT_V1 {
            return Err(eidetic::Error::new(format!(
                "unsupported codicil seal format: {}",
                marker.format
            )));
        }
        if sealed.len() < 24 {
            return Err(eidetic::Error::new(
                "sealed codicil is shorter than the XChaCha20 nonce",
            ));
        }
        let key = self.keys.get(&marker.epoch).ok_or_else(|| {
            eidetic::Error::new(format!("no epoch key for {}", marker.epoch.to_hex()))
        })?;
        let (nonce, ciphertext) = sealed.split_at(24);
        let cipher =
            XChaCha20Poly1305::new(&Key::try_from(&key[..]).expect("fixed-length key material"));
        cipher
            .decrypt(
                &XNonce::try_from(&nonce[..]).expect("fixed-length key material"),
                Payload {
                    msg: ciphertext,
                    aad: &self.aad(content_hash, &marker.epoch),
                },
            )
            .map_err(|_| eidetic::Error::new("codicil unseal decryption failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epoch(byte: u8) -> KeyEpochId {
        KeyEpochId(uuid::Uuid::from_bytes([byte; 16]))
    }

    #[test]
    fn a_host_scope_keeps_the_canonical_hash_and_refuses_other_lanes() {
        let persona = PersonaId::new();
        let make = || WalletEpochSealer::from_epoch(persona, epoch(1), b"scope fixture");
        let scoped = make().with_scope(b"retained fixture".to_vec());
        let clear = b"private scope bytes";
        let hash = Hash::of(clear);
        let (sealed, marker) = scoped.seal(&hash, clear).unwrap();
        assert_eq!(scoped.unseal(&hash, &marker, &sealed).unwrap(), clear);
        assert!(make().unseal(&hash, &marker, &sealed).is_err());
        assert!(
            make()
                .with_scope(b"other".to_vec())
                .unseal(&hash, &marker, &sealed)
                .is_err()
        );
        assert!(
            scoped
                .unseal(&Hash::of(b"other content"), &marker, &sealed)
                .is_err()
        );
    }

    #[test]
    fn seal_then_unseal_round_trips() {
        let persona = PersonaId::new();
        let sealer = WalletEpochSealer::from_epoch(persona, epoch(1), b"epoch-secret-material");
        let cleartext = b"a private codicil payload";
        let hash = Hash::of(cleartext);

        let (sealed, marker) = sealer.seal(&hash, cleartext).unwrap();
        assert_ne!(sealed.as_slice(), cleartext);
        assert_eq!(marker.format, CODICIL_SEAL_FORMAT_V1);
        let back = sealer.unseal(&hash, &marker, &sealed).unwrap();
        assert_eq!(back, cleartext);
    }

    #[test]
    fn another_persona_cannot_unseal_even_with_the_same_epoch_secret() {
        let cleartext = b"persona-bound";
        let hash = Hash::of(cleartext);
        let a = WalletEpochSealer::from_epoch(PersonaId::new(), epoch(2), b"shared-secret");
        let b = WalletEpochSealer::from_epoch(PersonaId::new(), epoch(2), b"shared-secret");
        let (sealed, marker) = a.seal(&hash, cleartext).unwrap();
        assert!(b.unseal(&hash, &marker, &sealed).is_err());
    }

    #[test]
    fn a_different_epoch_key_fails_to_unseal() {
        let persona = PersonaId::new();
        let cleartext = b"epoch-keyed";
        let hash = Hash::of(cleartext);
        let sealer = WalletEpochSealer::from_epoch(persona, epoch(3), b"secret-A");
        let (sealed, marker) = sealer.seal(&hash, cleartext).unwrap();
        let wrong = WalletEpochSealer::from_epoch(persona, epoch(3), b"secret-B");
        assert!(wrong.unseal(&hash, &marker, &sealed).is_err());
    }

    #[test]
    fn reads_a_pre_rotation_epoch_via_with_epoch() {
        let persona = PersonaId::new();
        let cleartext = b"sealed before rotation";
        let hash = Hash::of(cleartext);
        let old = WalletEpochSealer::from_epoch(persona, epoch(0xAA), b"old-secret");
        let (sealed, marker) = old.seal(&hash, cleartext).unwrap();

        let rotated = WalletEpochSealer::from_epoch(persona, epoch(0xBB), b"new-secret")
            .with_epoch(epoch(0xAA), b"old-secret");
        let back = rotated.unseal(&hash, &marker, &sealed).unwrap();
        assert_eq!(back, cleartext);
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let persona = PersonaId::new();
        let cleartext = b"integrity";
        let hash = Hash::of(cleartext);
        let sealer = WalletEpochSealer::from_epoch(persona, epoch(4), b"secret");
        let (mut sealed, marker) = sealer.seal(&hash, cleartext).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        assert!(sealer.unseal(&hash, &marker, &sealed).is_err());
    }
}
