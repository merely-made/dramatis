use bip39::{Language, Mnemonic};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Ed25519Keypair;

pub const RECOVERY_PHRASE_WORDS: usize = 12;

const SLIP10_ED25519: &[u8] = b"ed25519 seed";

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RecoveryPhraseError {
    #[error("a recovery phrase has 12 words, this has {0}")]
    WordCount(usize),

    #[error("word {0} is not in the BIP-39 English list")]
    UnknownWord(usize),

    #[error("the words do not check: one is wrong or out of order")]
    Checksum,
}

pub struct RecoveryPhrase(Mnemonic);

impl RecoveryPhrase {
    pub fn generate() -> Self {
        let mut entropy = Zeroizing::new([0u8; 16]);
        getrandom::fill(entropy.as_mut()).expect("OS randomness available");
        Self(
            Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
                .expect("16 bytes are a 12-word phrase"),
        )
    }

    pub fn parse(text: &str) -> Result<Self, RecoveryPhraseError> {
        let words = Zeroizing::new(text.to_lowercase());
        let count = words.split_whitespace().count();
        if count != RECOVERY_PHRASE_WORDS {
            return Err(RecoveryPhraseError::WordCount(count));
        }
        Mnemonic::parse_in_normalized(Language::English, &words)
            .map(Self)
            .map_err(|error| match error {
                bip39::Error::UnknownWord(index) => RecoveryPhraseError::UnknownWord(index + 1),
                _ => RecoveryPhraseError::Checksum,
            })
    }

    pub fn words(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.words()
    }

    pub fn keypair(&self) -> Ed25519Keypair {
        let seed = Zeroizing::new(self.0.to_seed_normalized(""));
        slip10_ed25519_master(seed.as_ref())
    }
}

impl ZeroizeOnDrop for RecoveryPhrase {}

impl std::fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryPhrase(..)")
    }
}

fn slip10_ed25519_master(seed: &[u8]) -> Ed25519Keypair {
    let mut mac = Hmac::<Sha512>::new_from_slice(SLIP10_ED25519).expect("HMAC takes any key length");
    mac.update(seed);
    let mut node = mac.finalize().into_bytes();
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&node[..32]);
    node.as_mut_slice().zeroize();
    Ed25519Keypair::from_seed(*secret)
}

#[cfg(test)]
#[path = "recovery_phrase_tests.rs"]
mod tests;
