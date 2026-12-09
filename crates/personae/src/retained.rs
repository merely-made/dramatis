// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Keys a vault lock leaves in place (vault lock rulings 24, 40 and 46).
//!
//! [`RetainedKeys`] is a restricted provider for a fixed list of salts: it
//! answers the master public key, and attests, names and signs with those
//! salts' keys only. Every other salt is [`IdentityError::Locked`]. It never
//! hands out a keypair (persona document D95): a key captured in process
//! signs where it is held, and a key a custodian keeps signs there through a
//! [`RetainedSigner`].

use std::sync::Arc;

use insigne::DerivedKeyAttestation;
use zeroize::Zeroizing;

use crate::{Ed25519Keypair, Ed25519PublicKey, IdentityError, IdentityProvider};

/// Signs with a retained salt's key where custody keeps it, through a lock.
pub trait RetainedSigner: Send + Sync {
    /// The signature over `message` by the key `salt` derives.
    ///
    /// # Errors
    ///
    /// Whatever custody refused.
    fn sign_retained(&self, salt: &[u8], message: &[u8]) -> Result<[u8; 64], IdentityError>;
}

enum Kept {
    Here(Ed25519Keypair),
    Elsewhere,
}

struct RetainedKey {
    salt: Vec<u8>,
    public: Ed25519PublicKey,
    attestation: DerivedKeyAttestation,
    kept: Kept,
}

/// A restricted provider for exactly the salts it was given.
pub struct RetainedKeys {
    master: Ed25519PublicKey,
    keys: Vec<RetainedKey>,
    signer: Option<Arc<dyn RetainedSigner>>,
}

impl RetainedKeys {
    /// Capture `salts`' keys and attestations from `provider`, which must be
    /// unlocked. Only custody captures: the keys stay in its process.
    pub fn capture<P: IdentityProvider + ?Sized>(
        provider: &P,
        salts: &[Vec<u8>],
    ) -> Result<Self, IdentityError> {
        let mut keys = Vec::with_capacity(salts.len());
        for salt in salts {
            let keypair = provider.derive_keypair(salt)?;
            keys.push(RetainedKey {
                salt: salt.clone(),
                public: keypair.public_key(),
                attestation: provider.attest_derived_key(salt)?,
                kept: Kept::Here(keypair),
            });
        }
        Ok(Self {
            master: provider.master_public_key(),
            keys,
            signer: None,
        })
    }

    /// A release received from a custodian (dramatis repo plan, D11): each
    /// salt with its keypair and the custodian's attestation, every
    /// attestation checked under its salt, naming `master` and the keypair it
    /// came with. The keys sign here and are never handed on; the wire still
    /// carries them until custody keeps them itself ([`Self::kept_elsewhere`]).
    pub fn from_released(
        master: Ed25519PublicKey,
        released: impl IntoIterator<Item = (Vec<u8>, Ed25519Keypair, DerivedKeyAttestation)>,
    ) -> Result<Self, IdentityError> {
        let mut keys = Vec::new();
        for (salt, keypair, attestation) in released {
            let checked = attestation.check(&salt).map_err(|error| {
                IdentityError::DerivationFailed(format!("released key attestation: {error:?}"))
            })?;
            if checked.master() != &master.to_bytes()
                || checked.derived() != &keypair.public_key().to_bytes()
            {
                return Err(IdentityError::DerivationFailed(
                    "a released key does not belong to the released master".into(),
                ));
            }
            keys.push(RetainedKey {
                salt,
                public: keypair.public_key(),
                attestation,
                kept: Kept::Here(keypair),
            });
        }
        Ok(Self {
            master,
            keys,
            signer: None,
        })
    }

    /// Keys a custodian keeps and signs with (D95): each salt with the
    /// custodian's attestation for it. Every attestation must check under
    /// its salt and name `master`, so a set that mixes masters is refused.
    pub fn kept_elsewhere(
        master: Ed25519PublicKey,
        kept: impl IntoIterator<Item = (Vec<u8>, DerivedKeyAttestation)>,
        signer: Arc<dyn RetainedSigner>,
    ) -> Result<Self, IdentityError> {
        let mut keys = Vec::new();
        for (salt, attestation) in kept {
            let checked = attestation.check(&salt).map_err(|error| {
                IdentityError::DerivationFailed(format!("kept key attestation: {error:?}"))
            })?;
            if checked.master() != &master.to_bytes() {
                return Err(IdentityError::DerivationFailed(
                    "a kept key does not belong to the kept master".into(),
                ));
            }
            let public = Ed25519PublicKey::from_bytes(checked.derived())?;
            keys.push(RetainedKey {
                salt,
                public,
                attestation,
                kept: Kept::Elsewhere,
            });
        }
        Ok(Self {
            master,
            keys,
            signer: Some(signer),
        })
    }

    /// Whether this holds exactly `salts`, in order.
    pub fn holds(&self, salts: &[Vec<u8>]) -> bool {
        self.keys.len() == salts.len() && self.keys.iter().zip(salts).all(|(k, s)| k.salt == *s)
    }

    /// The salts this holds, in order.
    pub fn salts(&self) -> Vec<Vec<u8>> {
        self.keys.iter().map(|key| key.salt.clone()).collect()
    }

    fn find(&self, salt: &[u8]) -> Result<&RetainedKey, IdentityError> {
        self.keys
            .iter()
            .find(|key| key.salt == salt)
            .ok_or(IdentityError::Locked)
    }
}

impl std::fmt::Debug for RetainedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetainedKeys")
            .field("salts", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl IdentityProvider for RetainedKeys {
    fn master_public_key(&self) -> Ed25519PublicKey {
        self.master
    }

    /// Never: a kept key signs where it is (D95).
    fn derive_keypair(&self, salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        self.find(salt)?;
        Err(IdentityError::DerivationFailed(
            "a kept key signs where it is kept and is never handed out".into(),
        ))
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<DerivedKeyAttestation, IdentityError> {
        Ok(self.find(salt)?.attestation.clone())
    }

    fn derived_public_key(&self, salt: &[u8]) -> Result<Ed25519PublicKey, IdentityError> {
        Ok(self.find(salt)?.public)
    }

    fn sign_derived(
        &self,
        salt: &[u8],
        message: &[u8],
    ) -> Result<([u8; 32], [u8; 64]), IdentityError> {
        let key = self.find(salt)?;
        let signature = match (&key.kept, &self.signer) {
            (Kept::Here(keypair), _) => keypair.sign(message).to_bytes(),
            (Kept::Elsewhere, Some(signer)) => {
                let signature = signer.sign_retained(salt, message)?;
                let checked = crate::Ed25519Signature::from_bytes(&signature);
                if !key.public.verify(message, &checked) {
                    return Err(IdentityError::DerivationFailed(
                        "custody signed with another key".into(),
                    ));
                }
                signature
            },
            (Kept::Elsewhere, None) => return Err(IdentityError::Locked),
        };
        Ok((key.public.to_bytes(), signature))
    }

    /// Never: nothing retained is a secret (D93).
    fn derive_secret(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        self.find(salt)?;
        Err(IdentityError::DerivationFailed(
            "a kept key is never released as a secret".into(),
        ))
    }
}

/// A release scoped to one salt, as a station's narrow grant is: the
/// stand-in the station tests derive from.
#[cfg(test)]
pub(crate) struct ScopedRelease {
    pub(crate) full: crate::InMemoryProvider,
    pub(crate) salt: Vec<u8>,
}

#[cfg(test)]
impl IdentityProvider for ScopedRelease {
    fn master_public_key(&self) -> Ed25519PublicKey {
        self.full.master_public_key()
    }

    fn derive_keypair(&self, salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        match salt == self.salt {
            true => self.full.derive_keypair(salt),
            false => Err(IdentityError::Locked),
        }
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<DerivedKeyAttestation, IdentityError> {
        match salt == self.salt {
            true => self.full.attest_derived_key(salt),
            false => Err(IdentityError::Locked),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InMemoryProvider;

    fn salts() -> Vec<Vec<u8>> {
        vec![b"door/one".to_vec(), b"door/two".to_vec()]
    }

    #[test]
    fn it_answers_its_salts_exactly_as_the_vault_did() {
        let full = InMemoryProvider::from_seed([0x71; 32]);
        let retained = RetainedKeys::capture(&full, &salts()).unwrap();
        assert_eq!(retained.master_public_key(), full.master_public_key());
        for salt in salts() {
            assert_eq!(
                retained.sign_derived(&salt, b"m").unwrap(),
                full.sign_derived(&salt, b"m").unwrap()
            );
            assert_eq!(
                retained.attest_derived_key(&salt).unwrap(),
                full.attest_derived_key(&salt).unwrap()
            );
            assert!(
                retained.derive_keypair(&salt).is_err(),
                "never handed out (D95)"
            );
            assert!(retained.derive_secret(&salt).is_err());
        }
        assert!(retained.holds(&salts()));
    }

    struct Custodian(InMemoryProvider);

    impl RetainedSigner for Custodian {
        fn sign_retained(&self, salt: &[u8], message: &[u8]) -> Result<[u8; 64], IdentityError> {
            self.0
                .sign_derived(salt, message)
                .map(|(_, signature)| signature)
        }
    }

    /// Keys a custodian keeps sign there, and a wrong signer is caught.
    #[test]
    fn kept_elsewhere_signs_through_custody() {
        let full = InMemoryProvider::from_seed([0x73; 32]);
        let kept = salts()
            .into_iter()
            .map(|salt| {
                let attestation = full.attest_derived_key(&salt).unwrap();
                (salt, attestation)
            })
            .collect::<Vec<_>>();
        let signer = Arc::new(Custodian(InMemoryProvider::from_seed([0x73; 32])));
        let retained =
            RetainedKeys::kept_elsewhere(full.master_public_key(), kept.clone(), signer).unwrap();
        for salt in salts() {
            assert_eq!(
                retained.sign_derived(&salt, b"m").unwrap(),
                full.sign_derived(&salt, b"m").unwrap()
            );
            assert!(retained.derive_keypair(&salt).is_err());
        }
        let wrong = Arc::new(Custodian(InMemoryProvider::from_seed([0x74; 32])));
        let retained = RetainedKeys::kept_elsewhere(full.master_public_key(), kept, wrong).unwrap();
        assert!(retained.sign_derived(&salts()[0], b"m").is_err());
    }

    /// The guard: any salt it was not given is Locked, a near miss included.
    #[test]
    fn every_other_salt_is_locked() {
        let full = InMemoryProvider::from_seed([0x72; 32]);
        let retained = RetainedKeys::capture(&full, &salts()).unwrap();
        for salt in [
            &b"mere/network-policy/session-signer/v1"[..],
            b"door/one/",
            b"door/on",
            b"",
            b"mere.djinn/castellan/records/v1",
        ] {
            assert!(matches!(
                retained.sign_derived(salt, b"m"),
                Err(IdentityError::Locked)
            ));
            assert!(matches!(
                retained.attest_derived_key(salt),
                Err(IdentityError::Locked)
            ));
        }
    }
}
