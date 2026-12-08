// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! What a profile holds of its persona's master key (persona document D41).

use personae::{Ed25519Keypair, Ed25519PublicKey, IdentityError, InMemoryProvider};

/// A profile's hold on its persona's master key.
pub enum ProfileMaster {
    /// The master keypair: the persona's master lives in this profile.
    Held(Ed25519Keypair),
    /// The master's public key alone: the master is on the machine that
    /// enrolled this one (D41). Nothing here signs or derives as the persona.
    Elsewhere(Ed25519PublicKey),
}

impl ProfileMaster {
    /// The persona's master public key, held here or not.
    pub fn public_key(&self) -> Ed25519PublicKey {
        match self {
            Self::Held(master) => master.public_key(),
            Self::Elsewhere(public) => *public,
        }
    }

    /// The master keypair.
    ///
    /// # Errors
    ///
    /// [`IdentityError::NoMaster`] when the master is elsewhere.
    pub fn held(&self) -> Result<&Ed25519Keypair, IdentityError> {
        match self {
            Self::Held(master) => Ok(master),
            Self::Elsewhere(_) => Err(IdentityError::NoMaster),
        }
    }

    /// The master as a provider, for the length of one act.
    ///
    /// # Errors
    ///
    /// [`IdentityError::NoMaster`] when the master is elsewhere.
    pub fn provider(&self) -> Result<InMemoryProvider, IdentityError> {
        Ok(InMemoryProvider::from_seed(self.held()?.to_seed()))
    }

    /// The stored form: the seed when held, else the master's public key.
    pub(crate) fn to_stored(&self) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        match self {
            Self::Held(master) => (Some(master.to_seed()), None),
            Self::Elsewhere(public) => (None, Some(public.to_bytes())),
        }
    }

    /// From the stored form; a seed wins over a public key.
    pub(crate) fn from_stored(
        seed: Option<[u8; 32]>,
        persona_master: Option<[u8; 32]>,
    ) -> Result<Self, IdentityError> {
        match (seed, persona_master) {
            (Some(seed), _) => Ok(Self::Held(Ed25519Keypair::from_seed(seed))),
            (None, Some(public)) => Ed25519PublicKey::from_bytes(&public)
                .map(Self::Elsewhere)
                .map_err(|_| IdentityError::InvalidPublicKey),
            (None, None) => Err(IdentityError::Backend(
                "a stored profile names neither a master seed nor a persona's master".into(),
            )),
        }
    }
}

impl From<Ed25519Keypair> for ProfileMaster {
    fn from(master: Ed25519Keypair) -> Self {
        Self::Held(master)
    }
}
