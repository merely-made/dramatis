// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Who signs a persona's certificates: its vault profile's master (persona
//! document D21), found by the persona id its key computes (D23).

use std::io;

use personae::delegation::DelegationError;
use personae::{IdentityProvider, InMemoryProvider, PersonaId};

/// Custody's profile masters, looked up by the persona each one is.
pub trait PersonaMasters {
    /// The master of `persona`.
    ///
    /// # Errors
    ///
    /// Refused while the vault is locked, or when no profile holds it.
    fn persona_master(&self, persona: PersonaId) -> io::Result<InMemoryProvider>;
}

/// A held master answers for its own persona only.
impl PersonaMasters for InMemoryProvider {
    fn persona_master(&self, persona: PersonaId) -> io::Result<InMemoryProvider> {
        match PersonaId::for_master(&self.master_public_key().to_bytes()) == persona {
            true => Ok(InMemoryProvider::from_seed(self.master_keypair().to_seed())),
            false => Err(no_master(persona)),
        }
    }
}

impl<T: PersonaMasters> PersonaMasters for [T] {
    fn persona_master(&self, persona: PersonaId) -> io::Result<InMemoryProvider> {
        self.iter()
            .find_map(|masters| masters.persona_master(persona).ok())
            .ok_or_else(|| no_master(persona))
    }
}

/// No master at all: a grant or revocation that names no persona.
pub struct NoPersonaMasters;

impl PersonaMasters for NoPersonaMasters {
    fn persona_master(&self, persona: PersonaId) -> io::Result<InMemoryProvider> {
        Err(no_master(persona))
    }
}

/// The refusal for a persona no profile here holds.
pub fn no_master(persona: PersonaId) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("no vault profile here is persona {}", persona.as_uuid()),
    )
}

/// Run `act` with a lookup the personae signers take, returning the
/// lookup's own error when it refused rather than a bare delegation error.
pub(super) fn signing_with<M: PersonaMasters + ?Sized, R>(
    masters: &M,
    act: impl FnOnce(&mut dyn FnMut(PersonaId) -> Result<InMemoryProvider, DelegationError>) -> Result<R, DelegationError>,
) -> io::Result<R> {
    let mut refused = None;
    let mut lookup = |persona| {
        masters.persona_master(persona).map_err(|error| {
            refused = Some(error);
            DelegationError::Identity
        })
    };
    let result = act(&mut lookup);
    result.map_err(|error| refused.unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidData, error)))
}
