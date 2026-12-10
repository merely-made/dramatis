// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Derived Reticulum station and controller credentials.
//!
//! Reticulum identities have two independent 32-byte secret halves: one for
//! X25519 exchange and one for Ed25519 signing. A Persona provider derives
//! them under separate, length-delimited salts so a sited radio is tied to a
//! Persona without becoming a copy of the Persona's master seed.
//!
//! This module has no dependency on Retinue. Its caller converts the returned
//! material into Retinue's `PrivateIdentity`, then scrubs the transient byte
//! array.
//!
//! Moved here from castellan in DR-C (dramatis repo plan, D17): the derivation
//! is issuing code over any provider, so a station port derives from the
//! station-scoped keys djinn releases ([`station_salts`], D11) rather than
//! from a wallet it opens. The domain strings keep their castellan-era bytes,
//! because changing them would change every commissioned station's identity.

use std::fmt;

use crate::{IdentityError, IdentityProvider};
use zeroize::{Zeroize, ZeroizeOnDrop};

const RETICULUM_STATION_DOMAIN: &[u8] = b"mere.castellan.reticulum.station/v1";
const RETICULUM_CONTROLLER_DOMAIN: &[u8] = b"mere.castellan.reticulum.controller/v1";
/// The domain of a sited station's control signer, the device-specific child
/// that signs grant and revoke frames (moved from signalman with D17, bytes
/// unchanged).
const STATION_CONTROL_DOMAIN: &[u8] = b"mere/signalman/sited-station-control/v1/";
/// The domain of a bench station head's record-sealing key, scoped by the
/// record's path (DR-C, D11): the head's storage key without an OS root of
/// its own.
const STATION_STORAGE_DOMAIN: &[u8] = b"mere/signalman/sited-station-storage/v1/";
const EXCHANGE_PURPOSE: &[u8] = b"x25519";
const SIGNING_PURPOSE: &[u8] = b"ed25519";

/// The two secret halves needed to construct one Reticulum station identity.
///
/// The material is deliberately neither cloneable nor debuggable. It is
/// derived for one station scope and zeroized when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ReticulumStationMaterial {
    secret: [u8; 64],
}

impl fmt::Debug for ReticulumStationMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReticulumStationMaterial(<redacted>)")
    }
}

impl ReticulumStationMaterial {
    /// Derive one station credential from a Persona provider and stable station scope.
    ///
    /// `station_scope` should identify the commissioned device, such as a
    /// stable device id. It must not be a mutable display name or a coordinate.
    pub fn derive(
        provider: &dyn IdentityProvider,
        station_scope: &[u8],
    ) -> Result<Self, IdentityError> {
        if station_scope.is_empty() {
            return Err(IdentityError::DerivationFailed(
                "a Reticulum station scope must not be empty".into(),
            ));
        }

        derive_reticulum_secret(provider, RETICULUM_STATION_DOMAIN, station_scope)
            .map(|secret| Self { secret })
    }

    /// Copy the Reticulum private wire form for immediate consumption.
    ///
    /// Callers must use it only to construct their typed identity and must
    /// zeroize the returned bytes immediately afterwards. It is not a storage
    /// format and must not be logged or persisted.
    pub fn secret_bytes(&self) -> [u8; 64] {
        self.secret
    }
}

/// The two secret halves needed to make a first-owner board-controller identity.
///
/// The distinct domain prevents a controller from ever becoming a station identity, even when
/// their durable scopes contain the same bytes. Like station material, it is transient and
/// zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ReticulumControllerMaterial {
    secret: [u8; 64],
}

impl fmt::Debug for ReticulumControllerMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReticulumControllerMaterial(<redacted>)")
    }
}

impl ReticulumControllerMaterial {
    /// Derive one controller credential from a Persona provider and stable controller scope.
    ///
    /// Controller scope is an application-owned durable reference. It must be separate from a
    /// station scope because a first-owner claim establishes board administration, not a radio.
    pub fn derive(
        provider: &dyn IdentityProvider,
        controller_scope: &[u8],
    ) -> Result<Self, IdentityError> {
        if controller_scope.is_empty() {
            return Err(IdentityError::DerivationFailed(
                "a Reticulum controller scope must not be empty".into(),
            ));
        }
        derive_reticulum_secret(provider, RETICULUM_CONTROLLER_DOMAIN, controller_scope)
            .map(|secret| Self { secret })
    }

    /// Copy the Reticulum private wire form for immediate typed-identity construction.
    ///
    /// This is not a storage or display format. Callers must zeroize the returned bytes after
    /// making their typed identity and must not log or persist them.
    pub fn secret_bytes(&self) -> [u8; 64] {
        self.secret
    }
}

/// The two salts a station's material derives from, for a release request:
/// the X25519 half first, then the Ed25519 half.
pub fn station_salts(station_scope: &[u8]) -> [Vec<u8>; 2] {
    scope_salts(RETICULUM_STATION_DOMAIN, station_scope)
}

/// The two salts a controller's material derives from, in the same order.
pub fn controller_salts(controller_scope: &[u8]) -> [Vec<u8>; 2] {
    scope_salts(RETICULUM_CONTROLLER_DOMAIN, controller_scope)
}

/// The salt of a sited station's control signer for `station_scope` (the
/// device id's bytes).
pub fn station_control_salt(station_scope: &[u8]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(STATION_CONTROL_DOMAIN.len() + station_scope.len());
    salt.extend_from_slice(STATION_CONTROL_DOMAIN);
    salt.extend_from_slice(station_scope);
    salt
}

/// The salt of a bench station head's record-sealing key for `record_scope`.
pub fn station_storage_salt(record_scope: &[u8]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(STATION_STORAGE_DOMAIN.len() + record_scope.len());
    salt.extend_from_slice(STATION_STORAGE_DOMAIN);
    salt.extend_from_slice(record_scope);
    salt
}

/// Whether `salt` is a station's or a controller's Reticulum identity or a
/// station's storage key: the station keys custody releases as secrets
/// (dramatis persona document D106). A station's control key signs in
/// custody and is not one.
pub fn is_reticulum_salt(salt: &[u8]) -> bool {
    [
        RETICULUM_STATION_DOMAIN,
        RETICULUM_CONTROLLER_DOMAIN,
        STATION_STORAGE_DOMAIN,
    ]
    .iter()
    .any(|domain| salt.len() > domain.len() && salt.starts_with(domain))
}

fn scope_salts(domain: &[u8], scope: &[u8]) -> [Vec<u8>; 2] {
    [
        derivation_salt(domain, EXCHANGE_PURPOSE, scope),
        derivation_salt(domain, SIGNING_PURPOSE, scope),
    ]
}

fn derive_reticulum_secret(
    provider: &dyn IdentityProvider,
    domain: &[u8],
    scope: &[u8],
) -> Result<[u8; 64], IdentityError> {
    let [exchange_salt, signing_salt] = scope_salts(domain, scope);
    let exchange_key = provider.derive_keypair(&exchange_salt)?;
    let signing_key = provider.derive_keypair(&signing_salt)?;
    let mut exchange_seed = exchange_key.to_seed();
    let mut signing_seed = signing_key.to_seed();
    let mut secret = [0_u8; 64];
    secret[..32].copy_from_slice(&exchange_seed);
    secret[32..].copy_from_slice(&signing_seed);
    exchange_seed.zeroize();
    signing_seed.zeroize();
    Ok(secret)
}

fn derivation_salt(domain: &[u8], purpose: &[u8], scope: &[u8]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(domain.len() + 4 + purpose.len() + 8 + scope.len());
    salt.extend_from_slice(domain);
    salt.extend_from_slice(&(purpose.len() as u32).to_le_bytes());
    salt.extend_from_slice(purpose);
    salt.extend_from_slice(&(scope.len() as u64).to_le_bytes());
    salt.extend_from_slice(scope);
    salt
}

#[cfg(test)]
mod tests {
    use crate::InMemoryProvider;

    use super::*;

    #[test]
    fn station_material_is_stable_for_one_persona_and_station() {
        let provider = InMemoryProvider::from_seed([0x31; 32]);
        let first = ReticulumStationMaterial::derive(&provider, b"radio:ridge-north").unwrap();
        let second = ReticulumStationMaterial::derive(&provider, b"radio:ridge-north").unwrap();

        assert_eq!(first.secret_bytes(), second.secret_bytes());
    }

    #[test]
    fn station_material_is_distinct_across_station_scopes() {
        let provider = InMemoryProvider::from_seed([0x31; 32]);
        let first = ReticulumStationMaterial::derive(&provider, b"radio:ridge-north").unwrap();
        let second = ReticulumStationMaterial::derive(&provider, b"radio:ridge-south").unwrap();

        assert_ne!(first.secret_bytes(), second.secret_bytes());
    }

    #[test]
    fn station_scope_is_required() {
        let provider = InMemoryProvider::from_seed([0x31; 32]);
        let error = ReticulumStationMaterial::derive(&provider, b"").unwrap_err();

        assert!(error.to_string().contains("must not be empty"));
    }

    #[test]
    fn controller_material_uses_a_distinct_domain_from_station_material() {
        let provider = InMemoryProvider::from_seed([0x31; 32]);
        let station = ReticulumStationMaterial::derive(&provider, b"same-durable-scope").unwrap();
        let controller =
            ReticulumControllerMaterial::derive(&provider, b"same-durable-scope").unwrap();

        assert_ne!(station.secret_bytes(), controller.secret_bytes());
    }
}
