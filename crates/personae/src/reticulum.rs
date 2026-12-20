use std::fmt;

use crate::{IdentityError, IdentityProvider};
use zeroize::{Zeroize, ZeroizeOnDrop};

const RETICULUM_STATION_DOMAIN: &[u8] = b"mere.castellan.reticulum.station/v1";
const RETICULUM_CONTROLLER_DOMAIN: &[u8] = b"mere.castellan.reticulum.controller/v1";
const STATION_CONTROL_DOMAIN: &[u8] = b"mere/signalman/sited-station-control/v1/";
const STATION_STORAGE_DOMAIN: &[u8] = b"mere/signalman/sited-station-storage/v1/";
const EXCHANGE_PURPOSE: &[u8] = b"x25519";
const SIGNING_PURPOSE: &[u8] = b"ed25519";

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

    pub fn secret_bytes(&self) -> [u8; 64] {
        self.secret
    }
}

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

    pub fn secret_bytes(&self) -> [u8; 64] {
        self.secret
    }
}

pub fn station_salts(station_scope: &[u8]) -> [Vec<u8>; 2] {
    scope_salts(RETICULUM_STATION_DOMAIN, station_scope)
}

pub fn controller_salts(controller_scope: &[u8]) -> [Vec<u8>; 2] {
    scope_salts(RETICULUM_CONTROLLER_DOMAIN, controller_scope)
}

pub fn station_control_salt(station_scope: &[u8]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(STATION_CONTROL_DOMAIN.len() + station_scope.len());
    salt.extend_from_slice(STATION_CONTROL_DOMAIN);
    salt.extend_from_slice(station_scope);
    salt
}

pub fn station_storage_salt(record_scope: &[u8]) -> Vec<u8> {
    let mut salt = Vec::with_capacity(STATION_STORAGE_DOMAIN.len() + record_scope.len());
    salt.extend_from_slice(STATION_STORAGE_DOMAIN);
    salt.extend_from_slice(record_scope);
    salt
}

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
    let exchange_seed = provider.derive_secret(&exchange_salt)?;
    let signing_seed = provider.derive_secret(&signing_salt)?;
    let mut secret = [0_u8; 64];
    secret[..32].copy_from_slice(&*exchange_seed);
    secret[32..].copy_from_slice(&*signing_seed);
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
