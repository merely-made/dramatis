// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! This device's keys through djinn (persona document D3, D4): an app asks
//! for its carrier key or an author's public key and signatures by label,
//! and names no custody call. Author keys never cross.

use personae::{DeviceAgreement, DeviceKeyProvider, Ed25519Signature, PersonaId};

use super::*;

/// [`CustodyIdentity`] as a [`DeviceKeyProvider`]. `device_label` mints this
/// machine's device identity when it has none, as for epoch keys.
pub struct CustodyDeviceKeys<'a> {
    identity: &'a CustodyIdentity,
    device_label: Option<String>,
}

impl CustodyIdentity {
    /// This device's keys, asked of djinn.
    pub fn device_keys(&self, device_label: Option<String>) -> CustodyDeviceKeys<'_> {
        CustodyDeviceKeys {
            identity: self,
            device_label,
        }
    }
}

impl DeviceKeyProvider for CustodyDeviceKeys<'_> {
    fn carrier_keypair(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Ed25519Keypair, IdentityError> {
        self.identity.pending()?;
        let (persona, device_label, label) = (
            *persona.as_uuid(),
            self.device_label.clone(),
            label.to_vec(),
        );
        let released = self
            .identity
            .ask(move |client| client.device_carrier_key(persona, device_label, label))
            .map_err(identity_error)?;
        let keypair = Ed25519Keypair::from_seed(released.seed);
        if keypair.public_key().to_bytes() != released.public_key {
            return Err(IdentityError::DerivationFailed(
                "djinn's carrier key does not match its public key".into(),
            ));
        }
        Ok(keypair)
    }

    fn agreement_key(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<DeviceAgreement, IdentityError> {
        self.identity.pending()?;
        let (persona, device_label, label) = (
            *persona.as_uuid(),
            self.device_label.clone(),
            label.to_vec(),
        );
        let released = self
            .identity
            .ask(move |client| client.device_agreement_key(persona, device_label, label))
            .map_err(identity_error)?;
        let key = DeviceAgreement::from_secret(released.seed);
        if key.public_key() != released.public_key {
            return Err(IdentityError::DerivationFailed(
                "djinn's key-agreement key does not match its public key".into(),
            ));
        }
        Ok(key)
    }

    fn author_public_key(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Ed25519PublicKey, IdentityError> {
        self.identity.pending()?;
        let (persona, device_label, label) = (
            *persona.as_uuid(),
            self.device_label.clone(),
            label.to_vec(),
        );
        let key = self
            .identity
            .ask(move |client| client.device_author_key(persona, device_label, label))
            .map_err(identity_error)?;
        Ed25519PublicKey::from_bytes(&key)
    }

    fn author_sign(
        &self,
        persona: PersonaId,
        label: &[u8],
        message: &[u8],
    ) -> Result<Ed25519Signature, IdentityError> {
        self.identity.pending()?;
        let (persona, device_label) = (*persona.as_uuid(), self.device_label.clone());
        let (label, message) = (label.to_vec(), message.to_vec());
        let (_, signature) = self
            .identity
            .ask(move |client| client.device_author_sign(persona, device_label, label, message))
            .map_err(identity_error)?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| {
            IdentityError::DerivationFailed("djinn's signature is not 64 bytes".into())
        })?;
        Ok(Ed25519Signature::from_bytes(&signature))
    }
}
