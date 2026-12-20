use std::path::Path;

use personae::carry::{DeviceGrantSet, DeviceId};
use insigne::CheckFault;

use crate::{
    DeviceExposure, DeviceGrantError, DeviceMode, DevicePublicKey, RemoteAuthGrantSpec,
    certificate_device_id, device_grant_set_ref, device_is_fully_revoked, load_device_grant_set,
    load_device_roster,
};

pub const TRANSPORT_EGRESS_SCOPE: &str = "transport.egress";
pub const NO_SUBDELEGATION_ATTENUATION: &str = "no-subdelegation";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SitedStationGrantRequest {
    device_id: DeviceId,
    station_ed25519_public_key: [u8; 32],
    label: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl SitedStationGrantRequest {
    pub fn new(
        device_id: DeviceId,
        station_ed25519_public_key: [u8; 32],
        label: impl Into<String>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, SitedStationGrantError> {
        let label = label.into();
        if label.trim().is_empty() {
            return Err(SitedStationGrantError::EmptyLabel);
        }
        if expires_at_ms <= issued_at_ms {
            return Err(SitedStationGrantError::InvalidExpiryWindow {
                issued_at_ms,
                expires_at_ms,
            });
        }
        Ok(Self {
            device_id,
            station_ed25519_public_key,
            label,
            issued_at_ms,
            expires_at_ms,
        })
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn station_ed25519_public_key(&self) -> [u8; 32] {
        self.station_ed25519_public_key
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    pub fn remote_auth_spec(&self) -> RemoteAuthGrantSpec {
        RemoteAuthGrantSpec {
            device_id: self.device_id,
            delegatee_pubkey: DevicePublicKey(self.station_ed25519_public_key),
            label: self.label.clone(),
            exposure: DeviceExposure::ExposedEgress,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: Some(self.expires_at_ms),
            personas: Vec::new(),
            scopes: vec![TRANSPORT_EGRESS_SCOPE.into()],
            attenuations: vec![NO_SUBDELEGATION_ATTENUATION.into()],
            wrapped_private_epochs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SitedStationGrant {
    grant: DeviceGrantSet,
}

impl SitedStationGrant {
    pub fn issue_with(
        data_root: &Path,
        issuer_public_key: [u8; 32],
        wallet_public_key: [u8; 32],
        request: SitedStationGrantRequest,
        sign: impl FnOnce(&RemoteAuthGrantSpec) -> std::io::Result<DeviceGrantSet>,
    ) -> Result<Self, SitedStationGrantError> {
        if wallet_public_key != issuer_public_key {
            return Err(SitedStationGrantError::IssuerMismatch);
        }

        if let Some(existing) =
            Some(load_device_grant_set(data_root, request.device_id)?).filter(|set| !set.is_empty())
        {
            let existing = Self::from_signed(existing)?;
            if request.expires_at_ms <= existing.expires_at_ms() {
                return Err(SitedStationGrantError::NonExtendingRenewal {
                    device_id: request.device_id,
                    existing_expires_at_ms: existing.expires_at_ms(),
                    requested_expires_at_ms: request.expires_at_ms,
                });
            }
        }

        let grant = sign(&request.remote_auth_spec())?;
        Self::from_signed(grant)
    }

    pub fn from_signed(grant: DeviceGrantSet) -> Result<Self, SitedStationGrantError> {
        let station_grant = Self { grant };
        station_grant.validate_policy()?;
        Ok(station_grant)
    }

    pub fn load_active(
        data_root: &Path,
        device_id: DeviceId,
        station_ed25519_public_key: [u8; 32],
        now_ms: u64,
    ) -> Result<Self, SitedStationGrantError> {
        let grant = Some(load_device_grant_set(data_root, device_id)?)
            .filter(|set| !set.is_empty())
            .ok_or(SitedStationGrantError::MissingGrant { device_id })?;
        let station_grant = Self::from_signed(grant)?;

        if device_is_fully_revoked(data_root, device_id)? {
            return Err(SitedStationGrantError::Revoked { device_id });
        }
        let roster = load_device_roster(data_root)?.ok_or(SitedStationGrantError::MissingRoster)?;
        if roster.revoked.contains(&device_id) {
            return Err(SitedStationGrantError::Revoked { device_id });
        }
        let device = roster
            .devices
            .iter()
            .find(|device| device.device_id == device_id)
            .ok_or(SitedStationGrantError::UnknownDevice { device_id })?;
        if device.mode != DeviceMode::RemoteAuth {
            return Err(SitedStationGrantError::NotRemoteAuth { device_id });
        }
        if device.exposure != DeviceExposure::ExposedEgress {
            return Err(SitedStationGrantError::NotExposedEgress { device_id });
        }
        if device.device_pubkey != DevicePublicKey(station_ed25519_public_key) {
            return Err(SitedStationGrantError::StationKeyMismatch { device_id });
        }
        let expected_ref = device_grant_set_ref(&station_grant.grant);
        if device.grant_ref != Some(expected_ref) {
            return Err(SitedStationGrantError::RosterGrantMismatch { device_id });
        }

        station_grant.authorize_at(device_id, station_ed25519_public_key, now_ms)?;
        Ok(station_grant)
    }

    pub fn authorize_at(
        &self,
        device_id: DeviceId,
        station_ed25519_public_key: [u8; 32],
        now_ms: u64,
    ) -> Result<(), SitedStationGrantError> {
        self.validate_policy()?;
        if self.device_id() != device_id {
            return Err(SitedStationGrantError::DeviceMismatch {
                expected: device_id,
                actual: self.device_id(),
            });
        }
        if self.station_ed25519_public_key() != station_ed25519_public_key {
            return Err(SitedStationGrantError::StationKeyMismatch { device_id });
        }
        let expires_at_ms = self.expires_at_ms();
        if now_ms >= expires_at_ms {
            return Err(SitedStationGrantError::Expired {
                device_id,
                expires_at_ms,
                now_ms,
            });
        }
        Ok(())
    }

    fn certificate(&self) -> &insigne::delegation::SignedDelegationCertificate {
        self.grant
            .device
            .as_ref()
            .expect("validate_policy requires a device certificate")
    }

    pub fn signed(&self) -> &DeviceGrantSet {
        &self.grant
    }

    pub fn issued_at_ms(&self) -> u64 {
        self.certificate().certificate.issued_at_ms
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.certificate()
            .certificate
            .expires_at_ms
            .expect("validate_policy requires a station-grant expiry")
    }

    pub fn device_id(&self) -> DeviceId {
        certificate_device_id(self.certificate())
            .expect("validate_policy requires a device-scoped certificate")
    }

    pub fn station_ed25519_public_key(&self) -> [u8; 32] {
        self.certificate().certificate.subject
    }

    pub fn issuer_public_key(&self) -> [u8; 32] {
        self.certificate().certificate.issuer
    }

    fn validate_policy(&self) -> Result<(), SitedStationGrantError> {
        let Some(certificate) = self.grant.device.as_ref() else {
            return Err(SitedStationGrantError::ScopeViolation);
        };
        certificate
            .check()
            .map_err(SitedStationGrantError::InvalidSignature)?;
        if !self.grant.personas.is_empty() {
            return Err(SitedStationGrantError::PersonaAuthority);
        }
        if certificate_device_id(certificate).is_none() {
            return Err(SitedStationGrantError::ScopeViolation);
        }
        let scope = &certificate.certificate.scope;
        if scope.actions.len() != 1 || !scope.actions.contains(TRANSPORT_EGRESS_SCOPE) {
            return Err(SitedStationGrantError::ScopeViolation);
        }
        if certificate.certificate.remaining_delegation_depth != 0 {
            return Err(SitedStationGrantError::AttenuationViolation);
        }
        let expires_at_ms = certificate
            .certificate
            .expires_at_ms
            .ok_or(SitedStationGrantError::MissingExpiry)?;
        if expires_at_ms <= certificate.certificate.issued_at_ms {
            return Err(SitedStationGrantError::InvalidExpiryWindow {
                issued_at_ms: certificate.certificate.issued_at_ms,
                expires_at_ms,
            });
        }
        Ok(())
    }
}

mod error;
pub use error::SitedStationGrantError;

#[cfg(test)]
mod tests;
