// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The devices a wallet has enrolled, through the custodian: a station's
//! grant, a revocation, and the refresh after the rotation a revocation
//! makes (persona document D47 to D50).

use castellan_client::custody::RefreshInstalled;

use super::*;

impl RemoteHost {
    pub(super) fn wallet_roster_device_id(&self) -> Result<Option<uuid::Uuid>, CustodyRefusal> {
        let Answer::RosterDeviceId { device_id } =
            self.call(Operation::RosterDeviceId {}, NONINTERACTIVE)?
        else {
            return Err(unexpected());
        };
        device_id
            .as_deref()
            .map(uuid::Uuid::parse_str)
            .transpose()
            .map_err(|_| unexpected())
    }

    pub(super) fn wallet_station_grant(
        &self,
        request: &StationGrantRequest,
        issuer: [u8; 32],
    ) -> Result<personae::carry::DeviceGrantSet, CustodyRefusal> {
        let wire = serde_json::json!({
            "device_id": request.device_id,
            "station_ed25519_public_key": request.station_ed25519_public_key,
            "label": request.label,
            "issued_at_ms": request.issued_at_ms,
            "expires_at_ms": request.expires_at_ms,
        });
        let operation = Operation::StationGrant {
            request: wire,
            issuer_public_key: Bytes(issuer.to_vec()),
        };
        match self.call(operation, PROMPTED)? {
            Answer::Value { value } => serde_json::from_value(value).map_err(|_| unexpected()),
            _ => Err(unexpected()),
        }
    }

    pub(super) fn wallet_revoke_device(
        &self,
        device: uuid::Uuid,
    ) -> Result<personae::carry::RemoteAuthRevocationOutcome, CustodyRefusal> {
        let device_id = device.to_string();
        match self.call(Operation::RevokeDevice { device_id }, PROMPTED)? {
            Answer::Value { value } => serde_json::from_value(value).map_err(|_| unexpected()),
            _ => Err(unexpected()),
        }
    }

    pub(super) fn wallet_make_refresh(
        &self,
        device: uuid::Uuid,
    ) -> Result<Vec<u8>, CustodyRefusal> {
        let device_id = device.to_string();
        match self.call(Operation::MakeRefresh { device_id }, PROMPTED)? {
            Answer::Refresh { message } => Ok(message.0),
            _ => Err(unexpected()),
        }
    }

    pub(super) fn wallet_install_refresh(
        &self,
        message: &[u8],
    ) -> Result<RefreshInstalled, CustodyRefusal> {
        let message = Bytes(message.to_vec());
        let Answer::Refreshed {
            persona,
            rotation,
            stored,
            listed,
        } = self.call(Operation::InstallRefresh { message }, PROMPTED)?
        else {
            return Err(unexpected());
        };
        Ok(RefreshInstalled {
            persona: uuid::Uuid::parse_str(&persona).map_err(|_| unexpected())?,
            rotation,
            stored,
            listed,
        })
    }
}
