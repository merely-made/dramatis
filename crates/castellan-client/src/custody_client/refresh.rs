// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The refresh after a rotation, through djinn (persona document D47 to
//! D49). Custody makes and opens the message; the application carries the
//! bytes between machines and reads nothing inside.

use uuid::Uuid;

use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall, RefreshInstalled};

fn expect_message(answer: CustodyAnswer) -> Result<Vec<u8>, CustodyClientError> {
    match answer {
        CustodyAnswer::Refresh { message } => Ok(message),
        other => Err(mismatch("make_refresh", &other)),
    }
}

fn expect_installed(answer: CustodyAnswer) -> Result<RefreshInstalled, CustodyClientError> {
    match answer {
        CustodyAnswer::Refreshed(installed) => Ok(installed),
        other => Err(mismatch("install_refresh", &other)),
    }
}

impl CustodyClient {
    /// On the machine that enrolled `device_id`: its refresh message for
    /// the persona in use, after a rotation.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal (a revoked device, or
    /// one this machine did not enrol), or a transport error.
    pub async fn make_refresh(&mut self, device_id: Uuid) -> Result<Vec<u8>, CustodyClientError> {
        expect_message(self.call(CustodyCall::MakeRefresh { device_id }).await?)
    }

    /// On the enrolled machine: install a refresh message made for it.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal (another device's
    /// message, a changed one, or one that is not newer), or a transport
    /// error.
    pub async fn install_refresh(
        &mut self,
        message: Vec<u8>,
    ) -> Result<RefreshInstalled, CustodyClientError> {
        expect_installed(self.call(CustodyCall::InstallRefresh { message }).await?)
    }
}

impl BlockingCustodyClient {
    /// See [`CustodyClient::make_refresh`].
    ///
    /// # Errors
    ///
    /// As [`CustodyClient::make_refresh`].
    pub fn make_refresh(&mut self, device_id: Uuid) -> Result<Vec<u8>, CustodyClientError> {
        expect_message(self.call(CustodyCall::MakeRefresh { device_id })?)
    }

    /// See [`CustodyClient::install_refresh`].
    ///
    /// # Errors
    ///
    /// As [`CustodyClient::install_refresh`].
    pub fn install_refresh(
        &mut self,
        message: Vec<u8>,
    ) -> Result<RefreshInstalled, CustodyClientError> {
        expect_installed(self.call(CustodyCall::InstallRefresh { message })?)
    }
}
