// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use uuid::Uuid;

use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall, CustodyRefusal};

fn expect_roster_device_id(
    answer: Result<CustodyAnswer, CustodyClientError>,
) -> Result<Option<Uuid>, CustodyRefusal> {
    let result = answer.and_then(|answer| match answer {
        CustodyAnswer::RosterDeviceId { device_id } => Ok(device_id),
        other => Err(mismatch("roster_device_id", &other)),
    });
    result.map_err(|error| match error {
        CustodyClientError::Refused(refusal) => refusal,
        other => CustodyRefusal::Failed {
            reason: other.to_string(),
        },
    })
}

impl CustodyClient {
    /// This machine's roster id, if enrolled. Never prompts or creates an identity.
    ///
    /// # Errors
    ///
    /// The application's or custodian's refusal, including an unopened vault,
    /// or a failed custody connection.
    pub async fn roster_device_id(&mut self) -> Result<Option<Uuid>, CustodyRefusal> {
        expect_roster_device_id(self.call(CustodyCall::RosterDeviceId).await)
    }
}

impl BlockingCustodyClient {
    /// See [`CustodyClient::roster_device_id`].
    ///
    /// # Errors
    ///
    /// As [`CustodyClient::roster_device_id`].
    pub fn roster_device_id(&mut self) -> Result<Option<Uuid>, CustodyRefusal> {
        expect_roster_device_id(self.call(CustodyCall::RosterDeviceId))
    }
}
