// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolling a second machine through djinn (persona document D40).

use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall, PairingCall, PairingMade};

fn expect_made(answer: CustodyAnswer) -> Result<PairingMade, CustodyClientError> {
    match answer {
        CustodyAnswer::Pairing(made) => Ok(made),
        other => Err(mismatch("a pairing step", &other)),
    }
}

impl CustodyClient {
    /// Run one pairing step: the message to carry to the other machine, the
    /// code to compare, either or neither. Confirming waits on the
    /// custodian's own prompt.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal, or a transport error.
    pub async fn pairing(&mut self, step: PairingCall) -> Result<PairingMade, CustodyClientError> {
        expect_made(self.call(CustodyCall::Pairing(step)).await?)
    }
}

impl BlockingCustodyClient {
    /// See [`CustodyClient::pairing`].
    ///
    /// # Errors
    ///
    /// As [`CustodyClient::pairing`].
    pub fn pairing(&mut self, step: PairingCall) -> Result<PairingMade, CustodyClientError> {
        expect_made(self.call(CustodyCall::Pairing(step))?)
    }
}
