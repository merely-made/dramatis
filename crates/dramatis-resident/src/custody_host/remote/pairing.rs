// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolling a second machine through the custodian (persona document
//! D40). The custodian makes and reads each message and holds the pairing;
//! only the bytes to carry and the code come back.

use castellan_client::custody::{PairingCall, PairingMade};
use custody_wire::PairingStep;

use super::*;

/// A step as the custodian's wire carries it.
fn wire(step: PairingCall) -> PairingStep {
    match step {
        PairingCall::Open {
            pair_by_ms,
            expires_at_ms,
            scopes,
            attenuations,
        } => PairingStep::Open {
            pair_by_ms,
            expires_at_ms,
            scopes,
            attenuations,
        },
        PairingCall::Answer {
            ticket,
            device_label,
            exposed,
        } => PairingStep::Answer {
            ticket: Bytes(ticket),
            device_label,
            exposed,
        },
        PairingCall::Accept { response } => PairingStep::Accept {
            response: Bytes(response),
        },
        PairingCall::Reveal { reveal } => PairingStep::Reveal {
            reveal: Bytes(reveal),
        },
        PairingCall::Confirm { code } => PairingStep::Confirm { code },
        PairingCall::Install {
            bundle,
            profile,
            display_name,
        } => PairingStep::Install {
            bundle: Bytes(bundle),
            profile: profile.0,
            display_name,
        },
        PairingCall::Cancel => PairingStep::Cancel {},
    }
}

impl RemoteHost {
    /// One pairing step. Confirming waits on the custodian's own prompt,
    /// and any step may wait on the wallet grant's.
    pub(super) fn wallet_pairing(&self, step: PairingCall) -> Result<PairingMade, CustodyRefusal> {
        let operation = Operation::Pairing { step: wire(step) };
        let Answer::Pairing { message, code } = self.call(operation, PROMPTED)? else {
            return Err(unexpected());
        };
        Ok(PairingMade {
            message: message.map(|bytes| bytes.0),
            code,
        })
    }
}
