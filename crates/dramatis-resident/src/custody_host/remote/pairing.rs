use castellan_client::custody::{PairingCall, PairingMade};
use custody_wire::PairingStep;

use super::*;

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
