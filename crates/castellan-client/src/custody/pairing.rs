// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolling a second machine through djinn (persona document D40): one
//! call per step. Djinn's custodian makes and reads each pairing message
//! and holds the pairing; the application carries the bytes between
//! machines and shows the code beside the custodian's own prompt (D43).

use ostiary::declaration::CustodyOperation;
use personae::ProfileId;
use serde::{Deserialize, Serialize};

use super::codec::{b64, b64_opt};

/// One step of a pairing. The first machine opens, accepts and confirms;
/// the second answers, takes the reveal, confirms and installs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum PairingCall {
    /// Open a pairing for the persona in use; answers the ticket to show
    /// the second machine. `pair_by_ms` closes the pairing (D42);
    /// `expires_at_ms` is the expiry of the grant it issues.
    Open {
        pair_by_ms: u64,
        expires_at_ms: u64,
        scopes: Vec<String>,
        attenuations: Vec<String>,
    },
    /// Read a ticket; answers the response to send back. `device_label`
    /// mints this machine's device identity when it has none.
    Answer {
        #[serde(with = "b64")]
        ticket: Vec<u8>,
        device_label: Option<String>,
        exposed: bool,
    },
    /// Take the response; answers the reveal to send back, and the code.
    Accept {
        #[serde(with = "b64")]
        response: Vec<u8>,
    },
    /// Take the reveal; answers the code.
    Reveal {
        #[serde(with = "b64")]
        reveal: Vec<u8>,
    },
    /// The owner compared the codes and they are `code`. The custodian asks
    /// its owner itself, showing the code. The first machine then answers
    /// the bundle to send.
    Confirm { code: String },
    /// Install the bundle as persona `profile` here, without switching to
    /// it (D41).
    Install {
        #[serde(with = "b64")]
        bundle: Vec<u8>,
        profile: ProfileId,
        display_name: String,
    },
    /// Drop the open pairing.
    Cancel,
}

impl PairingCall {
    /// Which operation this step is, for declarations and grants.
    pub fn operation(&self) -> CustodyOperation {
        match self {
            Self::Open { .. } => CustodyOperation::PairingOpen,
            Self::Answer { .. } => CustodyOperation::PairingAnswer,
            Self::Accept { .. } => CustodyOperation::PairingAccept,
            Self::Reveal { .. } => CustodyOperation::PairingReveal,
            Self::Confirm { .. } => CustodyOperation::PairingConfirm,
            Self::Install { .. } => CustodyOperation::PairingInstall,
            Self::Cancel => CustodyOperation::PairingCancel,
        }
    }
}

/// The step by name: a ticket holds the pairing's secret and a bundle the
/// grant, so no message is printed.
impl std::fmt::Debug for PairingCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PairingCall({})", self.operation().name())
    }
}

/// What a step made: the message to carry to the other machine, and the
/// code to compare.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingMade {
    #[serde(default, with = "b64_opt")]
    pub message: Option<Vec<u8>>,
    #[serde(default)]
    pub code: Option<String>,
}

impl std::fmt::Debug for PairingMade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingMade")
            .field("message_bytes", &self.message.as_ref().map(Vec::len))
            .field("code", &self.code.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use ostiary::app_admission::AppId;
    use ostiary::declaration::{AppAuthority, AppDeclaration, AppGrant, CustodyUse};

    use super::*;
    use crate::custody::{CustodyAnswer, CustodyCall, CustodyRefusal};

    fn steps() -> Vec<(PairingCall, CustodyOperation)> {
        let bytes = || vec![0xa5; 40];
        vec![
            (
                PairingCall::Open {
                    pair_by_ms: 1,
                    expires_at_ms: 2,
                    scopes: vec!["identity.act".into()],
                    attenuations: Vec::new(),
                },
                CustodyOperation::PairingOpen,
            ),
            (
                PairingCall::Answer {
                    ticket: bytes(),
                    device_label: Some("study".into()),
                    exposed: false,
                },
                CustodyOperation::PairingAnswer,
            ),
            (
                PairingCall::Accept { response: bytes() },
                CustodyOperation::PairingAccept,
            ),
            (
                PairingCall::Reveal { reveal: bytes() },
                CustodyOperation::PairingReveal,
            ),
            (
                PairingCall::Confirm {
                    code: "1234-5678-9012".into(),
                },
                CustodyOperation::PairingConfirm,
            ),
            (
                PairingCall::Install {
                    bundle: bytes(),
                    profile: ProfileId("studio".into()),
                    display_name: "Studio".into(),
                },
                CustodyOperation::PairingInstall,
            ),
            (PairingCall::Cancel, CustodyOperation::PairingCancel),
        ]
    }

    #[test]
    fn each_step_is_its_own_operation_round_trips_and_prints_no_message() {
        for (step, operation) in steps() {
            let call = CustodyCall::Pairing(step);
            assert_eq!(call.operation(), operation);
            let text = serde_json::to_string(&call).unwrap();
            assert_eq!(serde_json::from_str::<CustodyCall>(&text).unwrap(), call);
            let printed = format!("{call:?}");
            assert!(printed.contains(operation.name()), "{printed}");
            assert!(
                !printed.contains("165") && !printed.contains("1234"),
                "{printed}"
            );
        }
        for made in [
            PairingMade::default(),
            PairingMade {
                message: Some(vec![0xa5; 40]),
                code: Some("1234-5678-9012".into()),
            },
        ] {
            let answer = CustodyAnswer::Pairing(made);
            let text = serde_json::to_string(&answer).unwrap();
            assert_eq!(
                serde_json::from_str::<CustodyAnswer>(&text).unwrap(),
                answer
            );
            let printed = format!("{answer:?}");
            assert!(
                !printed.contains("165") && !printed.contains("1234"),
                "{printed}"
            );
        }
    }

    /// An application that declared only the second machine's steps cannot
    /// open a pairing, and one whose owner granted fewer cannot run the rest.
    #[test]
    fn a_step_is_admitted_only_when_declared_and_granted() {
        let second = [
            CustodyOperation::PairingAnswer,
            CustodyOperation::PairingReveal,
            CustodyOperation::PairingConfirm,
            CustodyOperation::PairingInstall,
            CustodyOperation::PairingCancel,
        ];
        let declaration = AppDeclaration {
            custody: CustodyUse {
                operations: second.into(),
                ..CustodyUse::default()
            },
            ..AppDeclaration::default()
        };
        let mut grant = AppGrant::new(AppId::new("app"));
        grant.custody.operations = second[..2].iter().copied().collect();
        let authority = AppAuthority::new(declaration, grant);
        for (step, operation) in steps() {
            let admitted = CustodyCall::Pairing(step).admitted_by(&authority);
            match (
                second.contains(&operation),
                second[..2].contains(&operation),
            ) {
                (_, true) => assert!(admitted.is_ok(), "{operation:?}"),
                (true, false) => assert!(
                    matches!(admitted, Err(CustodyRefusal::NotGranted { .. })),
                    "{operation:?}"
                ),
                (false, _) => assert!(
                    matches!(admitted, Err(CustodyRefusal::Undeclared { .. })),
                    "{operation:?}"
                ),
            }
        }
    }
}
