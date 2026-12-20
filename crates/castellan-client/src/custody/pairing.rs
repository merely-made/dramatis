use ostiary::declaration::CustodyOperation;
use personae::ProfileId;
use serde::{Deserialize, Serialize};

use super::codec::{b64, b64_opt};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum PairingCall {
    Open {
        pair_by_ms: u64,
        expires_at_ms: u64,
        scopes: Vec<String>,
        attenuations: Vec<String>,
    },
    Answer {
        #[serde(with = "b64")]
        ticket: Vec<u8>,
        device_label: Option<String>,
        exposed: bool,
    },
    Accept {
        #[serde(with = "b64")]
        response: Vec<u8>,
    },
    Reveal {
        #[serde(with = "b64")]
        reveal: Vec<u8>,
    },
    Confirm { code: String },
    Install {
        #[serde(with = "b64")]
        bundle: Vec<u8>,
        profile: ProfileId,
        display_name: String,
    },
    Cancel,
}

impl PairingCall {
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

impl std::fmt::Debug for PairingCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PairingCall({})", self.operation().name())
    }
}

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
