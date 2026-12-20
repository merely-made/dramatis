use serde::{Deserialize, Serialize};

use crate::secret::Bytes;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PairingStep {
    Open {
        pair_by_ms: u64,
        expires_at_ms: u64,
        scopes: Vec<String>,
        attenuations: Vec<String>,
    },
    Answer {
        ticket: Bytes,
        device_label: Option<String>,
        exposed: bool,
    },
    Accept { response: Bytes },
    Reveal { reveal: Bytes },
    Confirm { code: String },
    Install {
        bundle: Bytes,
        profile: String,
        display_name: String,
    },
    Cancel {},
}
