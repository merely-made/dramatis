use serde::{Deserialize, Serialize};

use crate::secret::{Bytes, Secret};

/// What to do with the key a persona's machines share under one salt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SharedKeyAct {
    Look {},
    /// Only a release grant can return the private half, and only for a Gemini salt.
    OpenLogin {},
    BringLogin { certificate: Secret, pkcs8: Secret },
    /// Makes the key if this machine holds none.
    Make {},
    /// Uses a key made in another program, on every machine from now on.
    Bring { secret: Secret },
    /// Picks one of the keys that two machines made apart.
    Choose { public_key: Bytes },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedKeyEntry {
    pub salt: Bytes,
    pub public_key: [u8; 32],
    pub rivals: Vec<[u8; 32]>,
    pub copy: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SharedKeyOutcome {
    Used,
    Nothing,
    Rival,
}
