use serde::{Deserialize, Serialize};

use super::codec::{b64_32, b64_32_list, b64_32_opt};
use super::{CustodyOperation, CustodyRefusal, SaltSource};
use ostiary::declaration::AppAuthority;

/// A key made in another program, on its way into custody.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BroughtKey(#[serde(with = "b64_32")] [u8; 32]);

impl BroughtKey {
    pub fn new(seed: [u8; 32]) -> Self {
        Self(seed)
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BroughtKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BroughtKey([redacted])")
    }
}

impl Drop for BroughtKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// What an app does with a key all the persona's machines use, such as a site's login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "act", rename_all = "snake_case")]
pub enum SharedKeyAct {
    Look,
    /// Makes the key if this machine holds none.
    Make,
    /// Uses a key made in another program, on every machine from now on.
    Bring { key: BroughtKey },
    /// Picks one of the keys that two machines made apart.
    Choose {
        #[serde(with = "b64_32")]
        public_key: [u8; 32],
    },
}

/// The key in use, if there is one, and any made apart from it that a person has to choose between.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedKeyState {
    #[serde(with = "b64_32_opt")]
    pub public_key: Option<[u8; 32]>,
    #[serde(with = "b64_32_list")]
    pub rivals: Vec<[u8; 32]>,
}

/// An app that may take or sign with the key under a salt may also have it made and chosen.
pub(super) fn admitted(authority: &AppAuthority, salt: &[u8]) -> Result<(), CustodyRefusal> {
    let may = |operation, secret| {
        authority.custody_operation(operation)?;
        authority.salt(SaltSource::Persona, salt, secret)
    };
    may(CustodyOperation::Release, true)
        .or_else(|_| may(CustodyOperation::Sign, false))
        .map_err(Into::into)
}
