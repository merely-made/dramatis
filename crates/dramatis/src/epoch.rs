//! A request to match an old sealed item. Only ciphertext and its authenticated
//! binding cross the door. A reply identifies the request without echoing it.
use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnmarkedKind {
    Record,
    KnotLocal,
    KnotSync,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum KeyMatch {
    Item {
        kind: UnmarkedKind,
        #[serde(with = "blob")]
        binding: Arc<[u8]>,
        #[serde(with = "blob")]
        sealed: Arc<[u8]>,
    },
    Matched {
        digest: [u8; 32],
    },
}

impl fmt::Debug for KeyMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Item { kind, .. } => f.debug_tuple("Item").field(kind).finish(),
            Self::Matched { .. } => f.write_str("Matched"),
        }
    }
}

impl KeyMatch {
    pub fn receipt(&self) -> Option<Self> {
        let Self::Item {
            kind,
            binding,
            sealed,
        } = self
        else {
            return None;
        };
        let mut hash = blake3::Hasher::new_derive_key("dramatis.unmarked-key-request.v1");
        hash.update(&[match kind {
            UnmarkedKind::Record => 1,
            UnmarkedKind::KnotLocal => 2,
            UnmarkedKind::KnotSync => 3,
        }]);
        hash.update(&(binding.len() as u64).to_le_bytes());
        hash.update(binding);
        hash.update(sealed);
        Some(Self::Matched {
            digest: *hash.finalize().as_bytes(),
        })
    }
}

mod blob {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};
    use std::sync::Arc;

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<[u8]>, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?)
            .map(Arc::from)
            .map_err(serde::de::Error::custom)
    }
}
