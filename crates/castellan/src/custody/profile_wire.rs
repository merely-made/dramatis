use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::custody::vault::{
    CredentialLineage, IdentitySlot, ProtocolKey, SecretBytes, UnlockTier,
};

#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct PlaintextProfile {
    #[zeroize(skip)]
    pub(crate) display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) master_seed: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) persona_master: Option<[u8; 32]>,
    pub(crate) slots: Vec<PlaintextSlot>,
}

#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct PlaintextSlot {
    #[zeroize(skip)]
    pub(crate) mod_id: String,
    #[zeroize(skip)]
    pub(crate) instance: Option<String>,
    #[zeroize(skip)]
    pub(crate) kind: String,
    #[serde(deserialize_with = "personae::zeroizing_json::bytes")]
    pub(crate) payload: Vec<u8>,
    #[zeroize(skip)]
    pub(crate) state_dir: Option<PathBuf>,
    #[zeroize(skip)]
    pub(crate) is_bootstrap: bool,
    #[zeroize(skip)]
    pub(crate) lineage: CredentialLineage,
    #[zeroize(skip)]
    pub(crate) unlock_tier: UnlockTier,
}

pub(crate) fn slot_to_plaintext(key: &ProtocolKey, slot: &IdentitySlot) -> PlaintextSlot {
    match slot {
        IdentitySlot::Direct {
            kind,
            payload,
            lineage,
            unlock_tier,
        } => PlaintextSlot {
            mod_id: key.mod_id.clone(),
            instance: key.instance.clone(),
            kind: kind.clone(),
            payload: payload.as_slice().to_vec(),
            state_dir: None,
            is_bootstrap: false,
            lineage: *lineage,
            unlock_tier: *unlock_tier,
        },
        IdentitySlot::Bootstrap {
            kind,
            bootstrap,
            state_dir,
            lineage,
            unlock_tier,
        } => PlaintextSlot {
            mod_id: key.mod_id.clone(),
            instance: key.instance.clone(),
            kind: kind.clone(),
            payload: bootstrap.as_slice().to_vec(),
            state_dir: Some(state_dir.clone()),
            is_bootstrap: true,
            lineage: *lineage,
            unlock_tier: *unlock_tier,
        },
    }
}

pub(crate) fn plaintext_to_slot(p: &mut PlaintextSlot) -> (ProtocolKey, IdentitySlot) {
    let key = ProtocolKey {
        mod_id: p.mod_id.clone(),
        instance: p.instance.clone(),
    };
    let payload = SecretBytes::new(std::mem::take(&mut p.payload));
    let slot = if p.is_bootstrap {
        IdentitySlot::Bootstrap {
            kind: p.kind.clone(),
            bootstrap: payload,
            state_dir: p.state_dir.clone().unwrap_or_else(|| PathBuf::from(".")),
            lineage: p.lineage,
            unlock_tier: p.unlock_tier,
        }
    } else {
        IdentitySlot::Direct {
            kind: p.kind.clone(),
            payload,
            lineage: p.lineage,
            unlock_tier: p.unlock_tier,
        }
    };
    (key, slot)
}
