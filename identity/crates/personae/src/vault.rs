use serde::{Deserialize, Serialize};

use crate::Ed25519PublicKey;

pub fn default_vault_dir() -> std::path::PathBuf {
    use std::path::PathBuf;
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("personae").join("vault")
}

pub fn wallet_dir(vault_dir: &std::path::Path) -> std::path::PathBuf {
    match vault_dir.parent() {
        Some(parent) => parent.join("wallet"),
        None => vault_dir.join("wallet"),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProfileId(pub String);

#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct ProtocolKey {
    pub mod_id: String,
    pub instance: Option<String>,
}

impl ProtocolKey {
    pub fn new(mod_id: impl Into<String>, instance: Option<String>) -> Self {
        Self {
            mod_id: mod_id.into(),
            instance,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CredentialLineage {
    LocallyDerived,
    LocallyGeneratedExternallyRegistered,
    ExternallyIssued,
    ExternallyRootedLocallyHeld,
}

impl CredentialLineage {
    pub fn device_loss_note(&self) -> &'static str {
        match self {
            Self::LocallyDerived => {
                "Recoverable: the master key re-derives this slot deterministically."
            },
            Self::LocallyGeneratedExternallyRegistered => {
                "Not recoverable from the vault alone: register a replacement with the service. \
                 A recovery phrase unlocks the vault; it does not regenerate this key."
            },
            Self::ExternallyIssued => {
                "Not backupable: credentials of this kind rotate and expire by design. \
                 Re-authenticate with the issuer."
            },
            Self::ExternallyRootedLocallyHeld => {
                "Upstream's call: the issuing authority revokes and reissues."
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum UnlockTier {
    Session,
    ShortTtl {
        idle_seconds: u32,
    },
    PerUse,
}

#[derive(Clone, Debug)]
pub struct ProfileSummary {
    pub id: ProfileId,
    pub display_name: String,
    pub slot_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicProfile {
    pub id: ProfileId,
    pub display_name: String,
    pub master_public_key: Ed25519PublicKey,
    pub slots: Vec<SlotSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotSummary {
    pub key: ProtocolKey,
    pub kind: String,
    pub lineage: CredentialLineage,
    pub unlock_tier: UnlockTier,
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn the_wallet_is_beside_the_vault() {
        assert_eq!(
            wallet_dir(Path::new("base/personae/vault")),
            Path::new("base/personae/wallet")
        );
        let vault = default_vault_dir();
        assert_eq!(wallet_dir(&vault).parent(), vault.parent());
        assert!(wallet_dir(&vault).ends_with("personae/wallet") || wallet_dir(&vault).ends_with(r"personae\wallet"));
    }
}
