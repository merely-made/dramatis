use super::{CredentialLineage, Ed25519PublicKey, ProfileId, UnlockTier};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedPublicProfile {
    pub id: ProfileId,
    pub display_name: String,
    pub master_public_key: Ed25519PublicKey,
    pub persona_public_key: Ed25519PublicKey,
    pub slots: Vec<RetainedSlotSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RetainedSlotKey {
    pub mod_id: String,
    pub instance: Option<Box<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedSlotSummary {
    pub key: RetainedSlotKey,
    pub kind: String,
    pub lineage: CredentialLineage,
    pub unlock_tier: UnlockTier,
}
