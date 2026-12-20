use std::path::Path;

use castellan::custody::IdentityStorage;
use castellan::custody::roster;
use personae::{IdentityError, ProfileId};

pub fn resolve_selected_profile(
    storage: &dyn IdentityStorage,
    vault_dir: &Path,
    explicit: Option<&ProfileId>,
) -> Result<ProfileId, IdentityError> {
    if let Some(profile) = explicit {
        return Ok(profile.clone());
    }
    if let Some(profile) = dramatis::authentication::env_profile() {
        return Ok(profile);
    }
    roster::resolve_profile(storage, vault_dir)
}

#[cfg(test)]
mod tests {
    use castellan::custody::{InMemoryStorage, Profile};
    use personae::Ed25519Keypair;

    use super::*;

    #[test]
    fn the_selected_profile_is_the_family_choice() {
        let dir = tempfile::tempdir().unwrap();
        let storage = InMemoryStorage::new();

        let explicit = ProfileId("receipt".into());
        assert_eq!(
            resolve_selected_profile(&storage, dir.path(), Some(&explicit)).unwrap(),
            explicit
        );

        storage
            .save_profile(&Profile::new(
                ProfileId("stage-name".into()),
                "Stage Name",
                Ed25519Keypair::generate(),
            ))
            .unwrap();
        assert_eq!(
            resolve_selected_profile(&storage, dir.path(), None)
                .unwrap()
                .0,
            "stage-name",
            "the vault's sole persona wins over minting a default beside it"
        );
    }
}
