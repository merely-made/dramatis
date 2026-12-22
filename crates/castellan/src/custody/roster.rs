use std::path::{Path, PathBuf};

use crate::custody::bootstrap::{self, Unlock};
use crate::custody::vault::{IdentityStorage, IdentityVault, Profile, ProfileId, ProfileMaster};
use personae::{Ed25519Keypair, Ed25519PublicKey, IdentityError};

pub const PROFILE_ENV: &str = "PERSONAE_PROFILE";

pub const DEFAULT_PROFILE: &str = "default";

const CHOICE_FILENAME: &str = "chosen-profile";

use dramatis::roster::{Roster, RosterEntry};

pub struct OpenedVault {
    pub vault: IdentityVault<Box<dyn IdentityStorage>>,
    pub description: String,
    pub profile: ProfileId,
    pub created: bool,
}

pub fn choice_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(CHOICE_FILENAME)
}

pub fn chosen_profile(vault_dir: &Path) -> Option<ProfileId> {
    if let Some(name) = std::env::var_os(PROFILE_ENV) {
        let name = name.to_string_lossy().trim().to_string();
        if !name.is_empty() {
            return Some(ProfileId(name));
        }
    }
    let remembered = std::fs::read_to_string(choice_path(vault_dir)).ok()?;
    let remembered = remembered.trim();
    (!remembered.is_empty()).then(|| ProfileId(remembered.to_string()))
}

pub fn resolve_profile(
    storage: &dyn IdentityStorage,
    vault_dir: &Path,
) -> Result<ProfileId, IdentityError> {
    if let Some(chosen) = chosen_profile(vault_dir) {
        return Ok(chosen);
    }
    let summaries = storage.list_profiles()?;
    if let [only] = summaries.as_slice() {
        return Ok(only.id.clone());
    }
    Ok(ProfileId(DEFAULT_PROFILE.to_string()))
}

pub fn remember_profile(vault_dir: &Path, id: &ProfileId) -> Result<(), IdentityError> {
    std::fs::create_dir_all(vault_dir)
        .and_then(|()| std::fs::write(choice_path(vault_dir), &id.0))
        .map_err(|err| IdentityError::Backend(format!("remember profile {:?}: {err}", id.0)))
}

pub fn read_roster(
    storage: &dyn IdentityStorage,
    vault_dir: &Path,
    description: impl Into<String>,
) -> Result<Roster, IdentityError> {
    let chosen = resolve_profile(storage, vault_dir)?;
    let mut summaries = storage.list_profiles()?;
    summaries.sort_by(|a, b| a.id.cmp(&b.id));
    let entries = summaries
        .into_iter()
        .map(|summary| RosterEntry {
            chosen: summary.id == chosen,
            id: summary.id,
            display_name: summary.display_name,
            slot_count: summary.slot_count,
        })
        .collect();
    Ok(Roster {
        entries,
        chosen,
        description: description.into(),
    })
}

pub fn create_profile(
    storage: &dyn IdentityStorage,
    id: &ProfileId,
    display_name: impl Into<String>,
) -> Result<Profile, IdentityError> {
    import_profile(storage, id, display_name, Ed25519Keypair::generate())
}

pub fn import_profile(
    storage: &dyn IdentityStorage,
    id: &ProfileId,
    display_name: impl Into<String>,
    master: Ed25519Keypair,
) -> Result<Profile, IdentityError> {
    if storage.list_profiles()?.iter().any(|s| &s.id == id) {
        return Err(IdentityError::Backend(format!(
            "persona {:?} already exists",
            id.0
        )));
    }
    let profile = Profile::new(id.clone(), display_name, master);
    storage.save_profile(&profile)?;
    Ok(profile)
}

pub fn enroll_profile(
    storage: &dyn IdentityStorage,
    id: &ProfileId,
    display_name: impl Into<String>,
    persona_master: Ed25519PublicKey,
) -> Result<Profile, IdentityError> {
    if let Some(held) = enrollable(storage, id, persona_master)? {
        return Ok(held);
    }
    let profile = Profile::elsewhere(id.clone(), display_name, persona_master);
    storage.save_profile(&profile)?;
    Ok(profile)
}

pub fn enrollable(
    storage: &dyn IdentityStorage,
    id: &ProfileId,
    persona_master: Ed25519PublicKey,
) -> Result<Option<Profile>, IdentityError> {
    for summary in storage.list_profiles()? {
        let held = storage.load_profile(&summary.id)?;
        let same = held.master.persona_key() == persona_master;
        match (&summary.id == id, same, &held.master) {
            (true, true, ProfileMaster::Elsewhere(_)) => return Ok(Some(held)),
            (_, true, ProfileMaster::Held(_) | ProfileMaster::Under { .. }) => {
                return Err(IdentityError::Backend(
                    "this vault holds that persona's master".into(),
                ));
            },
            (false, true, _) => {
                return Err(IdentityError::Backend(format!(
                    "that persona is already enrolled as {:?}",
                    summary.id.0
                )));
            },
            (true, false, _) => {
                return Err(IdentityError::Backend(format!(
                    "persona {:?} already exists",
                    id.0
                )));
            },
            (false, false, _) => {},
        }
    }
    Ok(None)
}

pub fn open_profile(
    dir: &Path,
    unlock: Unlock,
    profile_id: &ProfileId,
) -> Result<OpenedVault, IdentityError> {
    vault_on(bootstrap::open_storage(dir, unlock)?, profile_id)
}

pub fn open_chosen(dir: &Path, unlock: Unlock) -> Result<OpenedVault, IdentityError> {
    let opened = bootstrap::open_storage(dir, unlock)?;
    let profile_id = resolve_profile(&*opened.storage, dir)?;
    vault_on(opened, &profile_id)
}

fn vault_on(
    opened: bootstrap::OpenedStorage,
    profile_id: &ProfileId,
) -> Result<OpenedVault, IdentityError> {
    let (profile, created) = bootstrap::load_or_create_profile(&*opened.storage, profile_id)?;
    Ok(OpenedVault {
        vault: IdentityVault::with_profile(opened.storage, profile),
        description: opened.description,
        profile: profile_id.clone(),
        created,
    })
}

pub fn open_shared(unlock: Unlock) -> Result<OpenedVault, IdentityError> {
    open_chosen(&personae::default_vault_dir(), unlock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::vault::InMemoryStorage;
    use personae::IdentityProvider;
    use tempfile::tempdir;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn seeded(names: &[&str]) -> InMemoryStorage {
        let storage = InMemoryStorage::new();
        for name in names {
            create_profile(&storage, &ProfileId((*name).into()), *name).unwrap();
        }
        storage
    }

    #[test]
    fn an_unchosen_vault_with_one_persona_opens_that_one() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let dir = tempdir().unwrap();
        let storage = seeded(&["stage-name"]);
        assert_eq!(
            resolve_profile(&storage, dir.path()).unwrap(),
            ProfileId("stage-name".into())
        );
    }

    #[test]
    fn an_unchosen_vault_with_several_personas_falls_back_to_default() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let dir = tempdir().unwrap();
        let storage = seeded(&["work", "personal"]);
        assert_eq!(
            resolve_profile(&storage, dir.path()).unwrap(),
            ProfileId(DEFAULT_PROFILE.into())
        );
    }

    #[test]
    fn a_remembered_choice_survives_and_is_what_every_app_reads() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let dir = tempdir().unwrap();
        let storage = seeded(&["work", "personal"]);
        remember_profile(dir.path(), &ProfileId("personal".into())).unwrap();
        assert_eq!(
            resolve_profile(&storage, dir.path()).unwrap(),
            ProfileId("personal".into())
        );
    }

    #[test]
    fn the_env_override_beats_the_remembered_choice() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let dir = tempdir().unwrap();
        remember_profile(dir.path(), &ProfileId("personal".into())).unwrap();
        unsafe { std::env::set_var(PROFILE_ENV, "scratch") };
        let chosen = chosen_profile(dir.path());
        unsafe { std::env::remove_var(PROFILE_ENV) };
        assert_eq!(chosen, Some(ProfileId("scratch".into())));
    }

    #[test]
    fn nothing_chosen_reads_as_nothing_rather_than_as_default() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let dir = tempdir().unwrap();
        assert_eq!(chosen_profile(dir.path()), None);
    }

    #[test]
    fn the_roster_marks_the_chosen_persona_and_sorts_stably() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let dir = tempdir().unwrap();
        let storage = seeded(&["work", "alt", "personal"]);
        remember_profile(dir.path(), &ProfileId("personal".into())).unwrap();

        let roster = read_roster(&storage, dir.path(), "test storage").unwrap();
        let ids: Vec<&str> = roster.entries.iter().map(|e| e.id.0.as_str()).collect();
        assert_eq!(ids, ["alt", "personal", "work"]);
        assert_eq!(
            roster.chosen_entry().map(|e| e.id.0.as_str()),
            Some("personal")
        );
    }

    #[test]
    fn a_fresh_vault_has_an_empty_roster_but_still_names_what_it_would_open() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let dir = tempdir().unwrap();
        let roster = read_roster(&InMemoryStorage::new(), dir.path(), "test storage").unwrap();
        assert!(roster.is_empty());
        assert!(roster.chosen_entry().is_none());
        assert_eq!(roster.chosen, ProfileId(DEFAULT_PROFILE.into()));
    }

    #[test]
    fn an_adopted_identity_keeps_the_key_it_arrived_with() {
        let storage = InMemoryStorage::new();
        let existing = Ed25519Keypair::from_seed([9u8; 32]);
        let before = existing.public_key().to_bytes();

        import_profile(&storage, &ProfileId("mine".into()), "Mine", existing).unwrap();

        let loaded = storage.load_profile(&ProfileId("mine".into())).unwrap();
        assert_eq!(
            loaded.master.public_key().to_bytes(),
            before,
            "the fingerprint a peer already has still resolves"
        );
    }

    #[test]
    fn adopting_over_an_existing_persona_is_refused_and_changes_nothing() {
        let storage = seeded(&["work"]);
        let before = storage
            .load_profile(&ProfileId("work".into()))
            .unwrap()
            .master
            .public_key()
            .to_bytes();

        assert!(
            import_profile(
                &storage,
                &ProfileId("work".into()),
                "Imported",
                Ed25519Keypair::from_seed([7u8; 32]),
            )
            .is_err()
        );
        assert_eq!(
            storage
                .load_profile(&ProfileId("work".into()))
                .unwrap()
                .master
                .public_key()
                .to_bytes(),
            before
        );
    }

    #[test]
    fn minting_over_an_existing_persona_is_refused() {
        let storage = seeded(&["work"]);
        let before = storage
            .load_profile(&ProfileId("work".into()))
            .unwrap()
            .master
            .public_key()
            .to_bytes();
        assert!(create_profile(&storage, &ProfileId("work".into()), "Work again").is_err());
        let after = storage
            .load_profile(&ProfileId("work".into()))
            .unwrap()
            .master
            .public_key()
            .to_bytes();
        assert_eq!(before, after);
    }

    #[test]
    fn a_created_persona_keeps_the_name_it_was_given() {
        let storage = InMemoryStorage::new();
        create_profile(&storage, &ProfileId("alt".into()), "Late Night Alt").unwrap();
        let summaries = storage.list_profiles().unwrap();
        assert_eq!(summaries[0].display_name, "Late Night Alt");
    }

    #[test]
    fn switching_personas_switches_the_derived_key() {
        let storage = seeded(&["work", "personal"]);
        let work = IdentityVault::open(&storage, &ProfileId("work".into())).unwrap();
        let personal = IdentityVault::open(&storage, &ProfileId("personal".into())).unwrap();
        assert_ne!(
            work.derive_keypair(b"woodshed.session").unwrap().to_seed(),
            personal
                .derive_keypair(b"woodshed.session")
                .unwrap()
                .to_seed()
        );
    }
}
