use crate::custody::{InMemoryStorage, Profile};
use personae::{Ed25519Keypair, ProfileId};

use super::*;

#[test]
fn a_created_persona_joins_the_vault_and_the_host_stays_where_it_was() {
    let storage = InMemoryStorage::new();
    let work = Profile::new(
        ProfileId("work".into()),
        "Work",
        Ed25519Keypair::from_seed([0x31; 32]),
    );
    storage.save_profile(&work).unwrap();
    let host = PersonaeHost::new(
        IdentityVault::with_profile(storage, work),
        None,
        VaultProtectionView::Ephemeral,
    );
    let before = IdentityProvider::master_public_key(&host).to_bytes();

    let outcome = host
        .apply_intent(
            PROFILE_CREATE_INTENT,
            &dramatis::intents::encode_payload(&CreateProfileIntentV1 {
                id: "alt".into(),
                display_name: "Late Night Alt".into(),
            })
            .unwrap(),
        )
        .unwrap();

    match outcome {
        IdentityIntentOutcome::ProfileCreated(receipt) => {
            assert_eq!(receipt.id, "alt");
            assert_eq!(receipt.display_name, "Late Night Alt");
            assert!(receipt.master_public_fingerprint.starts_with("blake3:"));
        },
        other => panic!("expected a creation receipt, got {other:?}"),
    }

    let snapshot = host.snapshot().unwrap();
    let mut ids: Vec<&str> = snapshot.profiles.iter().map(|p| p.id.as_str()).collect();
    ids.sort();
    assert_eq!(ids, ["alt", "work"], "the new persona is in the roster");
    assert_eq!(
        snapshot
            .profiles
            .iter()
            .filter(|p| p.selected)
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["work"],
        "creating does not switch"
    );
    assert_eq!(
        IdentityProvider::master_public_key(&host).to_bytes(),
        before,
        "and the host still speaks as the persona it had"
    );
}

#[test]
fn an_id_that_would_not_survive_becoming_a_filename_is_refused() {
    let host = PersonaeHost::new(
        IdentityVault::with_profile(
            InMemoryStorage::new(),
            Profile::new(
                ProfileId("work".into()),
                "Work",
                Ed25519Keypair::from_seed([0x32; 32]),
            ),
        ),
        None,
        VaultProtectionView::Ephemeral,
    );
    for bad in ["../../evil", "a/b", "with space", "", "   "] {
        assert!(
            matches!(
                host.create_profile(CreateProfileIntentV1 {
                    id: bad.into(),
                    display_name: "Whatever".into(),
                }),
                Err(IdentityIntentError::InvalidProfileId)
            ),
            "{bad:?} must be refused"
        );
    }
    assert!(
        host.create_profile(CreateProfileIntentV1 {
            id: "a".repeat(65),
            display_name: "Long".into(),
        })
        .is_err()
    );
    for bad in ["", "   ", "two\nlines"] {
        assert!(
            matches!(
                host.create_profile(CreateProfileIntentV1 {
                    id: "fine".into(),
                    display_name: bad.into(),
                }),
                Err(IdentityIntentError::InvalidProfileName)
            ),
            "{bad:?} must be refused as a name"
        );
    }
    assert_eq!(
        host.snapshot().unwrap().profiles.len(),
        1,
        "nothing was minted by any of the refusals"
    );
}

#[test]
fn creating_over_an_existing_persona_is_refused() {
    let storage = InMemoryStorage::new();
    let work = Profile::new(
        ProfileId("work".into()),
        "Work",
        Ed25519Keypair::from_seed([0x33; 32]),
    );
    storage.save_profile(&work).unwrap();
    let before = work.master.public_key().to_bytes();
    let host = PersonaeHost::new(
        IdentityVault::with_profile(storage, work),
        None,
        VaultProtectionView::Ephemeral,
    );

    assert!(
        host.create_profile(CreateProfileIntentV1 {
            id: "work".into(),
            display_name: "Impostor".into(),
        })
        .is_err()
    );
    assert_eq!(
        IdentityProvider::master_public_key(&host).to_bytes(),
        before,
        "the existing persona keeps its key"
    );
}

#[test]
fn a_projected_switch_is_live_and_remembered_for_the_family() {
    let storage = InMemoryStorage::new();
    let work = Profile::new(
        ProfileId("work".into()),
        "Work",
        Ed25519Keypair::from_seed([0x11; 32]),
    );
    let personal = Profile::new(
        ProfileId("personal".into()),
        "Personal",
        Ed25519Keypair::from_seed([0x12; 32]),
    );
    storage.save_profile(&work).unwrap();
    storage.save_profile(&personal).unwrap();
    let vault_dir =
        std::env::temp_dir().join(format!("graphshell-switch-receipt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&vault_dir);
    let host = PersonaeHost::new(
        IdentityVault::with_profile(storage, work),
        None,
        VaultProtectionView::Ephemeral,
    )
    .with_vault_dir(vault_dir.clone());

    let before = IdentityProvider::master_public_key(&host).to_bytes();
    let outcome = host
        .apply_intent(
            PROFILE_SWITCH_INTENT,
            &dramatis::intents::encode_payload(&SwitchProfileIntentV1 {
                profile: "personal".into(),
            })
            .unwrap(),
        )
        .unwrap();

    assert_ne!(
        IdentityProvider::master_public_key(&host).to_bytes(),
        before
    );
    let snapshot = host.snapshot().unwrap();
    let selected: Vec<&str> = snapshot
        .profiles
        .iter()
        .filter(|profile| profile.selected)
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(selected, ["personal"]);

    match outcome {
        IdentityIntentOutcome::ProfileSwitch(receipt) => {
            assert_eq!(receipt.profile, "personal");
            assert!(receipt.remembered);
        },
        other => panic!("expected a profile switch receipt, got {other:?}"),
    }
    assert_eq!(
        roster::chosen_profile(&vault_dir),
        Some(ProfileId("personal".into()))
    );

    assert!(
        host.switch_profile(SwitchProfileIntentV1 {
            profile: "absent".into(),
        })
        .is_err()
    );
    assert_eq!(
        host.snapshot()
            .unwrap()
            .profiles
            .iter()
            .find(|p| p.selected)
            .unwrap()
            .id,
        "personal"
    );
    let _ = std::fs::remove_dir_all(&vault_dir);
}

mod records;
