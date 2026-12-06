// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use crate::custody::ssh_slot::{protocol_key_for, slot_for};
use crate::custody::{InMemoryStorage, Profile};
use personae::{Ed25519Keypair, ProfileId};
use ssh_key::{Algorithm, LineEnding};

use super::*;

#[test]
fn snapshot_discloses_public_ssh_material_but_not_the_private_slot() {
    let mut private = ssh_key::PrivateKey::random(
        &mut rand_core::UnwrapErr(getrandom::SysRng),
        Algorithm::Ed25519,
    )
    .unwrap();
    private.set_comment("workstation");
    let private_openssh = private.to_openssh(LineEnding::LF).unwrap().to_string();
    let mut profile = Profile::new(
        ProfileId("research".to_string()),
        "Research",
        Ed25519Keypair::from_seed([0x5a; 32]),
    );
    profile.slots.insert(
        protocol_key_for(&private),
        slot_for(&private, UnlockTier::PerUse).unwrap(),
    );
    let storage = InMemoryStorage::new();
    storage.save_profile(&profile).unwrap();
    let host = PersonaeHost::new(
        IdentityVault::with_profile(storage, profile),
        None,
        VaultProtectionView::Ephemeral,
    );

    let snapshot = host.snapshot().unwrap();
    let json = snapshot.to_public_json().unwrap();
    assert_eq!(snapshot.profiles.len(), 1);
    assert_eq!(snapshot.ssh_keys.len(), 1);
    assert_eq!(snapshot.ssh_keys[0].comment, "workstation");
    assert_eq!(snapshot.ssh_keys[0].unlock_policy, "every use");
    assert!(
        snapshot.ssh_keys[0]
            .public_openssh
            .starts_with("ssh-ed25519 ")
    );
    assert!(!json.contains(&private_openssh));
    assert!(!json.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(!json.contains("5a5a5a5a5a5a5a5a"));
}

#[test]
fn a_created_persona_joins_the_vault_and_the_host_stays_where_it_was() {
    // Creating and becoming are separate decisions: a persona minted for
    // another device is not one the user is adopting.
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
    // `owner_settings::settings_path` replaces anything unsafe with `_`,
    // so accepting `a/b` here would mean it and `a_b` silently share one
    // settings file. Refusing at creation is the only place that cannot be
    // worked around later.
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
    // And a name that is only whitespace, or carries control characters.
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
    // The guard that matters: minting over a persona replaces its master
    // key and every certificate rooted on it.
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
    // The gap this closes: the projection could show which persona the
    // host speaks as, and nothing could change it.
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

    // Live: the host's own identity — the persona the host speaks as
    // — is the new persona, and the snapshot marks it selected.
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

    // Remembered: the family's choice file now names the new persona.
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

    // A persona that does not exist is an error, and the host still
    // speaks as the one it had.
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

mod imports;
mod records;
