// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Persona document D22: every way a profile comes to be, and every open,
//! leaves the wallet, its roster, and the profile's persona record, whose
//! chain root is the profile master; a second time changes no byte.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use personae::PersonaId;
use sporran::wallet_store::{load_device_roster, load_identity_wallet, load_persona_wallet};

use super::*;

/// A host over a vault holding `first`, its wallet in `dir`, not yet made.
fn host(dir: &Path) -> (PersonaeHost<InMemoryStorage>, PathBuf) {
    let wallet = dir.join("wallet");
    crate::custody::os_kek::install_memory_os_kek(&wallet);
    let profile = Profile::new(
        ProfileId("first".into()),
        "First",
        Ed25519Keypair::from_seed([0x71; 32]),
    );
    let storage = InMemoryStorage::new();
    storage.save_profile(&profile).unwrap();
    let host = PersonaeHost::new(
        IdentityVault::with_profile(storage, profile),
        Some(wallet.clone()),
        VaultProtectionView::Ephemeral,
    );
    (host, wallet)
}

fn master_of<S: IdentityStorage + 'static>(host: &PersonaeHost<S>, id: &str) -> [u8; 32] {
    let vault = host.vault.lock().unwrap();
    let profile = vault.storage().load_profile(&ProfileId(id.into())).unwrap();
    profile.master.public_key().to_bytes()
}

/// The wallet, its roster, and `master`'s record whose chain root is it.
fn assert_record(wallet: &Path, master: [u8; 32]) {
    assert!(load_identity_wallet(wallet).unwrap().is_some(), "wallet made");
    assert!(!load_device_roster(wallet).unwrap().unwrap().devices.is_empty(), "roster made");
    let persona = PersonaId::for_master(&master);
    let record = load_persona_wallet(wallet, persona).unwrap().expect("record made");
    assert_eq!(record.chain_root.0, master);
    assert_eq!(record.persona_id, persona);
}

fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

#[test]
fn creating_importing_and_the_vault_command_each_make_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let (host, wallet) = host(dir.path());
    host.create_profile(CreateProfileIntentV1 {
        id: "made".into(),
        display_name: "Made".into(),
    })
    .unwrap();
    assert_record(&wallet, master_of(&host, "made"));

    let imported = Ed25519Keypair::from_seed([0x72; 32]);
    let imported_master = imported.public_key().to_bytes();
    host.import_profile(&ProfileId("brought".into()), "Brought", imported)
        .unwrap();
    assert_record(&wallet, imported_master);

    host.vault_command(&ProfileId("first".into()), "new-profile", &["typed".into()])
        .unwrap();
    assert_record(&wallet, master_of(&host, "typed"));
}

#[test]
fn opening_makes_a_missing_record_and_a_second_time_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (host, wallet) = host(dir.path());
    assert!(load_identity_wallet(&wallet).unwrap().is_none());
    host.ensure_open_persona_record();
    assert_record(&wallet, master_of(&host, "first"));
    let before = files(&wallet);
    host.ensure_open_persona_record();
    assert_eq!(files(&wallet), before, "an open that finds the record writes nothing");

    // A profile made elsewhere, with no record, gets one when switched to.
    {
        let vault = host.vault.lock().unwrap();
        roster::create_profile(vault.storage(), &ProfileId("later".into()), "Later").unwrap();
    }
    let later = master_of(&host, "later");
    assert!(load_persona_wallet(&wallet, PersonaId::for_master(&later)).unwrap().is_none());
    host.switch_profile(SwitchProfileIntentV1 { profile: "later".into() })
        .unwrap();
    assert_record(&wallet, later);
    let before = files(&wallet);
    host.switch_profile(SwitchProfileIntentV1 { profile: "later".into() })
        .unwrap();
    assert_eq!(files(&wallet), before, "a second switch writes nothing");
}

/// D21: through custody, a device's persona certificate and its revocation
/// are signed by the profile master, not by a key the wallet seed derives;
/// while locked neither is signed.
#[test]
fn the_profile_master_signs_device_certificates_and_their_revocations() {
    use crate::custody::wallet::{issue_remote_auth_device_grant, load_identity_seed, revoke_remote_auth_device};
    use personae::carry::{DeviceExposure, DeviceId, LocalDeviceIdentity};
    use sporran::wallet_grant::RemoteAuthGrantSpec;
    use personae::{IdentityProvider, InMemoryProvider};
    const PHRASE: &[u8] = b"records fixture";

    // A lockable vault: sealed storage with a passphrase enrolled.
    let dir = tempfile::tempdir().unwrap();
    let wallet = dir.path().join("wallet");
    crate::custody::os_kek::install_memory_os_kek(&wallet);
    let storage = crate::custody::SealedProfileStorage::open_with_key(dir.path().join("vault"), [0x5d; 32]);
    storage.enroll_passphrase(PHRASE).unwrap();
    let first = ProfileId("first".into());
    storage.save_profile(&Profile::new(first.clone(), "First", Ed25519Keypair::from_seed([0x71; 32]))).unwrap();
    let host = PersonaeHost::new(
        IdentityVault::open(storage, &first).unwrap(),
        Some(wallet.clone()),
        VaultProtectionView::OsProtected,
    );
    host.ensure_open_persona_record();
    let master = master_of(&host, "first");
    let persona = PersonaId::for_master(&master);
    let local = LocalDeviceIdentity::new(DeviceId::from_uuid(uuid::Uuid::from_u128(0x5e)), [0x3c; 32], "fixture".into());
    let spec = RemoteAuthGrantSpec {
        device_id: local.device_id,
        delegatee_pubkey: local.public_key(),
        label: "fixture".into(),
        exposure: DeviceExposure::HiddenClient,
        issued_at_ms: 1_770_000_000_000,
        expires_at_ms: Some(4_102_444_800_000),
        personas: vec![persona],
        scopes: vec!["identity.act".into()],
        attenuations: vec!["no-subdelegation".into()],
        wrapped_private_epochs: vec![],
    };

    host.lock_vault().unwrap();
    let refused = issue_remote_auth_device_grant(&wallet, &spec, &host).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    host.unlock_vault(UnlockMethod::Passphrase(PHRASE)).unwrap();

    let set = issue_remote_auth_device_grant(&wallet, &spec, &host).unwrap();
    let issuer = set.personas[&persona].certificate.issuer;
    assert_eq!(issuer, master, "the profile master issued it");
    let seed = load_identity_seed(&wallet).unwrap().unwrap();
    let mut salt = blake3::Hasher::new();
    salt.update(b"persona");
    salt.update(persona.as_uuid().as_bytes());
    let old = InMemoryProvider::from_seed(seed).derive_keypair(salt.finalize().as_bytes()).unwrap();
    assert_ne!(issuer, old.public_key().to_bytes(), "not the key the seed once derived");
    assert_ne!(issuer, InMemoryProvider::from_seed(seed).master_public_key().to_bytes());

    host.lock_vault().unwrap();
    let refused = revoke_remote_auth_device(&wallet, local.device_id, &host).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    host.unlock_vault(UnlockMethod::Passphrase(PHRASE)).unwrap();
    let outcome = revoke_remote_auth_device(&wallet, local.device_id, &host).unwrap();
    let persona_statement = outcome
        .statements
        .iter()
        .find(|statement| statement.revocation.certificate == set.personas[&persona].certificate.id())
        .expect("the persona certificate is withdrawn");
    assert_eq!(persona_statement.revocation.issuer, master);
}
