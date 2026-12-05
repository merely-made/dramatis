// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Persona document D25 as ruled: the carry, and each case that holds it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use personae::carry::PersonaChainRoot;
use personae::{Ed25519Keypair, Ed25519PublicKey, IdentityProvider, InMemoryProvider, PersonaId};

use super::*;
use crate::custody::os_kek::{install_memory_os_kek, install_os_kek_store, os_kek_store};

const CONTEXT: &str = "mere.test.carry.v1";
const SALT: &[u8] = b"app/carry";

fn key(seed: u8) -> Ed25519PublicKey {
    Ed25519Keypair::from_seed([seed; 32]).public_key()
}

/// Every file under `root`, path and bytes.
fn tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(path.strip_prefix(root).unwrap().to_path_buf(), fs::read(&path).unwrap());
            }
        }
    }
    out
}

/// A temp place: `old/` holding a wallet with one persona (old key `0x90`)
/// and a settings file, and `wallet/` (with its staging) sharing its store.
struct Place {
    _dir: tempfile::TempDir,
    old: PathBuf,
    wallet: PathBuf,
    old_persona: PersonaId,
}

fn place() -> Place {
    let dir = tempfile::tempdir().unwrap();
    let (old, wallet) = (dir.path().join("old"), dir.path().join("wallet"));
    install_memory_os_kek(&old);
    for root in [&wallet, &carry_staging_dir(&wallet)] {
        install_os_kek_store(root, os_kek_store(&old).unwrap());
    }
    let old_root = PersonaChainRoot(key(0x90).to_bytes());
    ensure_wallet_state(&old, old_root, "old laptop").unwrap();
    let settings = old.join("personas").join(old_root.persona_id().as_uuid().to_string()).join("settings");
    fs::create_dir_all(&settings).unwrap();
    fs::write(settings.join("owner.json"), b"{\"theme\":\"dark\"}").unwrap();
    Place { _dir: dir, old, wallet, old_persona: old_root.persona_id() }
}

fn epoch_key(root: &Path, persona: PersonaId) -> [u8; 32] {
    let epoch = load_current_private_epoch(root, persona).unwrap().unwrap();
    blake3::derive_key(CONTEXT, &epoch.epoch_secret)
}

fn wallet_key(root: &Path) -> [u8; 32] {
    let seed = load_identity_seed(root).unwrap().unwrap();
    InMemoryProvider::from_seed(seed).derive_keypair(SALT).unwrap().to_seed()
}

fn held(status: &CarryStatus, says: &str) {
    let CarryStatus::Held { reason } = status else { panic!("{status:?}") };
    assert!(reason.contains(says), "{reason}");
    assert!(status.reason().unwrap().contains("no wallet record"));
}

#[test]
fn the_persona_is_carried_with_its_keys_and_the_old_wallet_untouched() {
    let p = place();
    let master = key(0x91);
    let (old_tree, epoch, wallet) = (tree(&p.old), epoch_key(&p.old, p.old_persona), wallet_key(&p.old));
    let status = carry_or_fresh(&p.wallet, std::slice::from_ref(&p.old), 1, &master).unwrap();
    let persona = PersonaId::for_master(&master.to_bytes());
    assert_eq!(status, CarryStatus::Carried { from: p.old.clone(), persona });
    assert_eq!(tree(&p.old), old_tree, "the old directory is byte-unchanged");
    assert_eq!(epoch_key(&p.wallet, persona), epoch, "epoch keys are the same");
    assert_eq!(wallet_key(&p.wallet), wallet, "a wallet-root derivation is the same");
    let record = load_persona_wallet(&p.wallet, persona).unwrap().unwrap();
    assert_eq!(record.chain_root.0, master.to_bytes());
    assert_eq!(list_personas(&p.wallet).unwrap(), vec![persona]);
    let identity = load_identity_wallet(&p.wallet).unwrap().unwrap();
    assert_eq!(identity.personas.iter().map(|r| r.persona_id).collect::<Vec<_>>(), vec![persona]);
    let settings = Path::new("personas").join(persona.as_uuid().to_string()).join("settings/owner.json");
    assert_eq!(tree(&p.wallet)[&settings], b"{\"theme\":\"dark\"}");
    assert!(!carry_staging_dir(&p.wallet).exists());

    let carried = tree(&p.wallet);
    let again = carry_or_fresh(&p.wallet, std::slice::from_ref(&p.old), 1, &master).unwrap();
    assert_eq!(again, status, "a second open reports the same carry");
    assert_eq!(tree(&p.wallet), carried, "and changes nothing");
}

#[test]
fn two_personas_hold_the_carry() {
    let p = place();
    ensure_wallet_state(&p.old, PersonaChainRoot(key(0x92).to_bytes()), "old").unwrap();
    let before = tree(&p.old);
    held(&carry_or_fresh(&p.wallet, std::slice::from_ref(&p.old), 1, &key(0x91)).unwrap(), "2 personas");
    assert!(!p.wallet.exists(), "nothing written, no fresh record");
    assert_eq!(tree(&p.old), before);
}

#[test]
fn two_profiles_hold_the_carry() {
    let p = place();
    held(&carry_or_fresh(&p.wallet, std::slice::from_ref(&p.old), 2, &key(0x91)).unwrap(), "2 profiles");
    assert!(!p.wallet.exists());
}

#[test]
fn two_old_wallets_hold_the_carry() {
    let (p, q) = (place(), place());
    held(&carry_or_fresh(&p.wallet, &[p.old.clone(), q.old.clone()], 1, &key(0x91)).unwrap(), "2 named old directories");
    assert!(!p.wallet.exists());
}

#[test]
fn a_persona_grant_or_a_wrapped_epoch_holds_the_carry() {
    let p = place();
    let device = p.old.join("identity/grants").join(uuid::Uuid::from_u128(7).to_string());
    fs::create_dir_all(&device).unwrap();
    fs::write(device.join(format!("{}.cert", p.old_persona.as_uuid())), b"cert").unwrap();
    held(&carry_or_fresh(&p.wallet, std::slice::from_ref(&p.old), 1, &key(0x91)).unwrap(), "persona grant");
    assert!(!p.wallet.exists());

    let q = place();
    let epochs = q.old.join("identity/grants/epochs");
    fs::create_dir_all(&epochs).unwrap();
    fs::write(epochs.join("ab.cbor"), b"wrapped").unwrap();
    held(&carry_or_fresh(&q.wallet, std::slice::from_ref(&q.old), 1, &key(0x91)).unwrap(), "wrapped for a delegated device");
    assert!(!q.wallet.exists());
}

#[test]
fn an_old_wallet_that_does_not_open_holds_the_carry() {
    // A raw legacy seed is never read (custody D5).
    let dir = tempfile::tempdir().unwrap();
    let (old, wallet) = (dir.path().join("old"), dir.path().join("wallet"));
    fs::create_dir_all(old.join("identity")).unwrap();
    fs::create_dir_all(old.join("personas").join(uuid::Uuid::from_u128(9).to_string())).unwrap();
    fs::write(old.join("identity/master.seed"), [7u8; 32]).unwrap();
    fs::write(old.join("personas").join(uuid::Uuid::from_u128(9).to_string()).join("wallet.json"), b"{}").unwrap();
    let before = tree(&old);
    held(&carry_or_fresh(&wallet, std::slice::from_ref(&old), 1, &key(0x91)).unwrap(), "did not open");
    assert_eq!(tree(&old), before);
    assert!(!wallet.exists());

    // One under its own passphrase only stays shut: no new prompt.
    let dir = tempfile::tempdir().unwrap();
    let (old, wallet) = (dir.path().join("old"), dir.path().join("wallet"));
    create_wallet_padlock_with_passphrase(&old, "its own").unwrap();
    ensure_wallet_state(&old, PersonaChainRoot(key(0x90).to_bytes()), "old").unwrap();
    relock_wallet_after_manual_unlock(&old);
    held(&carry_or_fresh(&wallet, std::slice::from_ref(&old), 1, &key(0x91)).unwrap(), "its own passphrase");
    assert!(!wallet.exists());
}

#[test]
fn a_wallet_already_in_place_stands_and_the_old_one_is_not_brought() {
    let p = place();
    let master = key(0x91);
    ensure_profile_record(&p.wallet, &master).unwrap();
    let fresh = tree(&p.wallet);
    let status = carry_or_fresh(&p.wallet, std::slice::from_ref(&p.old), 1, &master).unwrap();
    assert_eq!(status, CarryStatus::NotBrought { old: vec![p.old.clone()] });
    assert!(status.reason().unwrap().contains("was not brought"));
    assert_eq!(tree(&p.wallet), fresh, "the fresh wallet is untouched");
}

#[test]
fn an_interrupted_carry_leaves_no_wallet_and_a_later_open_finishes() {
    let p = place();
    let master = key(0x91);
    // A run killed while staging left half a wallet beside the place.
    let staging = carry_staging_dir(&p.wallet);
    fs::create_dir_all(staging.join("identity")).unwrap();
    fs::write(staging.join("identity/wallet.json"), b"half").unwrap();
    // A carry that fails part way (the place holds a stray file, so the
    // move cannot happen) writes nothing there and makes no fresh record.
    fs::create_dir_all(&p.wallet).unwrap();
    fs::write(p.wallet.join("stray.txt"), b"x").unwrap();
    held(&carry_or_fresh(&p.wallet, std::slice::from_ref(&p.old), 1, &master).unwrap(), "carry failed");
    assert_eq!(tree(&p.wallet).len(), 1, "only the stray file");
    assert!(!staging.exists(), "the staging is removed");

    fs::remove_file(p.wallet.join("stray.txt")).unwrap();
    let status = carry_or_fresh(&p.wallet, std::slice::from_ref(&p.old), 1, &master).unwrap();
    assert!(matches!(status, CarryStatus::Carried { .. }), "{status:?}");
    assert_eq!(epoch_key(&p.wallet, PersonaId::for_master(&master.to_bytes())), epoch_key(&p.old, p.old_persona));
}

#[test]
fn no_old_wallet_makes_a_fresh_record() {
    let p = place();
    let empty = p.old.with_file_name("empty");
    let status = carry_or_fresh(&p.wallet, &[empty], 1, &key(0x91)).unwrap();
    assert_eq!(status, CarryStatus::Fresh);
    assert!(load_persona_wallet(&p.wallet, PersonaId::for_master(&key(0x91).to_bytes())).unwrap().is_some());
}
