// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Persona document D25 at the custodian: a named old wallet is carried at
//! the first unlock, the wire answers from the carried wallet with the same
//! keys, and status says what happened.

use castellan::custody::bootstrap::{self, Unlock};
use castellan::custody::os_kek::{install_memory_os_kek, install_os_kek_store, os_kek_store};
use castellan::custody::{IdentityStorage, Profile};
use custody_wire::Operation;
use custody_wire::contract::{Answer, Source};
use custody_wire::secret::Bytes;
use personae::carry::PersonaChainRoot;
use personae::{Ed25519Keypair, IdentityProvider, InMemoryProvider, ProfileId};
use serde_json::json;

use super::h2_tests::{answer, wallet};
use super::{Harness, PASSPHRASE, djinn};
use crate::policy::Config;

/// A vault holding `profiles` (one seed each) and an old wallet beside it,
/// whose store the wallet place shares.
fn vault_and_old_wallet(profiles: &[(&str, u8)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let opened = bootstrap::open_storage(&dir.path().join("vault"), Unlock::passphrase(PASSPHRASE)).unwrap();
    for (id, seed) in profiles {
        opened.storage.save_profile(&Profile::new(ProfileId((*id).into()), *id, Ed25519Keypair::from_seed([*seed; 32]))).unwrap();
    }
    let old = dir.path().join("old");
    install_memory_os_kek(&old);
    let place = wallet(&dir);
    for root in [place.clone(), castellan::custody::wallet::carry_staging_dir(&place)] {
        install_os_kek_store(&root, os_kek_store(&old).unwrap());
    }
    let old_root = PersonaChainRoot(Ed25519Keypair::from_seed([0x90; 32]).public_key().to_bytes());
    castellan::custody::wallet::ensure_wallet_state(&old, old_root, "old laptop").unwrap();
    dir
}

fn config(dir: &tempfile::TempDir, profile: &str) -> Config {
    let json = json!({
        "vault": {"directory": dir.path().join("vault"), "profile": profile, "old_wallets": [dir.path().join("old")]},
        "owner": {"unix_uid": super::DJINN_UID}, "consent": "deny", "development": true,
        "principals": [{"name": "djinn", "match": {"unix-uid": super::DJINN_UID}, "grants": [
            {"operation": "status"}, {"operation": "unlock"},
            {"operation": "release", "profile": "current", "source": "wallet", "salts": [{"prefix": "app/"}], "consent": "none"}
        ]}]
    });
    Config::parse(&serde_json::to_vec(&json).unwrap()).unwrap()
}

fn wallet_derived(h: &mut Harness, session: crate::core::SessionId) -> [u8; 32] {
    let derive = Operation::Derive { source: Source::Wallet, profile: None, salts: vec![Bytes(b"app/w".to_vec())] };
    let Answer::Secrets { secrets, .. } = answer(h.outcome(session, derive)) else { panic!() };
    secrets[0].secret.expose().try_into().unwrap()
}

#[test]
fn the_first_unlock_carries_the_old_persona_and_the_wire_answers_the_same_key() {
    let dir = vault_and_old_wallet(&[("work", 0x31)]);
    let old = dir.path().join("old");
    let seed = castellan::custody::wallet::load_identity_seed(&old).unwrap().unwrap();
    let before = InMemoryProvider::from_seed(seed).derive_keypair(b"app/w").unwrap().to_seed();
    let mut h = Harness::new(config(&dir, "work"));
    let session = h.open(djinn());
    h.unlock(session);
    assert_eq!(wallet_derived(&mut h, session), before, "a wallet derivation is byte-identical");
    let reason = h.core.status().wallet_carry.expect("status says it was carried");
    assert!(reason.contains("carried from"), "{reason}");
}

#[test]
fn two_profiles_hold_the_carry_and_status_says_why() {
    let dir = vault_and_old_wallet(&[("work", 0x31), ("home", 0x32)]);
    let mut h = Harness::new(config(&dir, "work"));
    let session = h.open(djinn());
    h.unlock(session);
    let reason = h.core.status().wallet_carry.expect("status says why");
    assert!(reason.contains("2 profiles") && reason.contains("no wallet record"), "{reason}");
    assert!(!wallet(&dir).exists(), "nothing written, no fresh record");
}
