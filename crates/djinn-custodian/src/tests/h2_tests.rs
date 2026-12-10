// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The H2 operations at the core: the public model and profile intents,
//! derived keys of either root, the wallet's epochs and retained payloads,
//! each checked against the
//! vault or wallet opened directly and each refused without its grant.

use std::path::{Path, PathBuf};

use castellan::custody::bootstrap::{self, Unlock};
use castellan::custody::{IdentityStorage, Profile};
use custody_wire::contract::{Answer, EpochKeyRequest, Outcome, PayloadOperation, Source};
use custody_wire::secret::{Bytes, Secret};
use custody_wire::Operation;
use personae::{Ed25519Keypair, IdentityProvider, PersonaId, ProfileId};
use serde_json::{Value, json};

use super::{DJINN_UID, Harness, PASSPHRASE, code, djinn, prompt_in};
use crate::core::Decider;
use crate::policy::Config;

pub(super) const WORK: [u8; 32] = [0x31; 32];
const HOME: [u8; 32] = [0x32; 32];

/// A passphrase vault with `work` and `home`, and a data root beside it.
pub(super) fn vault() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let opened = bootstrap::open_storage(&dir.path().join("vault"), Unlock::passphrase(PASSPHRASE)).unwrap();
    for (id, seed) in [("work", WORK), ("home", HOME)] {
        opened.storage.save_profile(&Profile::new(ProfileId(id.into()), id, Ed25519Keypair::from_seed(seed))).unwrap();
    }
    std::fs::create_dir(dir.path().join("data")).unwrap();
    // The wallet beside the vault (D24), through the test seam (custody D9).
    castellan::custody::os_kek::install_memory_os_kek(&wallet(&dir));
    dir
}

/// The credential catalog's root.
pub(super) fn data(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("data")
}

/// The wallet, beside the vault (persona document D24).
pub(super) fn wallet(dir: &tempfile::TempDir) -> PathBuf {
    personae::wallet_dir(&dir.path().join("vault"))
}

pub(super) fn config(dir: &tempfile::TempDir, consent: &str, grants: Value) -> Config {
    let json = json!({
        "vault": {"directory": dir.path().join("vault"), "profile": "work", "data_root": data(dir)},
        "owner": {"unix_uid": DJINN_UID}, "consent": consent, "development": true,
        "principals": [
            {"name": "djinn", "match": {"unix-uid": DJINN_UID}, "grants": grants}
        ]
    });
    Config::parse(&serde_json::to_vec(&json).unwrap()).unwrap()
}

pub(super) fn base(extra: Value) -> Value {
    let mut grants = vec![json!({"operation": "status"}), json!({"operation": "lock"}), json!({"operation": "unlock"})];
    grants.extend(extra.as_array().unwrap().iter().cloned());
    Value::Array(grants)
}

pub(super) fn direct(dir: &Path, profile: &str) -> castellan::custody::IdentityVault<Box<dyn IdentityStorage>> {
    let opened = bootstrap::open_storage(&dir.join("vault"), Unlock::passphrase(PASSPHRASE)).unwrap();
    castellan::custody::IdentityVault::open(opened.storage, &ProfileId(profile.into())).unwrap()
}

pub(super) fn answer(outcome: Outcome) -> Answer {
    match outcome {
        Outcome::Success { answer } => answer,
        other => panic!("refused: {other:?}"),
    }
}

fn intent(name: &str, payload: Value) -> Operation {
    Operation::Intent {
        intent: name.into(),
        payload: Bytes(dramatis::intents::encode_payload(&payload).unwrap()),
    }
}

#[test]
fn the_public_model_answers_while_locked_and_follows_profile_intents() {
    let dir = vault();
    let mut h = Harness::new(config(&dir, "deny", base(json!([{"operation": "snapshot"}, {"operation": "manage", "consent": "none"}]))));
    let session = h.open(djinn());
    let Answer::Snapshot { snapshot } = answer(h.outcome(session, Operation::Snapshot {})) else { panic!() };
    assert_eq!(snapshot.vault.lock, dramatis::view::VaultLockView::Locked);
    assert!(snapshot.profiles.is_empty(), "nothing about the vault before it opens");
    assert_eq!(code(&h.outcome(session, Operation::HasProfile { profile: "home".into() })), "locked");
    h.unlock(session);
    let Answer::Snapshot { snapshot } = answer(h.outcome(session, Operation::Snapshot {})) else { panic!() };
    assert!(["work", "home"].iter().all(|id| snapshot.profiles.iter().any(|p| p.id == *id)));

    let created = intent(dramatis::intents::PROFILE_CREATE_INTENT, json!({"id": "studio", "display_name": "Studio"}));
    assert!(matches!(answer(h.outcome(session, created)), Answer::Done {}));
    assert!(matches!(answer(h.outcome(session, Operation::HasProfile { profile: "studio".into() })), Answer::Bool { value: true }));
    let switched = intent(dramatis::intents::PROFILE_SWITCH_INTENT, json!({"profile": "home"}));
    assert!(matches!(answer(h.outcome(session, switched)), Answer::Done {}));
    let status = h.core.status();
    assert_eq!(status.profile.as_deref(), Some("home"), "the status follows the switch");
    assert_eq!(status.master_public_key, Some(direct(dir.path(), "home").master_public_key().to_bytes()));
    let retired = intent("castellan.signing.deny", json!({}));
    assert!(code(&h.outcome(session, retired)).starts_with("intent-refused"), "a retired intent name is refused");

    let mut bare = Harness::new(config(&dir, "deny", base(json!([]))));
    let session = bare.open(djinn());
    assert_eq!(code(&bare.outcome(session, Operation::Snapshot {})), "operation-denied");
}

#[test]
fn derived_keys_of_either_root_are_answered_where_the_key_is() {
    let dir = vault();
    let grants = base(json!([
        {"operation": "release", "profile": "any", "salts": [{"prefix": "app/"}], "consent": "none"},
        {"operation": "release", "profile": "current", "source": "wallet", "salts": [{"prefix": "app/"}], "consent": "none"},
        {"operation": "sign", "profile": "current", "purpose": {"purpose": "derived", "salts": [{"prefix": "act/"}]}, "consent": "none"}
    ]));
    let mut h = Harness::new(config(&dir, "deny", grants));
    let session = h.open(djinn());
    h.unlock(session);
    let derive = |source, profile: Option<&str>, salt: &str| Operation::Derive {
        source,
        profile: profile.map(str::to_string),
        salts: vec![Bytes(salt.as_bytes().to_vec())],
    };
    for (profile, id) in [(None, "work"), (Some("home"), "home")] {
        let Answer::Secrets { master_public_key, secrets } = answer(h.outcome(session, derive(Source::Persona, profile, "app/a"))) else { panic!() };
        let vault = direct(dir.path(), id);
        assert_eq!(master_public_key, vault.master_public_key().to_bytes());
        assert_eq!(secrets[0].secret.expose(), vault.derive_keypair(b"app/a").unwrap().to_seed());
    }
    for refused in ["other", "", "act/a"] {
        assert_eq!(code(&h.outcome(session, derive(Source::Persona, None, refused))), "operation-or-scope");
    }
    // A secret is never attested or signed with (persona document D93).
    let secret_attest = Operation::Attest { source: Source::Persona, profile: None, salt: Bytes(b"app/a".to_vec()) };
    assert_eq!(code(&h.outcome(session, secret_attest)), "operation-or-scope");
    let secret_sign = Operation::SignDerived { source: Source::Persona, profile: None, salt: Bytes(b"app/a".to_vec()), message: Bytes(b"act".to_vec()) };
    assert_eq!(code(&h.outcome(session, secret_sign)), "operation-or-scope");

    let attest = Operation::Attest { source: Source::Persona, profile: None, salt: Bytes(b"act/a".to_vec()) };
    let Answer::Attestation { attestation } = answer(h.outcome(session, attest)) else { panic!() };
    let work = direct(dir.path(), "work");
    let derived = work.derive_keypair(b"act/a").unwrap().public_key().to_bytes();
    let parts = insigne::DerivedKeyAttestation::from_parts(attestation.master, attestation.derived, attestation.signature.0);
    assert_eq!(parts.check(b"act/a").unwrap().derived(), &derived);

    let sign = Operation::SignDerived { source: Source::Persona, profile: None, salt: Bytes(b"act/a".to_vec()), message: Bytes(b"act".to_vec()) };
    let Answer::Signature { public_key, signature, .. } = answer(h.outcome(session, sign)) else { panic!() };
    assert_eq!(public_key, derived);
    assert!(personae::Ed25519PublicKey::from_bytes(&public_key).unwrap().verify(b"act", &personae::Ed25519Signature::from_bytes(&signature)));
    let home_key = Operation::PublicKey { source: Source::Persona, profile: Some("home".into()) };
    assert!(matches!(answer(h.outcome(session, home_key)), Answer::PublicKey { key } if key == direct(dir.path(), "home").master_public_key().to_bytes()));

    // Unlocking made the open profile's wallet beside the vault (D22, D24),
    // and the wallet root answers from there.
    let work_root = personae::carry::PersonaChainRoot(work.master_public_key().to_bytes());
    let seed = castellan::custody::wallet::ensure_wallet_state(&wallet(&dir), work_root, "fixture").unwrap();
    let Answer::Secrets { master_public_key, secrets } = answer(h.outcome(session, derive(Source::Wallet, None, "app/w"))) else { panic!() };
    let wallet = personae::InMemoryProvider::from_seed(seed);
    assert_eq!(master_public_key, wallet.master_public_key().to_bytes());
    assert_eq!(secrets[0].secret.expose(), wallet.derive_keypair(b"app/w").unwrap().to_seed());
}

#[test]
fn wallet_epochs_are_the_derivation_djinn_made_and_need_a_wallet_grant() {
    let dir = vault();
    let chain = super::any_root();
    let persona = chain.persona_id();
    castellan::custody::wallet::ensure_wallet_state(&wallet(&dir), chain, "fixture").unwrap();
    let epochs = |persona: PersonaId, device_bound| Operation::EpochKeys {
        persona: persona.as_uuid().to_string(),
        device_label: Some("this device".into()),
        keys: vec![EpochKeyRequest { context: "mere.test.epoch.v1".into(), device_bound, public_only: false }],
    };
    let mut bare = Harness::new(config(&dir, "deny", base(json!([]))));
    let session = bare.open(djinn());
    bare.unlock(session);
    assert_eq!(code(&bare.outcome(session, epochs(persona, false))), "operation-denied");
    drop(bare);

    let mut h = Harness::new(config(&dir, "deny", base(json!([{"operation": "wallet", "consent": "none"}]))));
    let session = h.open(djinn());
    assert_eq!(code(&h.outcome(session, epochs(persona, false))), "locked");
    h.unlock(session);
    let epoch = castellan::custody::wallet::load_current_private_epoch(&wallet(&dir), persona).unwrap().unwrap().epoch_secret;
    let Answer::EpochKeys { keys } = answer(h.outcome(session, epochs(persona, false))) else { panic!() };
    assert_eq!(keys[0].key.expose(), blake3::derive_key("mere.test.epoch.v1", &epoch));
    let Answer::EpochKeys { keys } = answer(h.outcome(session, epochs(persona, true))) else { panic!() };
    let device = castellan::custody::wallet::load_local_device_identity(&wallet(&dir)).unwrap().unwrap();
    let mut material = epoch.to_vec();
    material.extend_from_slice(&Ed25519Keypair::from_seed(device.device_seed).public_key().to_bytes());
    assert_eq!(keys[0].key.expose(), blake3::derive_key("mere.test.epoch.v1", &material), "bound to this device's public root");
    assert_eq!(code(&h.outcome(session, epochs(PersonaId::new(), false))), "no-persona");
}

#[test]
fn retained_payloads_seal_and_unseal_only_for_the_open_profile() {
    let dir = vault();
    let chain = super::any_root();
    let persona = chain.persona_id();
    castellan::custody::wallet::ensure_wallet_state(&wallet(&dir), chain, "fixture").unwrap();
    let mut h = Harness::new(config(&dir, "deny", base(json!([{"operation": "payload", "consent": "none"}]))));
    let session = h.open(djinn());
    h.unlock(session);
    let master = direct(dir.path(), "work").master_public_key().to_bytes();
    let clear = b"retained clip".to_vec();
    let hash = serde_json::to_value(eidetic::Hash::of(&clear)).unwrap().as_str().unwrap().to_string();
    let payload = |profile: &str, master: [u8; 32], operation| Operation::Payload {
        profile: profile.into(),
        persona: persona.as_uuid().to_string(),
        master: Bytes(master.to_vec()),
        scope: Bytes(b"scope".to_vec()),
        content_hash: hash.clone(),
        operation,
    };
    let Answer::Payload { bytes, marker: Some(marker) } = answer(h.outcome(session, payload("work", master, PayloadOperation::Seal { bytes: Bytes(clear.clone()) }))) else { panic!() };
    assert_ne!(bytes.0, clear);
    let unseal = || PayloadOperation::Unseal { bytes: bytes.clone(), marker: marker.clone() };
    let Answer::Payload { bytes: opened, marker: None } = answer(h.outcome(session, payload("work", master, unseal()))) else { panic!() };
    assert_eq!(opened.0, clear);
    assert_eq!(code(&h.outcome(session, payload("home", master, unseal()))), "profile-changed");
    assert_eq!(code(&h.outcome(session, payload("work", [7; 32], unseal()))), "profile-changed");
}

#[test]
fn passphrase_change_needs_the_manage_grant() {
    let dir = vault();
    let mut bare = Harness::new(config(&dir, "deny", base(json!([]))));
    let session = bare.open(djinn());
    bare.unlock(session);
    let change = |old: &str, new: &str| Operation::ChangePassphrase { old: Secret::copy_from(old.as_bytes()), new: Secret::copy_from(new.as_bytes()) };
    assert_eq!(code(&bare.outcome(session, change(PASSPHRASE, "a new passphrase"))), "operation-denied");
    drop(bare);

    let mut h = Harness::new(config(&dir, "deny", base(json!([{"operation": "manage", "consent": "none"}, {"operation": "snapshot"}]))));
    let session = h.open(djinn());
    h.unlock(session);
    assert!(code(&h.outcome(session, change("not it", "a new passphrase"))).starts_with("passphrase-change-refused"));
    assert!(matches!(answer(h.outcome(session, change(PASSPHRASE, "a new passphrase"))), Answer::Done {}));
    assert!(bootstrap::open_storage(&dir.path().join("vault"), Unlock::passphrase("a new passphrase")).is_ok());
    assert!(bootstrap::open_storage(&dir.path().join("vault"), Unlock::passphrase(PASSPHRASE)).is_err());

}

#[test]
fn the_door_keys_sign_here_through_a_lock_and_are_never_released() {
    let dir = vault();
    let work = direct(dir.path(), "work");
    let door = crate::policy::door_salts(&work.master_public_key().to_bytes());
    // Even a grant naming them releases no door key.
    let releasing = base(json!([{"operation": "release", "profile": "any", "salts": [{"named": "djinn-door"}], "consent": "none"}]));
    let mut r = Harness::new(config(&dir, "deny", releasing));
    let session = r.open(djinn());
    r.unlock(session);
    let derive = Operation::Derive { source: Source::Persona, profile: None, salts: door.iter().cloned().map(Bytes).collect() };
    assert_eq!(code(&r.outcome(session, derive)), "door-key-never-released");
    drop(r);

    // Per-generation, with no consent mechanism: the unlock's consent alone.
    let grants = base(json!([
        {"operation": "sign", "profile": "current", "purpose": {"purpose": "derived", "salts": [{"named": "djinn-door"}]}, "consent": "per-generation"}
    ]));
    let mut h = Harness::new(config(&dir, "deny", grants));
    let session = h.open(djinn());
    h.unlock(session);
    let sign = |profile: Option<&str>, salt: &[u8], message: &[u8]| Operation::SignDerived {
        source: Source::Persona,
        profile: profile.map(str::to_string),
        salt: Bytes(salt.to_vec()),
        message: Bytes(message.to_vec()),
    };
    let signed_by = |h: &mut Harness, salt: &[u8]| {
        let Answer::Signature { public_key, signature, .. } = answer(h.outcome(session, sign(None, salt, b"hello"))) else { panic!() };
        (public_key, signature)
    };
    for salt in &door {
        let key = work.derive_keypair(salt).unwrap();
        assert_eq!(signed_by(&mut h, salt), (key.public_key().to_bytes(), key.sign(b"hello").to_bytes()));
    }
    // Locked, the custodian still signs with them and nothing else (D107).
    assert!(matches!(answer(h.outcome(session, Operation::Lock {})), Answer::Lock { .. }));
    for salt in &door {
        let key = work.derive_keypair(salt).unwrap();
        assert_eq!(signed_by(&mut h, salt), (key.public_key().to_bytes(), key.sign(b"hello").to_bytes()), "locked");
    }
    let guest = insigne::delegation::delegation_signing_salt(&insigne::delegation::CapabilityScope {
        domain: "mere.graphshell".into(),
        resource: b"guest-room".to_vec(),
        path_prefix: "/".into(),
        actions: Default::default(),
    });
    assert_eq!(code(&h.outcome(session, sign(None, &guest, b"hello"))), "locked");
    h.unlock(session);
    assert_eq!(code(&h.outcome(session, sign(None, &guest, b"hello"))), "operation-or-scope", "a guest scope key is not a door key");
    let home = crate::policy::door_salts(&direct(dir.path(), "home").master_public_key().to_bytes());
    assert_eq!(code(&h.outcome(session, sign(Some("home"), &home[0], b"hello"))), "operation-or-scope", "only the open profile's doors");
}

#[test]
fn the_installed_grants_parse_on_every_platform_and_cover_djinns_own_keys() {
    for (consent, sign) in [("per-generation", "per-operation"), ("none", "none")] {
        let grants = crate::policy::djinn_grants(consent, sign);
        let dir = vault();
        let mut h = Harness::new(config(&dir, "deny", grants));
        let session = h.open(djinn());
        h.unlock(session);
        if consent != "none" {
            continue;
        }
        let master = direct(dir.path(), "work").master_public_key().to_bytes();
        let graph = [0x6e; 32];
        let mut writer = b"graphshell.personal-graph.writer.v1/".to_vec();
        writer.extend_from_slice(&graph);
        let mut prekey = b"stickleback/group-prekey-identity/v1".to_vec();
        prekey.extend_from_slice(&graph);
        let mut group = b"graphshell.personal-graph.group-session/v1/".to_vec();
        group.extend_from_slice(&graph);
        // Data keys are released as secrets (persona document D93).
        let secrets: Vec<Vec<u8>> = vec![
            b"mere.djinn/inference/data/v1".to_vec(),
            group,
            b"woodshed.practice-session.seal.v1".to_vec(),
            b"turnstone.place.secrets.v1/moot".to_vec(),
            b"personae/gemini-client-identity/v1/capsule".to_vec(),
        ];
        let derive = Operation::Derive { source: Source::Persona, profile: None, salts: secrets.into_iter().map(Bytes).collect() };
        assert!(matches!(answer(h.outcome(session, derive)), Answer::Secrets { secrets, .. } if secrets.len() == 5));
        // Authors, carriers and agreement keys are never released (D92):
        // the writers sign here, and the old persona-wide carriers and the
        // Noise agreement key are not granted at all.
        let door = crate::policy::door_salts(&master).to_vec();
        let never: Vec<Vec<u8>> = [door, vec![writer.clone(), prekey.clone(),
            b"mere.gemot.objects.v1/place".to_vec(), b"mesh-author".to_vec(),
            b"isocosm/table/v1".to_vec(), b"graphshell/endpoint-session/coop/v1".to_vec(),
            b"turnstone.commons.noise.v1/place".to_vec()]].concat();
        for salt in never {
            let derive = Operation::Derive { source: Source::Persona, profile: None, salts: vec![Bytes(salt.clone())] };
            assert_eq!(code(&h.outcome(session, derive)), "operation-or-scope", "{}", String::from_utf8_lossy(&salt));
        }
        for salt in [writer, prekey, b"mere.gemot.objects.v1/place".to_vec()] {
            let sign = Operation::SignDerived { source: Source::Persona, profile: None, salt: Bytes(salt), message: Bytes(b"m".to_vec()) };
            assert!(matches!(answer(h.outcome(session, sign)), Answer::Signature { .. }));
        }
        let domain_salt = [b"mere/domain-writer/v1/".as_slice(), &[42; 64]].concat();
        let for_domain = |salt: &[u8]| Operation::Derive {
            source: Source::Persona, profile: None, salts: vec![Bytes(salt.to_vec())],
        };
        assert_eq!(code(&h.outcome(session, for_domain(&domain_salt))), "operation-or-scope");
        let attest = Operation::Attest { source: Source::Persona, profile: None, salt: Bytes(domain_salt.clone()) };
        assert!(matches!(answer(h.outcome(session, attest)), Answer::Attestation { .. }));
        let sign = Operation::SignDerived { source: Source::Persona, profile: None, salt: Bytes(domain_salt),
            message: Bytes(b"signed domain header".to_vec()) };
        assert!(matches!(answer(h.outcome(session, sign)), Answer::Signature { .. }));
        let lease = Operation::SignDerived { source: Source::Persona, profile: None,
            salt: Bytes(b"mere.graphshell/carriage-lease-key/v1".to_vec()), message: Bytes(b"lease".to_vec()) };
        assert!(matches!(answer(h.outcome(session, lease)), Answer::Signature { .. }), "the carriage lease key signs");
        let guest = insigne::delegation::delegation_signing_salt(&insigne::delegation::CapabilityScope {
            domain: "mere.graphshell".into(),
            resource: b"guest-room".to_vec(),
            path_prefix: "/".into(),
            actions: Default::default(),
        });
        let derive = Operation::Derive { source: Source::Persona, profile: None, salts: vec![Bytes(guest)] };
        assert_eq!(code(&h.outcome(session, derive)), "operation-or-scope", "guest delegations stay sign-only");
    }
}

#[test]
fn generation_advances_on_profile_roundtrip() {
    let dir = vault();
    let mut h = Harness::new(config(&dir, "deny", base(json!([{"operation": "manage", "consent": "none"}]))));
    let session = h.open(djinn());
    h.unlock(session);
    let initial = h.core.generation();
    let switched = intent(dramatis::intents::PROFILE_SWITCH_INTENT, json!({"profile": "home"}));
    let (id, effects) = h.request(session, switched);
    assert!(matches!(answer(super::outcome_for(&effects, session, id).unwrap()), Answer::Done {}));
    let home = h.core.generation();
    assert!(home > initial, "profile change must invalidate the old authority generation");
    assert!(effects.messages.iter().any(|(_, message)| matches!(message, custody_wire::ServerMessage::Fact(fact) if fact.cause == custody_wire::FactCause::ProfileChanged && fact.generation == home && !fact.locked)));
    let switched = intent(dramatis::intents::PROFILE_SWITCH_INTENT, json!({"profile": "work"}));
    assert!(matches!(answer(h.outcome(session, switched)), Answer::Done {}));
    assert!(h.core.generation() > home, "returning to the original profile must not revive the old authority");
}

#[test]
fn profile_change_invalidates_pending_consent_without_invalidating_unrelated_intents() {
    let dir = vault();
    let grants = base(json!([
        {"operation": "manage", "consent": "none"},
        {"operation": "release", "profile": "current", "salts": [{"exact": "mesh-author"}], "consent": "per-operation"}
    ]));
    let mut h = Harness::new(config(&dir, "prompt", grants));
    let session = h.open(djinn());
    h.unlock(session);
    let generation = h.core.generation();
    let created = intent(dramatis::intents::PROFILE_CREATE_INTENT, json!({"id": "studio", "display_name": "Studio"}));
    assert!(matches!(answer(h.outcome(session, created)), Answer::Done {}));
    assert_eq!(h.core.generation(), generation);
    let (pending_id, effects) = h.request(session, super::release(&["mesh-author"]));
    let petition = prompt_in(&effects).unwrap();
    let switched = intent(dramatis::intents::PROFILE_SWITCH_INTENT, json!({"profile": "home"}));
    let (_, effects) = h.request(session, switched);
    assert_eq!(code(&super::outcome_for(&effects, session, pending_id).unwrap()), "invalidated");
    assert!(h.core.decide(Decider::Mechanism, pending_id, &petition.digest, petition.generation, true, h.now).0.is_err());
}
