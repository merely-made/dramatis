// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A device's keys (persona document D3, D4, D6): made from one data root's
//! own device seed, different on every root, stable across restarts,
//! refused while locked and admitted only for the labels a grant names.

use std::path::Path;

use custody_wire::Operation;
use custody_wire::contract::{Answer, Outcome};
use custody_wire::secret::Bytes;
use personae::carry::{DeviceId, LocalDeviceIdentity};
use personae::{
    CarrierKeypair, DeviceAuthor, DeviceKeypair, Ed25519PublicKey, Ed25519Signature, KeyTier,
    PersonaId,
};
use serde_json::json;

use super::h2_tests::{answer, base, config, vault, wallet};
use super::{Harness, code, djinn};
use crate::wallet::{device_agreement, device_author, device_carrier_key};

const DEVICE: Option<&str> = Some("this device");

/// A data root holding `persona`'s wallet.
fn root_with(persona: personae::carry::PersonaChainRoot) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    castellan::custody::os_kek::install_memory_os_kek(dir.path());
    castellan::custody::wallet::ensure_wallet_state(dir.path(), persona, "fixture").unwrap();
    dir
}

fn keys(root: &Path, persona: PersonaId, label: &[u8]) -> ([u8; 32], [u8; 32]) {
    let carrier = device_carrier_key(root, persona, DEVICE, label).unwrap();
    let author = device_author(root, persona, DEVICE, label).unwrap();
    (
        carrier.public_key().to_bytes(),
        author.public_key().to_bytes(),
    )
}

#[test]
fn two_roots_holding_one_persona_make_different_device_keys() {
    let chain = super::any_root();
    let persona = chain.persona_id();
    let (a, b) = (root_with(chain), root_with(chain));
    let (carrier_a, author_a) = keys(a.path(), persona, b"mesh");
    let (carrier_b, author_b) = keys(b.path(), persona, b"mesh");
    assert_ne!(carrier_a, carrier_b);
    assert_ne!(author_a, author_b);
    assert_ne!(carrier_a, author_a, "carrier and author are separate keys");
}

#[test]
fn a_root_given_the_other_roots_public_device_key_cannot_make_its_keys() {
    let chain = super::any_root();
    let persona = chain.persona_id();
    let (a, b) = (root_with(chain), root_with(chain));
    let (carrier_b, author_b) = keys(b.path(), persona, b"mesh");
    let mine = keys(a.path(), persona, b"mesh");
    let own_a = castellan::custody::wallet::load_local_device_identity(a.path())
        .unwrap()
        .unwrap();
    let device_b = castellan::custody::wallet::load_local_device_identity(b.path())
        .unwrap()
        .unwrap();
    // The derivation's only device input is a seed; B's public key is all A
    // can learn of B, and as that input it yields neither of B's keys.
    let impostor = LocalDeviceIdentity::new(
        own_a.device_id,
        device_b.public_key().0,
        own_a.label.clone(),
    );
    let guess_carrier = DeviceKeypair::carrier(&impostor, persona, b"mesh")
        .unwrap()
        .public_key()
        .to_bytes();
    let guess_author = DeviceAuthor::new(&impostor, persona, b"mesh")
        .unwrap()
        .public_key()
        .to_bytes();
    assert_ne!(guess_carrier, carrier_b);
    assert_ne!(guess_author, author_b);
    // Nor does A's own seed, with B's public key beside it.
    assert_ne!(mine, (carrier_b, author_b));
    // B's keys are exactly B's own seed, persona and label.
    let own_b = LocalDeviceIdentity::new(DeviceId::new(), device_b.device_seed, String::new());
    assert_eq!(
        DeviceKeypair::carrier(&own_b, persona, b"mesh")
            .unwrap()
            .public_key()
            .to_bytes(),
        carrier_b
    );
}

#[test]
fn the_carrier_key_is_a_carrier_of_the_device_tier() {
    fn tier(key: &impl CarrierKeypair) -> KeyTier {
        key.tier()
    }
    let chain = super::any_root();
    let persona = chain.persona_id();
    let root = root_with(chain);
    let key = device_carrier_key(root.path(), persona, DEVICE, b"mesh").unwrap();
    assert_eq!(tier(&key), KeyTier::Device);
}

#[test]
fn device_keys_need_a_label_a_wallet_persona_and_a_device_identity() {
    let chain = super::any_root();
    let persona = chain.persona_id();
    let root = root_with(chain);
    let refusal = |result: Result<DeviceKeypair, crate::Refusal>| result.err().unwrap().0;
    assert_eq!(
        refusal(device_carrier_key(root.path(), persona, None, b"mesh")),
        "no-device-identity"
    );
    assert_eq!(
        refusal(device_carrier_key(root.path(), persona, DEVICE, b"")),
        "operation-or-scope"
    );
    assert_eq!(
        refusal(device_carrier_key(
            root.path(),
            PersonaId::new(),
            DEVICE,
            b"mesh"
        )),
        "no-persona"
    );
    assert!(
        device_carrier_key(root.path(), persona, None, b"mesh").is_err(),
        "nothing minted by a refusal"
    );
    assert!(device_carrier_key(root.path(), persona, DEVICE, b"mesh").is_ok());
    assert!(
        device_carrier_key(root.path(), persona, None, b"mesh").is_ok(),
        "minted once, then found"
    );
}

fn granted(dir: &tempfile::TempDir) -> crate::policy::Config {
    let device = json!({"operation": "sign", "profile": "current", "purpose": {"purpose": "device", "labels": [{"exact": "mesh"}]}, "consent": "none"});
    config(dir, "deny", base(json!([device])))
}

fn carrier(persona: PersonaId, label: &[u8]) -> Operation {
    Operation::DeviceCarrierKey {
        persona: persona.as_uuid().to_string(),
        device_label: DEVICE.map(Into::into),
        label: Bytes(label.to_vec()),
    }
}

fn agreement(persona: PersonaId, label: &[u8]) -> Operation {
    Operation::DeviceAgreementKey {
        persona: persona.as_uuid().to_string(),
        device_label: DEVICE.map(Into::into),
        label: Bytes(label.to_vec()),
    }
}

fn author_key(persona: PersonaId, label: &[u8]) -> Operation {
    Operation::DeviceAuthorKey {
        persona: persona.as_uuid().to_string(),
        device_label: DEVICE.map(Into::into),
        label: Bytes(label.to_vec()),
    }
}

fn author_sign(persona: PersonaId, label: &[u8], message: &[u8]) -> Operation {
    Operation::DeviceAuthorSign {
        persona: persona.as_uuid().to_string(),
        device_label: DEVICE.map(Into::into),
        label: Bytes(label.to_vec()),
        message: Bytes(message.to_vec()),
    }
}

/// An unlocked custodian over a vault whose data root holds `persona`.
fn custodian(dir: &tempfile::TempDir, persona: personae::carry::PersonaChainRoot) -> (Harness, crate::core::SessionId) {
    castellan::custody::wallet::ensure_wallet_state(&wallet(dir), persona, "fixture").unwrap();
    let mut h = Harness::new(granted(dir));
    let session = h.open(djinn());
    h.unlock(session);
    (h, session)
}

#[test]
fn the_author_signature_verifies_under_the_author_public_key() {
    let (dir, chain) = (vault(), super::any_root());
    let persona = chain.persona_id();
    let (mut h, session) = custodian(&dir, chain);
    let Answer::PublicKey { key } = answer(h.outcome(session, author_key(persona, b"mesh"))) else {
        panic!()
    };
    let Answer::Signature {
        public_key,
        signature,
        attestation,
    } = answer(h.outcome(session, author_sign(persona, b"mesh", b"op")))
    else {
        panic!()
    };
    assert_eq!(public_key, key);
    assert!(attestation.is_none());
    assert!(
        Ed25519PublicKey::from_bytes(&key)
            .unwrap()
            .verify(b"op", &Ed25519Signature::from_bytes(&signature))
    );
    let author = device_author(&wallet(&dir), persona, None, b"mesh").unwrap();
    assert_eq!(
        author.public_key().to_bytes(),
        key,
        "the wire answers the wallet's own derivation"
    );
}

#[test]
fn the_carrier_key_crosses_as_its_seed_and_public_key() {
    let (dir, chain) = (vault(), super::any_root());
    let persona = chain.persona_id();
    let (mut h, session) = custodian(&dir, chain);
    let Answer::Seed { public_key, seed } = answer(h.outcome(session, carrier(persona, b"mesh")))
    else {
        panic!()
    };
    let expected = device_carrier_key(&wallet(&dir), persona, None, b"mesh").unwrap();
    assert_eq!(public_key, expected.public_key().to_bytes());
    assert_eq!(seed.expose(), expected.to_seed());
}

#[test]
fn the_agreement_key_crosses_as_its_secret_and_x25519_public_key() {
    let (dir, chain) = (vault(), super::any_root());
    let persona = chain.persona_id();
    let (mut h, session) = custodian(&dir, chain);
    let Answer::Seed { public_key, seed } = answer(h.outcome(session, agreement(persona, b"mesh")))
    else {
        panic!()
    };
    let expected = device_agreement(&wallet(&dir), persona, None, b"mesh").unwrap();
    assert_eq!(public_key, expected.public_key());
    assert_eq!(seed.expose(), &*expected.secret());
    let secret = <[u8; 32]>::try_from(seed.expose()).unwrap();
    assert_eq!(
        personae::DeviceAgreement::from_secret(secret).public_key(),
        public_key,
        "the secret makes the public half"
    );
    let carrier = device_carrier_key(&wallet(&dir), persona, None, b"mesh").unwrap();
    assert_ne!(public_key, carrier.public_key().to_bytes());
    // A label the grant does not name is refused.
    let other = h.outcome(session, agreement(persona, b"other"));
    assert_eq!(code(&other), "operation-or-scope");
}

#[test]
fn two_roots_holding_one_persona_make_different_agreement_keys() {
    let chain = super::any_root();
    let persona = chain.persona_id();
    let (a, b) = (root_with(chain), root_with(chain));
    let key = |root: &Path| device_agreement(root, persona, DEVICE, b"mesh").unwrap();
    assert_ne!(key(a.path()).public_key(), key(b.path()).public_key());
}

#[test]
fn a_locked_custodian_refuses_every_device_key() {
    let (dir, chain) = (vault(), super::any_root());
    let persona = chain.persona_id();
    castellan::custody::wallet::ensure_wallet_state(&wallet(&dir), chain, "fixture").unwrap();
    let mut h = Harness::new(granted(&dir));
    let session = h.open(djinn());
    for operation in [
        carrier(persona, b"mesh"),
        agreement(persona, b"mesh"),
        author_key(persona, b"mesh"),
        author_sign(persona, b"mesh", b"op"),
    ] {
        assert_eq!(code(&h.outcome(session, operation)), "locked");
    }
}

#[test]
fn device_keys_are_stable_across_restarts() {
    let (dir, chain) = (vault(), super::any_root());
    let persona = chain.persona_id();
    let ask = |h: &mut Harness, session| {
        let Answer::Seed { public_key, .. } = answer(h.outcome(session, carrier(persona, b"mesh")))
        else {
            panic!()
        };
        let Answer::PublicKey { key } = answer(h.outcome(session, author_key(persona, b"mesh")))
        else {
            panic!()
        };
        (public_key, key)
    };
    let (mut h, session) = custodian(&dir, chain);
    let first = ask(&mut h, session);
    drop(h);
    let (mut h, session) = custodian(&dir, chain);
    assert_eq!(ask(&mut h, session), first);
}

fn refused_for_another_label(operation: impl Fn(PersonaId, &[u8]) -> Operation) {
    let (dir, chain) = (vault(), super::any_root());
    let persona = chain.persona_id();
    let (mut h, session) = custodian(&dir, chain);
    assert!(matches!(
        h.outcome(session, operation(persona, b"mesh")),
        Outcome::Success { .. }
    ));
    assert_eq!(
        code(&h.outcome(session, operation(persona, b"other"))),
        "operation-or-scope"
    );
    assert_eq!(
        code(&h.outcome(session, operation(persona, b"mesh2"))),
        "operation-or-scope",
        "an exact rule is exact"
    );
}

#[test]
fn a_carrier_key_is_refused_for_a_label_the_grant_does_not_name() {
    refused_for_another_label(carrier);
}

#[test]
fn an_author_public_key_is_refused_for_a_label_the_grant_does_not_name() {
    refused_for_another_label(author_key);
}

#[test]
fn an_author_signature_is_refused_for_a_label_the_grant_does_not_name() {
    refused_for_another_label(|persona, label| author_sign(persona, label, b"op"));
}

#[test]
fn device_keys_need_a_device_grant_and_cap_the_signed_bytes() {
    let (dir, chain) = (vault(), super::any_root());
    let persona = chain.persona_id();
    castellan::custody::wallet::ensure_wallet_state(&wallet(&dir), chain, "fixture").unwrap();
    let derived = json!({"operation": "sign", "profile": "current", "purpose": {"purpose": "derived", "salts": [{"exact": "mesh"}]}, "consent": "none"});
    let mut h = Harness::new(config(
        &dir,
        "deny",
        base(json!([{"operation": "wallet", "consent": "none"}, derived])),
    ));
    let session = h.open(djinn());
    h.unlock(session);
    assert_eq!(
        code(&h.outcome(session, carrier(persona, b"mesh"))),
        "operation-or-scope",
        "neither a wallet nor a derived grant admits a device key"
    );
    drop(h);
    let (mut h, session) = custodian(&dir, chain);
    let large = vec![0; crate::core::MAX_SIGNED_BYTES + 1];
    assert_eq!(
        code(&h.outcome(session, author_sign(persona, b"mesh", &large))),
        "message-too-large"
    );
}
