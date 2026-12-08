// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolling a second machine through custody (persona document plan, E5;
//! D40, D41, D43): two custodians on temporary roots, the test carrying
//! each message's bytes between them.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use castellan::custody::bootstrap::{self, Unlock};
use castellan::custody::wallet::load_local_device_identity;
use castellan::custody::{IdentityStorage as _, Profile};
use custody_wire::contract::{Answer, DeviceEntry, EpochKeyRequest, Outcome, Source};
use custody_wire::secret::Bytes;
use custody_wire::{Operation, PairingStep};
use insigne::document::Role;
use insigne::document::device::DeviceDocument;
use insigne::document::persona::PersonaDocument;
use personae::{Ed25519Keypair, PersonaId, ProfileId};
use serde_json::json;
use sporran::{PairingMessage as _, RemoteAuthPairingBundle, RemoteAuthPairingReveal};

use super::h2_tests::{WORK, answer, base, config, vault, wallet};
use super::{Harness, PASSPHRASE, code, djinn, outcome_for, prompt_in};
use crate::core::{Decider, SessionId};

const MINUTES: u64 = 60 * 1000;

/// A second machine: its own vault, whose `work` is another persona.
pub(super) fn second_machine() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let opened =
        bootstrap::open_storage(&dir.path().join("vault"), Unlock::passphrase(PASSPHRASE)).unwrap();
    let own = Ed25519Keypair::from_seed([0x41; 32]);
    opened
        .storage
        .save_profile(&Profile::new(ProfileId("work".into()), "work", own))
        .unwrap();
    std::fs::create_dir(dir.path().join("data")).unwrap();
    castellan::custody::os_kek::install_memory_os_kek(&wallet(&dir));
    dir
}

fn grants() -> serde_json::Value {
    base(json!([
        {"operation": "wallet", "consent": "none"},
        {"operation": "manage", "consent": "none"},
        {"operation": "snapshot"},
        {"operation": "release", "profile": "any", "salts": [{"prefix": "app/"}], "consent": "none"},
        {"operation": "sign", "profile": "current", "consent": "none",
            "purpose": {"purpose": "device", "labels": [{"exact": "mesh"}]}}
    ]))
}

/// An unlocked custodian whose consent mechanism prompts, its machine's
/// device identity minted as an app's first device key mints it.
pub(super) fn custodian(dir: &tempfile::TempDir) -> (Harness, SessionId) {
    let mut h = Harness::new(config(dir, "prompt", grants()));
    let session = h.open(djinn());
    h.unlock(session);
    let own = h.core.status().master_public_key.unwrap();
    let key = Operation::DeviceCarrierKey {
        persona: PersonaId::for_master(&own).as_uuid().to_string(),
        device_label: Some("this machine".into()),
        label: Bytes(b"mesh".to_vec()),
    };
    assert!(matches!(
        answer(h.outcome(session, key)),
        Answer::Seed { .. }
    ));
    (h, session)
}

fn open_for(pair_ms: u64, scopes: &[&str]) -> PairingStep {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = u64::try_from(now.as_millis()).unwrap();
    PairingStep::Open {
        pair_by_ms: now + pair_ms,
        expires_at_ms: now + 7 * 24 * 60 * MINUTES,
        scopes: scopes.iter().map(ToString::to_string).collect(),
        attenuations: Vec::new(),
    }
}

fn open() -> PairingStep {
    open_for(10 * MINUTES, &["identity.act", "private.read"])
}

pub(super) fn step(h: &mut Harness, session: SessionId, step: PairingStep) -> Outcome {
    h.outcome(session, Operation::Pairing { step })
}

/// A step's message and code.
fn made(outcome: Outcome) -> (Option<Vec<u8>>, Option<String>) {
    match answer(outcome) {
        Answer::Pairing { message, code } => (message.map(|bytes| bytes.0), code),
        other => panic!("not a pairing answer: {other:?}"),
    }
}

pub(super) fn message(outcome: Outcome) -> Vec<u8> {
    made(outcome).0.expect("a message to carry")
}

fn answering(ticket: Vec<u8>) -> PairingStep {
    PairingStep::Answer {
        ticket: Bytes(ticket),
        device_label: Some("second machine".into()),
        exposed: false,
    }
}

fn accept(response: Vec<u8>) -> PairingStep {
    PairingStep::Accept {
        response: Bytes(response),
    }
}

fn reveal(reveal: Vec<u8>) -> PairingStep {
    PairingStep::Reveal {
        reveal: Bytes(reveal),
    }
}

pub(super) fn install(bundle: Vec<u8>, profile: &str) -> PairingStep {
    PairingStep::Install {
        bundle: Bytes(bundle),
        profile: profile.into(),
        display_name: "Studio".into(),
    }
}

/// Ask to confirm `shown`: the custodian's own prompt, which names the code
/// (D43), and what it answers once its owner decides.
pub(super) fn confirm(h: &mut Harness, session: SessionId, shown: &str, approve: bool) -> Outcome {
    let confirm = PairingStep::Confirm { code: shown.into() };
    let (id, effects) = h.request(session, Operation::Pairing { step: confirm });
    assert!(
        outcome_for(&effects, session, id).is_none(),
        "confirming waits for the owner"
    );
    let petition = prompt_in(&effects).expect("the custodian asks its owner");
    assert_eq!(petition.operation, "pairing-confirm");
    assert_eq!(petition.namespace, format!("code {shown}"));
    let (recorded, effects) = h.core.decide(
        Decider::Mechanism,
        id,
        &petition.digest,
        petition.generation,
        approve,
        h.now,
    );
    recorded.unwrap();
    outcome_for(&effects, session, id).expect("the decided step answers")
}

/// Both machines up to the code, which each shows the same.
pub(super) fn compared(first: &mut Harness, a: SessionId, second: &mut Harness, b: SessionId) -> String {
    let ticket = message(step(first, a, open()));
    let response = message(step(second, b, answering(ticket)));
    let (revealed, shown) = made(step(first, a, accept(response)));
    let (nothing, seen) = made(step(second, b, reveal(revealed.expect("a reveal"))));
    assert_eq!(nothing, None);
    assert_eq!(shown, seen);
    shown.expect("a code to compare")
}

/// Every file under a root, with its bytes.
pub(super) fn files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut all: Vec<_> = entries
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => files(&path),
                false => vec![(path.clone(), std::fs::read(&path).unwrap())],
            }
        })
        .collect();
    all.sort();
    all
}

/// The files of `root` that are not as `before` had them.
pub(super) fn changed(root: &Path, before: &[(PathBuf, Vec<u8>)]) -> Vec<PathBuf> {
    let after = files(root);
    let differs = |from: &[(PathBuf, Vec<u8>)], to: &[(PathBuf, Vec<u8>)]| -> Vec<PathBuf> {
        let missing = |file: &&(PathBuf, Vec<u8>)| !to.contains(file);
        from.iter()
            .filter(missing)
            .map(|(path, _)| path.clone())
            .collect()
    };
    let mut all = differs(before, &after);
    all.extend(differs(&after, before));
    all.dedup();
    all
}

pub(super) type Held = (String, Vec<String>, String);

/// A persona's documents as a custodian answers them, and this machine's tag.
pub(super) fn held(h: &mut Harness, session: SessionId, persona: &str) -> Held {
    let documents = Operation::Documents {
        persona: Some(persona.into()),
    };
    match answer(h.outcome(session, documents)) {
        Answer::Documents {
            persona: Some(text),
            devices,
            tag: Some(tag),
        } => (text, devices, tag),
        other => panic!("documents missing: {other:?}"),
    }
}

pub(super) fn epoch_key(h: &mut Harness, session: SessionId, persona: &str) -> Vec<u8> {
    let keys = vec![EpochKeyRequest {
        context: "mere.test.epoch.v1".into(),
        device_bound: false,
        public_only: false,
    }];
    let epochs = Operation::EpochKeys {
        persona: persona.into(),
        device_label: None,
        keys,
    };
    match answer(h.outcome(session, epochs)) {
        Answer::EpochKeys { keys } => keys[0].key.expose().to_vec(),
        other => panic!("no epoch keys: {other:?}"),
    }
}

#[test]
fn two_custodians_enrol_a_second_machine_that_stands_for_the_persona_without_its_master() {
    let (first_dir, second_dir) = (vault(), second_machine());
    let (mut first, a) = custodian(&first_dir);
    let (mut second, b) = custodian(&second_dir);
    let master = Ed25519Keypair::from_seed(WORK).public_key().to_bytes();
    let persona = PersonaId::for_master(&master).as_uuid().to_string();

    let shown = compared(&mut first, a, &mut second, b);
    assert_eq!(shown.len(), 14, "{shown}");
    // One pairing at a time.
    assert_eq!(code(&step(&mut first, a, open())), "pairing-open");
    let bundle = message(confirm(&mut first, a, &shown, true));
    assert_eq!(made(confirm(&mut second, b, &shown, true)), (None, None));

    // A bundle changed on the way and a profile id already taken are each
    // refused with nothing written, and the pairing waits for the right ones.
    let before = files(&wallet(&second_dir));
    let mut altered = RemoteAuthPairingBundle::from_bytes(&bundle).unwrap();
    altered.body[0] ^= 1;
    let altered = altered.to_bytes().unwrap();
    assert_eq!(
        code(&step(&mut second, b, install(altered, "studio"))),
        "pairing-mac"
    );
    assert_eq!(
        code(&step(&mut second, b, install(bundle.clone(), "work"))),
        "profile-refused"
    );
    assert_eq!(
        changed(&wallet(&second_dir), &before),
        Vec::<PathBuf>::new()
    );
    assert_eq!(
        made(step(&mut second, b, install(bundle, "studio"))),
        (None, None)
    );
    assert!(
        !changed(&wallet(&second_dir), &before).is_empty(),
        "the control: an install writes"
    );

    // E3: the second machine holds the document the first signed, which
    // lists both, and its own device document under it.
    let (text, devices, tag) = held(&mut second, b, &persona);
    let (first_text, _, first_tag) = held(&mut first, a, &persona);
    assert_eq!(text, first_text);
    let listed = PersonaDocument::parse_signed(&text)
        .unwrap()
        .into_document();
    assert_eq!(listed.controller(), &master);
    assert_ne!(tag, first_tag);
    assert!(listed.device_key(&tag).is_some() && listed.device_key(&first_tag).is_some());
    let [own] = devices.as_slice() else {
        panic!("one device document, its own")
    };
    assert_eq!(
        DeviceDocument::parse_signed(&listed, own)
            .unwrap()
            .document()
            .tag(),
        tag
    );
    // The grant was issued to it, and the private epoch came across.
    let device = load_local_device_identity(&wallet(&second_dir))
        .unwrap()
        .unwrap();
    let roster = sporran::wallet_store::load_device_roster(&wallet(&first_dir))
        .unwrap()
        .unwrap();
    assert!(
        roster
            .devices
            .iter()
            .any(|record| record.device_id == device.device_id)
    );
    assert_eq!(
        epoch_key(&mut second, b, &persona),
        epoch_key(&mut first, a, &persona)
    );

    // E4: the profile stands there, not switched to, with no master (D41).
    assert_eq!(second.core.status().profile.as_deref(), Some("work"));
    let payload = dramatis::intents::encode_payload(&json!({"profile": "studio"})).unwrap();
    let switch = Operation::Intent {
        intent: dramatis::intents::PROFILE_SWITCH_INTENT.into(),
        payload: Bytes(payload),
    };
    assert!(matches!(answer(second.outcome(b, switch)), Answer::Done {}));
    let status = second.core.status();
    assert_eq!(status.profile.as_deref(), Some("studio"));
    assert_eq!(status.master_public_key, Some(master));
    let derive = Operation::Derive {
        source: Source::Persona,
        profile: None,
        salts: vec![Bytes(b"app/x".to_vec())],
    };
    assert_eq!(code(&second.outcome(b, derive)), "no-master");
    assert_eq!(code(&step(&mut second, b, open())), "no-master");

    // Its device keys answer, and its entries are signed under the document
    // the first machine signed: no persona document is signed here.
    let carrier = Operation::DeviceCarrierKey {
        persona: persona.clone(),
        device_label: None,
        label: Bytes(b"mesh".to_vec()),
    };
    let Answer::Seed { public_key, .. } = answer(second.outcome(b, carrier)) else {
        panic!("no carrier key")
    };
    let entry = DeviceEntry {
        label: "mesh".into(),
        author: false,
        carrier: true,
        agree: false,
        services: Vec::new(),
    };
    let publish = Operation::PublishDeviceEntries {
        persona: persona.clone(),
        device_label: None,
        entries: vec![entry],
    };
    let Answer::Documents {
        persona: after,
        devices,
        ..
    } = answer(second.outcome(b, publish))
    else {
        panic!("entries not published")
    };
    assert_eq!(after.as_deref(), Some(text.as_str()));
    let own = DeviceDocument::parse_signed(&listed, &devices[0])
        .unwrap()
        .into_document();
    assert_eq!(own.keys(Role::Carrier).get("mesh"), Some(&public_key));
    // A later unlock leaves the persona document as it came.
    assert!(matches!(
        second.outcome(b, Operation::Lock {}),
        Outcome::Success { .. }
    ));
    second.unlock(b);
    assert_eq!(second.core.status().profile.as_deref(), Some("studio"));
    assert_eq!(held(&mut second, b, &persona).0, text);
}

#[test]
fn a_pairing_is_refused_without_its_grant_out_of_turn_and_out_of_time() {
    let (first_dir, second_dir) = (vault(), second_machine());
    let mut bare = Harness::new(config(&first_dir, "prompt", base(json!([]))));
    let session = bare.open(djinn());
    bare.unlock(session);
    assert_eq!(code(&step(&mut bare, session, open())), "operation-denied");
    drop(bare);
    let mut first = Harness::new(config(&first_dir, "prompt", grants()));
    let a = first.open(djinn());
    assert_eq!(code(&step(&mut first, a, open())), "locked");
    first.unlock(a);
    let (mut second, b) = custodian(&second_dir);

    // What issuing would refuse is refused before a ticket exists.
    let egress = open_for(10 * MINUTES, &["transport.egress"]);
    assert_eq!(code(&step(&mut first, a, egress)), "operation-or-scope");
    assert_eq!(
        code(&step(&mut first, a, open_for(0, &["identity.act"]))),
        "pairing-expired"
    );
    // With no pairing every later step is out of turn, and asks nobody.
    let later = || {
        [
            accept(Vec::new()),
            reveal(Vec::new()),
            PairingStep::Confirm {
                code: "0000-0000-0000".into(),
            },
            install(Vec::new(), "studio"),
        ]
    };
    for early in later() {
        assert_eq!(code(&step(&mut first, a, early)), "pairing-step");
    }

    // A ticket for a persona whose master this vault holds is not answered.
    let own = message(step(&mut first, a, open()));
    assert_eq!(
        made(step(&mut first, a, PairingStep::Cancel {})),
        (None, None)
    );
    assert_eq!(
        code(&step(&mut first, a, answering(own.clone()))),
        "pairing-own-persona"
    );
    // The other machine's steps leave an open pairing as it is; a response
    // to another ticket spends it.
    let stale = message(step(&mut second, b, answering(own)));
    assert_eq!(
        made(step(&mut second, b, PairingStep::Cancel {})),
        (None, None)
    );
    let ticket = message(step(&mut first, a, open()));
    for other in later().into_iter().skip(1) {
        assert_eq!(code(&step(&mut first, a, other)), "pairing-step");
    }
    assert_eq!(
        code(&step(&mut first, a, accept(stale))),
        "pairing-wrong-ticket"
    );
    let response = message(step(&mut second, b, answering(ticket)));
    assert_eq!(code(&step(&mut first, a, accept(response))), "pairing-step");
    assert_eq!(
        made(step(&mut second, b, PairingStep::Cancel {})),
        (None, None)
    );

    // A reveal that is not the key the ticket committed to spends the
    // second machine's pairing: the true reveal is then out of turn.
    let ticket = message(step(&mut first, a, open()));
    let response = message(step(&mut second, b, answering(ticket)));
    let revealed = message(step(&mut first, a, accept(response)));
    let mut other = RemoteAuthPairingReveal::from_bytes(&revealed).unwrap();
    other.exchange_key[0] ^= 1;
    let other = other.to_bytes().unwrap();
    assert_eq!(
        code(&step(&mut second, b, reveal(other))),
        "pairing-commitment"
    );
    assert_eq!(
        code(&step(&mut second, b, reveal(revealed))),
        "pairing-step"
    );

    // Lock drops a pairing, and so does its deadline (D42).
    assert!(matches!(
        first.outcome(a, Operation::Lock {}),
        Outcome::Success { .. }
    ));
    first.unlock(a);
    assert_eq!(
        code(&step(
            &mut first,
            a,
            PairingStep::Confirm { code: "0".into() }
        )),
        "pairing-step"
    );
    made(step(&mut first, a, open_for(250, &["identity.act"])));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        code(&step(&mut first, a, accept(Vec::new()))),
        "pairing-expired"
    );
    made(step(&mut first, a, open()));
}

#[test]
fn a_code_nobody_holds_asks_nobody_and_a_pairing_dropped_before_confirming_writes_nothing() {
    let (first_dir, second_dir) = (vault(), second_machine());
    let (mut first, a) = custodian(&first_dir);
    let (mut second, b) = custodian(&second_dir);
    let before = (files(&wallet(&first_dir)), files(&wallet(&second_dir)));

    let shown = compared(&mut first, a, &mut second, b);
    let digit = if shown.starts_with('0') { "1" } else { "0" };
    let wrong = format!("{digit}{}", &shown[1..]);
    let ask = Operation::Pairing {
        step: PairingStep::Confirm { code: wrong },
    };
    let (id, effects) = first.request(a, ask);
    assert_eq!(code(&outcome_for(&effects, a, id).unwrap()), "pairing-code");
    assert!(prompt_in(&effects).is_none(), "the owner is not asked");
    // The owner says no: the pairing is still open. Cancelled on the other
    // machine, neither wallet holds anything it did not.
    assert_eq!(
        code(&confirm(&mut first, a, &shown, false)),
        "consent-denied"
    );
    assert_eq!(code(&step(&mut first, a, open())), "pairing-open");
    assert_eq!(
        made(step(&mut second, b, PairingStep::Cancel {})),
        (None, None)
    );
    let ask = || PairingStep::Confirm {
        code: shown.clone(),
    };
    assert_eq!(code(&step(&mut second, b, ask())), "pairing-step");
    for (dir, before) in [(&first_dir, &before.0), (&second_dir, &before.1)] {
        assert_eq!(changed(&wallet(dir), before), Vec::<PathBuf>::new());
    }

    // A profile switch drops the first machine's.
    let to = |profile: &str| Operation::Intent {
        intent: dramatis::intents::PROFILE_SWITCH_INTENT.into(),
        payload: Bytes(dramatis::intents::encode_payload(&json!({"profile": profile})).unwrap()),
    };
    for profile in ["home", "work"] {
        assert!(matches!(
            answer(first.outcome(a, to(profile))),
            Answer::Done {}
        ));
    }
    assert_eq!(code(&step(&mut first, a, ask())), "pairing-step");
}
