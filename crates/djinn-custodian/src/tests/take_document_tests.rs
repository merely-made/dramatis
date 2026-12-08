// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Taking a newer persona document on an enrolled machine (persona document
//! plan, P3c): the later one stands, a refused one writes nothing, and a
//! machine the newer one drops is told so.

use std::convert::Infallible;

use custody_wire::Operation;
use custody_wire::contract::{Answer, DeviceEntry, Outcome};
use custody_wire::secret::Bytes;
use insigne::document::device::DeviceDocument;
use insigne::document::persona::PersonaDocument;
use personae::{Ed25519Keypair, PersonaId};
use serde_json::json;

use super::h2_tests::{WORK, answer, base, config, vault, wallet};
use super::pairing_tests::{
    changed, compared, confirm, custodian, files, held, install, message, second_machine, step,
};
use super::{Harness, code, djinn};
use crate::core::SessionId;

const EARLIER: &str = "2000-01-01T00:00:00Z";
const LATER: &str = "2099-01-01T00:00:00Z";
const LATER_STILL: &str = "2099-01-02T00:00:00Z";
const LAST: &str = "2099-01-03T00:00:00Z";
const THIRD: &str = "cccccccccccccccc";

fn take(h: &mut Harness, session: SessionId, text: &str) -> Outcome {
    let document = text.into();
    h.outcome(session, Operation::TakePersonaDocument { document })
}

/// Whether a taken document was stored, and whether this machine is listed.
fn taken(outcome: Outcome) -> (bool, Option<bool>) {
    match answer(outcome) {
        Answer::DocumentTaken { stored, listed } => (stored, listed),
        other => panic!("not a taken document: {other:?}"),
    }
}

/// `listing`, signed by `master` at `created`.
fn signed(listing: &PersonaDocument, master: [u8; 32], created: &str) -> String {
    let master = Ed25519Keypair::from_seed(master);
    let sign = |hash: &[u8; 64]| Ok::<_, Infallible>(master.sign(hash).to_bytes());
    serde_json::Value::Object(listing.sign(created, sign).unwrap()).to_string()
}

/// The listing of `text` with `change` applied to its devices.
fn relisted(
    text: &str,
    keep: impl Fn(&str) -> bool,
    add: Option<(&str, [u8; 32])>,
) -> PersonaDocument {
    let held = PersonaDocument::parse_signed(text).unwrap().into_document();
    let mut listing = PersonaDocument::new(*held.controller());
    for (name, key) in held.purpose_keys() {
        listing = listing.with_purpose_key(name, *key).unwrap();
    }
    let kept = held.devices().iter().filter(|(tag, _)| keep(tag));
    for (tag, key) in kept.map(|(tag, key)| (tag.as_str(), *key)).chain(add) {
        listing = listing.with_device(tag, key).unwrap();
    }
    listing
}

#[test]
fn an_enrolled_machine_takes_a_newer_persona_document_and_is_told_when_dropped() {
    let (first_dir, second_dir) = (vault(), second_machine());
    let (mut first, a) = custodian(&first_dir);
    let (mut second, b) = custodian(&second_dir);
    let master = Ed25519Keypair::from_seed(WORK).public_key().to_bytes();
    let persona = PersonaId::for_master(&master).as_uuid().to_string();
    let shown = compared(&mut first, a, &mut second, b);
    let bundle = message(confirm(&mut first, a, &shown, true));
    confirm(&mut second, b, &shown, true);
    answer(step(&mut second, b, install(bundle, "studio")));
    let payload = dramatis::intents::encode_payload(&json!({"profile": "studio"})).unwrap();
    let switch = Operation::Intent {
        intent: dramatis::intents::PROFILE_SWITCH_INTENT.into(),
        payload: Bytes(payload),
    };
    assert!(matches!(answer(second.outcome(b, switch)), Answer::Done {}));
    let (paired, devices, tag) = held(&mut second, b, &persona);
    let root = wallet(&second_dir);

    // Refused, each with nothing written: a changed document and one for
    // a persona whose document is not held.
    let before = files(&root);
    let with_third = relisted(&paired, |_| true, Some((THIRD, [7; 32])));
    let newer = signed(&with_third, WORK, LATER);
    let altered = newer.replace(THIRD, "dddddddddddddddd");
    assert_eq!(code(&take(&mut second, b, &altered)), "document-invalid");
    let stranger = PersonaDocument::new(
        Ed25519Keypair::from_seed([0x56; 32])
            .public_key()
            .to_bytes(),
    );
    let unknown = signed(&stranger, [0x56; 32], LATER);
    assert_eq!(code(&take(&mut second, b, &unknown)), "persona-not-held");
    // An earlier one is left out.
    let earlier = signed(&with_third, WORK, EARLIER);
    assert_eq!(taken(take(&mut second, b, &earlier)), (false, Some(true)));
    assert_eq!(changed(&root, &before), Vec::<std::path::PathBuf>::new());

    // The newer one stands (the control: it writes), and this machine's
    // device document still verifies under it.
    assert_eq!(taken(take(&mut second, b, &newer)), (true, Some(true)));
    assert_eq!(changed(&root, &before).len(), 1);
    let (standing, _, _) = held(&mut second, b, &persona);
    assert_eq!(standing, newer);
    let listed = PersonaDocument::parse_signed(&standing)
        .unwrap()
        .into_document();
    assert!(listed.device_key(THIRD).is_some());
    let own = devices
        .iter()
        .find_map(|text| DeviceDocument::parse_signed(&listed, text).ok());
    assert_eq!(own.expect("its device document").document().tag(), tag);
    // Taken again, it is the one held.
    assert_eq!(taken(take(&mut second, b, &newer)), (false, Some(true)));
    assert_eq!(taken(take(&mut second, b, &paired)), (false, Some(true)));

    // A later one without this machine stands too, and says so; this
    // machine then signs no device document under it.
    let without = relisted(&newer, |listed| listed != tag, None);
    let dropped = signed(&without, WORK, LATER_STILL);
    assert_eq!(taken(take(&mut second, b, &dropped)), (true, Some(false)));
    let entries = Operation::PublishDeviceEntries {
        persona: persona.clone(),
        device_label: None,
        entries: vec![DeviceEntry {
            label: "mesh".into(),
            author: true,
            carrier: true,
            agree: false,
            services: Vec::new(),
        }],
    };
    assert_eq!(code(&second.outcome(b, entries)), "device-not-listed");

    // Locked, a later one is still taken; whether it lists this machine is
    // not known until unlock.
    answer(second.outcome(b, Operation::Lock {}));
    let relisting = signed(&relisted(&newer, |_| true, None), WORK, LAST);
    assert_eq!(taken(take(&mut second, b, &relisting)), (true, None));
    assert_eq!(taken(take(&mut second, b, &dropped)), (false, None));

    // The machine that holds the master takes it as any other does.
    assert_eq!(taken(take(&mut first, a, &relisting)), (true, Some(true)));
}

#[test]
fn a_persona_document_is_taken_only_under_the_grant_that_reads_one() {
    let dir = vault();
    let grants = base(json!([{"operation": "wallet", "consent": "none"}]));
    let mut h = Harness::new(config(&dir, "prompt", grants));
    let session = h.open(djinn());
    let read = Operation::Documents { persona: None };
    let refused = h.outcome(session, read);
    assert_ne!(code(&refused), "success");
    assert_eq!(code(&take(&mut h, session, "{}")), code(&refused));
}
