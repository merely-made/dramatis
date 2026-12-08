// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolment's documents (persona document plan, E3): the persona document
//! that lists a second machine, and what that machine makes of it.

use std::fs;
use std::path::Path;

use insigne::document::device::DeviceDocument;
use insigne::document::persona::PersonaDocument;
use personae::carry::{DeviceId, LocalDeviceIdentity};
use personae::{DeviceDocumentKey, Ed25519Keypair, PersonaId, device_tag};
use sporran::wallet_store::{device_document_path, persona_document_path};

use crate::Refusal;
use crate::wallet::documents::{Published, adopt_persona, publish_persona_listing};

/// A clock stopped at `time`.
fn at(time: &'static str) -> impl Fn(Option<&str>) -> Option<String> {
    move |held| {
        held.is_none_or(|held| time > held)
            .then(|| time.to_string())
    }
}

fn master() -> Ed25519Keypair {
    Ed25519Keypair::from_seed([0x61; 32])
}

fn persona() -> PersonaId {
    PersonaId::for_master(&master().public_key().to_bytes())
}

/// A machine's tag and document key for the persona.
fn face(seed: u8) -> (String, DeviceDocumentKey) {
    let device = LocalDeviceIdentity::new(DeviceId::new(), [seed; 32], String::new());
    (
        device_tag(&device, persona()),
        DeviceDocumentKey::new(&device, persona()),
    )
}

/// The first machine signs its persona document listing `devices`.
fn listing(root: &Path, devices: &[&(String, DeviceDocumentKey)], time: &'static str) -> String {
    let key = master();
    let devices: Vec<_> = devices
        .iter()
        .map(|(tag, key)| (tag.as_str(), key.public_key().to_bytes()))
        .collect();
    let (_, made) = publish_persona_listing(
        root,
        &key.public_key().to_bytes(),
        &[("carriage-lease", [1; 32])],
        &devices,
        &at(time),
        |hash| Ok::<_, Refusal>(key.sign(hash).to_bytes()),
    )
    .unwrap();
    assert_eq!(made, Published::Signed);
    fs::read_to_string(persona_document_path(root, persona())).unwrap()
}

fn files(root: &Path) -> usize {
    walk(root).len()
}

fn walk(root: &Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => walk(&path),
                false => vec![path],
            }
        })
        .collect()
}

#[test]
fn an_enrolled_machine_is_listed_and_signs_its_device_document_through_the_persona_document() {
    let (first_dir, second_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (first, second) = (face(1), face(2));
    listing(first_dir.path(), &[&first], "2026-12-07T00:00:10Z");
    // Confirmation: the master signs a document that lists the second machine
    // and still lists the first.
    let text = listing(first_dir.path(), &[&second], "2026-12-07T00:00:11Z");
    let listed = PersonaDocument::parse_signed(&text)
        .unwrap()
        .into_document();
    for (tag, key) in [&first, &second] {
        assert_eq!(listed.device_key(tag), Some(&key.public_key().to_bytes()));
    }

    let root = second_dir.path();
    let made = adopt_persona(
        root,
        persona(),
        &text,
        &second.0,
        &second.1,
        &at("2026-12-07T00:00:20Z"),
    );
    assert_eq!(made, Ok(Published::Signed));
    assert_eq!(
        fs::read_to_string(persona_document_path(root, persona())).unwrap(),
        text
    );
    let own = fs::read_to_string(device_document_path(root, persona(), &second.0)).unwrap();
    let own = DeviceDocument::parse_signed(&listed, &own).unwrap();
    assert_eq!(own.document().tag(), second.0);
    // Brought again, nothing is signed or written.
    let again = adopt_persona(
        root,
        persona(),
        &text,
        &second.0,
        &second.1,
        &at("2026-12-07T00:00:30Z"),
    );
    assert_eq!(again, Ok(Published::Unchanged));
}

#[test]
fn a_document_that_is_not_this_machines_enrolment_is_refused_and_nothing_is_written() {
    let (first_dir, second_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (first, second, third) = (face(1), face(2), face(3));
    let without = listing(first_dir.path(), &[&first], "2026-12-07T00:00:10Z");
    let with = listing(first_dir.path(), &[&second], "2026-12-07T00:00:11Z");
    let root = second_dir.path();
    let adopt = |persona: PersonaId, text: &str, face: &(String, DeviceDocumentKey)| {
        let made = adopt_persona(
            root,
            persona,
            text,
            &face.0,
            &face.1,
            &at("2026-12-07T00:00:20Z"),
        );
        assert_eq!(files(root), 0, "{made:?}");
        made.unwrap_err().0
    };
    // It does not list this machine, or lists its tag under another key.
    assert_eq!(adopt(persona(), &without, &second), "device-not-listed");
    let borrowed = (second.0.clone(), third.1);
    assert_eq!(adopt(persona(), &with, &borrowed), "device-not-listed");
    // It is another persona's, or one byte of it changed.
    let other = PersonaId::for_master(&[7; 32]);
    assert_eq!(adopt(other, &with, &second), "persona-not-enrolled");
    let changed = with.replacen("carriage-lease", "carriage-leasf", 1);
    assert_ne!(changed, with, "the control: the change landed");
    assert_eq!(adopt(persona(), &changed, &second), "document-invalid");
}

/// D36: an older document brought after a newer one does not replace it.
#[test]
fn an_older_document_brought_later_leaves_the_newer_one_standing() {
    let (first_dir, second_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (second, third) = (face(2), face(3));
    let older = listing(first_dir.path(), &[&second], "2026-12-07T00:00:10Z");
    let newer = listing(first_dir.path(), &[&third], "2026-12-07T00:00:11Z");
    let root = second_dir.path();
    let adopt = |text: &str, time: &'static str| {
        adopt_persona(root, persona(), text, &second.0, &second.1, &at(time))
    };
    assert_eq!(adopt(&newer, "2026-12-07T00:00:20Z"), Ok(Published::Signed));
    assert_eq!(
        adopt(&older, "2026-12-07T00:00:30Z"),
        Ok(Published::Unchanged)
    );
    assert_eq!(
        fs::read_to_string(persona_document_path(root, persona())).unwrap(),
        newer
    );
}
