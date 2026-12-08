// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Publishing the open persona's documents into its wallet (persona
//! document plan, phase Pub): what happens at unlock (D37), what an app's
//! entries become (D34), and what is read back. Whoever holds the master
//! lends it as a [`Master`]; callers own lock and admission.

use std::path::Path;

use custody_wire::contract::DeviceEntry;
use insigne::document::persona::PersonaDocument;
use personae::{DeviceDocumentKey, PersonaId};

use super::documents::{
    Clock, Published, device_face, held, publish_device, publish_persona, with_entries,
};
use super::storage;
use crate::Refusal;

/// The purpose keys a persona document lists (D35), each by its salt.
fn purposes() -> [(&'static str, Vec<u8>); 2] {
    [
        (
            "carriage-lease",
            b"mere.graphshell/carriage-lease-key/v1".to_vec(),
        ),
        ("ssh-ca", personae::ssh_ca::ssh_ca_salt()),
    ]
}

/// The most labels one publishing call names, services one label lists, and
/// bytes one service's `type` or address runs to.
const MAX_ENTRIES: usize = 64;
const MAX_SERVICES: usize = 16;
const MAX_SERVICE_TEXT: usize = 512;

/// The open persona's master as publishing uses it: its public key, the
/// public key a salt derives, and its signature over a document's hash.
pub struct Master<'a> {
    pub public_key: [u8; 32],
    pub derived: Derived<'a>,
    pub sign: Sign<'a>,
}

/// The public key a salt derives under the master.
pub type Derived<'a> = &'a dyn Fn(&[u8]) -> Result<[u8; 32], Refusal>;
/// The master's signature over a document's hash.
pub type Sign<'a> = &'a dyn Fn(&[u8; 64]) -> Result<[u8; 64], Refusal>;

/// A persona's signed documents as text, and this machine's tag for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Documents {
    pub persona: Option<String>,
    pub devices: Vec<String>,
    pub tag: Option<String>,
}

type Face = Option<(String, DeviceDocumentKey)>;

/// Bring the open persona's document up to date, signing with the master
/// only if its content changed. Returns the document that stands and this
/// machine's tag and document key, if it has a device identity.
fn publish_open(
    root: &Path,
    master: &Master<'_>,
    device_label: Option<&str>,
    clock: Clock<'_>,
) -> Result<(PersonaDocument, Face, Published), Refusal> {
    let persona = PersonaId::for_master(&master.public_key);
    if sporran::wallet_store::load_persona_wallet(root, persona)
        .map_err(storage)?
        .is_none()
    {
        return Err(Refusal("no-persona"));
    }
    let mut keys = Vec::new();
    for (name, salt) in purposes() {
        keys.push((name, (master.derived)(&salt)?));
    }
    let face = device_face(root, persona, device_label)?;
    let device = face
        .as_ref()
        .map(|(tag, key)| (tag.as_str(), key.public_key().to_bytes()));
    let (listed, published) =
        publish_persona(root, &master.public_key, &keys, device, clock, master.sign)?;
    Ok((listed, face, published))
}

/// At unlock (D37): the persona document, then this machine's device
/// document, empty until an app names its entries. What each step did.
///
/// # Errors
///
/// `no-persona` when the wallet holds no record of the open persona,
/// `clock-behind` for the device document (D36), or a storage refusal.
pub fn at_unlock(
    root: &Path,
    master: &Master<'_>,
    clock: Clock<'_>,
) -> Result<(Published, Published), Refusal> {
    let (listed, face, persona) = publish_open(root, master, None, clock)?;
    let device = match &face {
        Some((tag, key)) if listed.device_key(tag).is_some() => {
            publish_device(root, &listed, tag, key, |held| Ok(held.clone()), clock)?.1
        },
        _ => Published::Unchanged,
    };
    Ok((persona, device))
}

/// The stored documents of `persona`, with this machine's tag for it when
/// `unlocked`. Public, answerable while locked.
///
/// # Errors
///
/// A storage refusal.
pub fn read(root: &Path, persona: PersonaId, unlocked: bool) -> Result<Documents, Refusal> {
    let (text, devices) = held(root, persona)?;
    let face = match unlocked {
        true => device_face(root, persona, None).ok().flatten(),
        false => None,
    };
    Ok(Documents {
        persona: text,
        devices,
        tag: face.map(|(tag, _)| tag),
    })
}

/// Set this machine's entries in its device document for the open persona
/// (D34) and answer the documents as they then stand.
///
/// # Errors
///
/// `persona-not-open`, `no-persona`, `no-device-identity`,
/// `operation-or-scope` for entries out of bounds or names the document
/// refuses, `clock-behind` (D36), or a storage refusal.
pub fn entries(
    root: &Path,
    master: &Master<'_>,
    persona: PersonaId,
    device_label: Option<&str>,
    entries: &[DeviceEntry],
    clock: Clock<'_>,
) -> Result<Documents, Refusal> {
    let fits = |entry: &DeviceEntry| {
        entry.services.len() <= MAX_SERVICES
            && entry.services.iter().all(|service| {
                service.kind.len() <= MAX_SERVICE_TEXT && service.endpoint.len() <= MAX_SERVICE_TEXT
            })
    };
    if entries.is_empty() || entries.len() > MAX_ENTRIES || !entries.iter().all(fits) {
        return Err(Refusal("operation-or-scope"));
    }
    if persona != PersonaId::for_master(&master.public_key) {
        return Err(Refusal("persona-not-open"));
    }
    let (listed, face, _) = publish_open(root, master, device_label, clock)?;
    let (tag, key) = face.ok_or(Refusal("no-device-identity"))?;
    let change = |base: &_| with_entries(root, &listed, base, entries);
    publish_device(root, &listed, &tag, &key, change, clock)?;
    read(root, persona, true)
}
