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
    Clock, Published, adopt_persona, device_face, held, held_persona, publish_device,
    publish_persona_listing, with_entries,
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

/// Who stands behind the open persona on this machine: its master, or
/// only the master's public key when the master is on the machine that
/// enrolled this one (D41).
pub enum Signer<'a> {
    Master(Master<'a>),
    Elsewhere([u8; 32]),
}

impl Signer<'_> {
    /// The persona master's public key, held here or not.
    pub fn public_key(&self) -> &[u8; 32] {
        match self {
            Self::Master(master) => &master.public_key,
            Self::Elsewhere(public_key) => public_key,
        }
    }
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
/// only if its content changed. Where the master is elsewhere, the stored
/// document stands as it is. Returns the document that stands and this
/// machine's tag and document key, if it has a device identity.
fn publish_open(
    root: &Path,
    signer: &Signer<'_>,
    device_label: Option<&str>,
    enrolled: Option<(&str, [u8; 32])>,
    clock: Clock<'_>,
) -> Result<(PersonaDocument, Face, Published), Refusal> {
    let persona = PersonaId::for_master(signer.public_key());
    if sporran::wallet_store::load_persona_wallet(root, persona)
        .map_err(storage)?
        .is_none()
    {
        return Err(Refusal("no-persona"));
    }
    let master = match signer {
        Signer::Master(master) => master,
        Signer::Elsewhere(_) if enrolled.is_some() => return Err(Refusal("no-master")),
        Signer::Elsewhere(master) => {
            let listed = held_persona(root, master)?.ok_or(Refusal("no-persona-document"))?;
            let face = device_face(root, persona, device_label)?;
            return Ok((listed.into_document(), face, Published::Unchanged));
        },
    };
    let mut keys = Vec::new();
    for (name, salt) in purposes() {
        keys.push((name, (master.derived)(&salt)?));
    }
    let face = device_face(root, persona, device_label)?;
    let devices: Vec<_> = face
        .as_ref()
        .map(|(tag, key)| (tag.as_str(), key.public_key().to_bytes()))
        .into_iter()
        .chain(enrolled)
        .collect();
    let (listed, published) =
        publish_persona_listing(root, &master.public_key, &keys, &devices, clock, master.sign)?;
    Ok((listed, face, published))
}

/// At unlock (D37): the persona document, then this machine's device
/// document, empty until an app names its entries. What each step did.
///
/// # Errors
///
/// `no-persona` when the wallet holds no record of the open persona,
/// `no-persona-document` when the master is elsewhere and none is stored,
/// `clock-behind` for the device document (D36), or a storage refusal.
pub fn at_unlock(
    root: &Path,
    signer: &Signer<'_>,
    clock: Clock<'_>,
) -> Result<(Published, Published), Refusal> {
    let (listed, face, persona) = publish_open(root, signer, None, None, clock)?;
    let device = match &face {
        Some((tag, key)) if listed.device_key(tag).is_some() => {
            publish_device(root, &listed, tag, key, |held| Ok(held.clone()), clock)?.1
        },
        _ => Published::Unchanged,
    };
    Ok((persona, device))
}

/// Whether `tag` with `key` can be listed in the open persona's document:
/// the tag is not this machine's, and is not listed under another key.
///
/// # Errors
///
/// `device-tag-taken`, or a storage refusal.
pub fn listable(root: &Path, signer: &Signer<'_>, tag: &str, key: [u8; 32]) -> Result<(), Refusal> {
    let persona = PersonaId::for_master(signer.public_key());
    let own = device_face(root, persona, None)?.is_some_and(|(own, _)| own == tag);
    let other = held_persona(root, signer.public_key())?
        .is_some_and(|held| held.document().device_key(tag).is_some_and(|held| held != &key));
    match own || other {
        true => Err(Refusal("device-tag-taken")),
        false => Ok(()),
    }
}

/// List a second machine in the open persona's document (D17, phase E3):
/// its tag and document key as its pairing response gave them. Returns the
/// signed document as text, for the bundle.
///
/// # Errors
///
/// `device-tag-taken` when the tag is this machine's or is listed under
/// another key, `no-master` when the master is elsewhere, `no-persona`,
/// `clock-behind` (D36), the master's refusal, or a storage refusal.
pub fn enrol(
    root: &Path,
    signer: &Signer<'_>,
    tag: &str,
    key: [u8; 32],
    clock: Clock<'_>,
) -> Result<String, Refusal> {
    let persona = PersonaId::for_master(signer.public_key());
    listable(root, signer, tag, key)?;
    let (listed, _, _) = publish_open(root, signer, None, Some((tag, key)), clock)?;
    if listed.device_key(tag) != Some(&key) {
        return Err(Refusal("clock-behind"));
    }
    held(root, persona)?.0.ok_or(Refusal("vault-storage"))
}

/// Take the persona document a pairing bundle carried and sign this
/// machine's device document under it (phase E3).
///
/// # Errors
///
/// `no-device-identity`, then as [`adopt_persona`].
pub fn install(
    root: &Path,
    persona: PersonaId,
    text: &str,
    clock: Clock<'_>,
) -> Result<Published, Refusal> {
    let (tag, key) = device_face(root, persona, None)?.ok_or(Refusal("no-device-identity"))?;
    adopt_persona(root, persona, text, &tag, &key, clock)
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
    signer: &Signer<'_>,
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
    if persona != PersonaId::for_master(signer.public_key()) {
        return Err(Refusal("persona-not-open"));
    }
    let (listed, face, _) = publish_open(root, signer, device_label, None, clock)?;
    let (tag, key) = face.ok_or(Refusal("no-device-identity"))?;
    let change = |base: &_| with_entries(root, &listed, base, entries);
    publish_device(root, &listed, &tag, &key, change, clock)?;
    read(root, persona, true)
}
