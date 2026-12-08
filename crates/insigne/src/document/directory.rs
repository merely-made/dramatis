// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The directory (persona document D44): the verified persona and device
//! documents of any number of personas, and where each author and carrier
//! key is listed. An app keeps one in its own process and feeds it the
//! texts its replication brings.
//!
//! Of two documents the later stands (D36). A persona document replaces the
//! held one whole: a device it no longer lists, or lists under another key,
//! leaves with its document. A key answers only where exactly one place
//! lists it, so a key two personas list answers nobody by key alone (D46).

use std::collections::BTreeMap;

use serde_json::Value;
use uuid::Uuid;

use super::device::{DeviceDocument, Service};
use super::persona::PersonaDocument;
use super::{Dated, PersonaError, Role, SignedDocument};

/// What taking a document did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// Stored: the first held, or later than the one it replaces.
    Stored,
    /// Left out: the one held is the same or later.
    Kept,
}

/// Why a key has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlisted {
    /// No held document lists it.
    Absent,
    /// More than one place lists it.
    Contested,
}

/// A verified document and the text that was signed.
#[derive(Clone, Debug)]
struct Signed<T> {
    text: String,
    read: Dated<T>,
}

#[derive(Clone, Debug)]
struct Held {
    persona: Signed<PersonaDocument>,
    devices: BTreeMap<String, Signed<DeviceDocument>>,
}

/// One place a key is listed.
#[derive(Clone, Debug)]
struct Place {
    persona: Uuid,
    tag: String,
    label: String,
}

/// Verified documents by persona, and each author and carrier key's places.
#[derive(Clone, Debug, Default)]
pub struct Directory {
    personas: BTreeMap<Uuid, Held>,
    listed: BTreeMap<(Role, [u8; 32]), Vec<Place>>,
}

impl Directory {
    /// An empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Take a signed persona document. A later one replaces the held one
    /// whole, and the devices it drops leave.
    ///
    /// # Errors
    ///
    /// Any refusal of [`PersonaDocument::parse_signed`], or
    /// [`PersonaError::SameTimeDifferentContent`]; the held one stands.
    pub fn take_persona(&mut self, text: &str) -> Result<Taken, PersonaError> {
        let read = PersonaDocument::parse_signed(text)?;
        let id = crate::persona_uuid(read.document().controller());
        let text = text.to_owned();
        if let Some(held) = self.personas.get_mut(&id) {
            if !read.replaces(&held.persona.read)? {
                return Ok(Taken::Kept);
            }
            let listing = read.document();
            held.devices.retain(|tag, device| {
                listing.device_key(tag) == Some(device.read.document().signing_key())
            });
            held.persona = Signed { text, read };
        } else {
            let persona = Signed { text, read };
            let devices = BTreeMap::new();
            self.personas.insert(id, Held { persona, devices });
        }
        self.index();
        Ok(Taken::Stored)
    }

    /// Take a signed device document, checked through the persona document
    /// held for its `controller`.
    ///
    /// # Errors
    ///
    /// [`PersonaError::PersonaNotHeld`] if that persona document is not
    /// here, any refusal of [`DeviceDocument::parse_signed`], or
    /// [`PersonaError::SameTimeDifferentContent`]; the held one stands.
    pub fn take_device(&mut self, text: &str) -> Result<Taken, PersonaError> {
        let signed = SignedDocument::parse(text)?;
        let controller = signed.as_object().get("controller");
        let controller = controller.and_then(Value::as_str).unwrap_or_default();
        let held = Uuid::parse_str(controller)
            .ok()
            .and_then(|id| self.personas.get_mut(&id))
            .ok_or_else(|| PersonaError::PersonaNotHeld(controller.into()))?;
        let read = DeviceDocument::read_signed(held.persona.read.document(), &signed)?;
        let tag = read.document().tag().to_owned();
        if let Some(device) = held.devices.get(&tag)
            && !read.replaces(&device.read)?
        {
            return Ok(Taken::Kept);
        }
        let text = text.to_owned();
        held.devices.insert(tag, Signed { text, read });
        self.index();
        Ok(Taken::Stored)
    }

    /// Drop a persona and its devices. Whether it was held.
    pub fn forget(&mut self, persona: &Uuid) -> bool {
        let held = self.personas.remove(persona).is_some();
        self.index();
        held
    }

    /// The personas held.
    pub fn personas(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.personas.keys().copied()
    }

    /// A persona's verified document.
    pub fn persona(&self, persona: &Uuid) -> Option<&Dated<PersonaDocument>> {
        self.personas.get(persona).map(|held| &held.persona.read)
    }

    /// A persona's document as it was signed, to pass on.
    pub fn persona_text(&self, persona: &Uuid) -> Option<&str> {
        let held = self.personas.get(persona)?;
        Some(&held.persona.text)
    }

    /// A persona's verified device documents, by tag.
    pub fn devices(
        &self,
        persona: &Uuid,
    ) -> impl Iterator<Item = (&str, &Dated<DeviceDocument>)> + '_ {
        let held = self.personas.get(persona);
        let devices = held.into_iter().flat_map(|held| &held.devices);
        devices.map(|(tag, device)| (tag.as_str(), &device.read))
    }

    /// A persona's device documents as they were signed, to pass on.
    pub fn device_texts(&self, persona: &Uuid) -> impl Iterator<Item = &str> + '_ {
        let held = self.personas.get(persona);
        let devices = held.into_iter().flat_map(|held| held.devices.values());
        devices.map(|device| device.text.as_str())
    }

    /// Where an author key is listed, by key alone.
    ///
    /// # Errors
    ///
    /// [`Unlisted`]: no place, or more than one.
    pub fn author(&self, key: &[u8; 32]) -> Result<Listed<'_>, Unlisted> {
        self.find(Role::Author, key, None)
    }

    /// Where `persona` lists an author key.
    ///
    /// # Errors
    ///
    /// [`Unlisted`]: no place in that persona, or more than one.
    pub fn author_of(&self, persona: &Uuid, key: &[u8; 32]) -> Result<Listed<'_>, Unlisted> {
        self.find(Role::Author, key, Some(persona))
    }

    /// Where a carrier key is listed, by key alone: the admission check.
    ///
    /// # Errors
    ///
    /// [`Unlisted`]: no place, or more than one.
    pub fn carrier(&self, key: &[u8; 32]) -> Result<Listed<'_>, Unlisted> {
        self.find(Role::Carrier, key, None)
    }

    /// Where `persona` lists a carrier key.
    ///
    /// # Errors
    ///
    /// [`Unlisted`]: no place in that persona, or more than one.
    pub fn carrier_of(&self, persona: &Uuid, key: &[u8; 32]) -> Result<Listed<'_>, Unlisted> {
        self.find(Role::Carrier, key, Some(persona))
    }

    fn find(
        &self,
        role: Role,
        key: &[u8; 32],
        persona: Option<&Uuid>,
    ) -> Result<Listed<'_>, Unlisted> {
        let places = self.listed.get(&(role, *key));
        let mut within = places
            .into_iter()
            .flatten()
            .filter(|place| persona.is_none_or(|id| place.persona == *id));
        let place = within.next().ok_or(Unlisted::Absent)?;
        if within.next().is_some() {
            return Err(Unlisted::Contested);
        }
        let held = self.personas.get(&place.persona);
        let device = held.and_then(|held| held.devices.get(&place.tag));
        // The index is rebuilt with every change, so the place is held.
        let (held, device) = held.zip(device).ok_or(Unlisted::Absent)?;
        Ok(Listed {
            persona: place.persona,
            master: held.persona.read.document().controller(),
            device: device.read.document(),
            label: &place.label,
        })
    }

    /// Rebuild the places from the held documents.
    fn index(&mut self) {
        self.listed.clear();
        for (persona, held) in &self.personas {
            for (tag, device) in &held.devices {
                for role in [Role::Author, Role::Carrier] {
                    for (label, key) in device.read.document().keys(role) {
                        let place = Place {
                            persona: *persona,
                            tag: tag.clone(),
                            label: label.clone(),
                        };
                        self.listed.entry((role, *key)).or_default().push(place);
                    }
                }
            }
        }
    }
}

/// The one place a key is listed: its persona, its device and its label,
/// with that label's other entries.
#[derive(Clone, Copy, Debug)]
pub struct Listed<'a> {
    persona: Uuid,
    master: &'a [u8; 32],
    device: &'a DeviceDocument,
    label: &'a str,
}

impl<'a> Listed<'a> {
    /// The persona, by its document's id.
    pub const fn persona(&self) -> Uuid {
        self.persona
    }

    /// The persona's master key.
    pub const fn master(&self) -> &'a [u8; 32] {
        self.master
    }

    /// The device's tag.
    pub fn tag(&self) -> &'a str {
        self.device.tag()
    }

    /// The label the key is listed under.
    pub const fn label(&self) -> &'a str {
        self.label
    }

    /// The device's whole document.
    pub const fn device(&self) -> &'a DeviceDocument {
        self.device
    }

    /// The key of `role` under the same label.
    pub fn key(&self, role: Role) -> Option<&'a [u8; 32]> {
        self.device.keys(role).get(self.label)
    }

    /// The services under the same label, by carrier name.
    pub fn services(&self) -> impl Iterator<Item = (&'a str, &'a Service)> + use<'a> {
        let label = self.label;
        let services = self.device.services().iter();
        services
            .filter(move |((_, listed), _)| listed == label)
            .map(|((carrier, _), service)| (carrier.as_str(), service))
    }
}
