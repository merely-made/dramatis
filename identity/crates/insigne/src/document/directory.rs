use std::collections::BTreeMap;

use serde_json::Value;
use uuid::Uuid;

use super::device::{DeviceDocument, Service};
use super::persona::PersonaDocument;
use super::root::RootRecord;
use super::{Dated, PersonaError, Role, SignedDocument};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    Stored,
    Kept,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlisted {
    Absent,
    Contested,
}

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

#[derive(Clone, Debug)]
struct Place {
    persona: Uuid,
    tag: String,
    label: String,
}

#[derive(Clone, Debug, Default)]
pub struct Directory {
    personas: BTreeMap<Uuid, Held>,
    roots: BTreeMap<Uuid, Signed<RootRecord>>,
    listed: BTreeMap<(Role, [u8; 32]), Vec<Place>>,
}

impl Directory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn take_root(&mut self, text: &str) -> Result<Taken, PersonaError> {
        let read = RootRecord::parse_signed(text)?;
        let id = crate::persona_uuid(read.document().persona());
        if let Some(held) = self.roots.get(&id)
            && !read.replaces(&held.read)?
        {
            return Ok(Taken::Kept);
        }
        let root = *read.document().root();
        self.personas.retain(|persona, held| {
            *persona != id || *held.persona.read.document().signing_key() == root
        });
        let text = text.to_owned();
        self.roots.insert(id, Signed { text, read });
        self.index();
        Ok(Taken::Stored)
    }

    fn read_persona(&self, text: &str) -> Result<Dated<PersonaDocument>, PersonaError> {
        let signed = SignedDocument::parse(text)?;
        let member = |name| signed.as_object().get(name).and_then(Value::as_str);
        if member("controller").is_none_or(|name| Uuid::parse_str(name).is_err()) {
            let read = PersonaDocument::parse_signed(text)?;
            let id = crate::persona_uuid(read.document().controller());
            return match self.roots.get(&id) {
                Some(_) => Err(PersonaError::UnderARoot),
                None => Ok(read),
            };
        }
        let id = member("id").unwrap_or_default();
        let record = Uuid::parse_str(id)
            .ok()
            .and_then(|id| self.roots.get(&id))
            .ok_or_else(|| PersonaError::RootNotHeld(id.into()))?;
        PersonaDocument::read_signed_under(&signed, record.read.document())
    }

    pub fn take_persona(&mut self, text: &str) -> Result<Taken, PersonaError> {
        let read = self.read_persona(text)?;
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

    pub fn forget(&mut self, persona: &Uuid) -> bool {
        let root = self.roots.remove(persona).is_some();
        let held = self.personas.remove(persona).is_some();
        self.index();
        held || root
    }

    pub fn personas(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.personas.keys().copied()
    }

    pub fn persona(&self, persona: &Uuid) -> Option<&Dated<PersonaDocument>> {
        self.personas.get(persona).map(|held| &held.persona.read)
    }

    pub fn root(&self, persona: &Uuid) -> Option<&Dated<RootRecord>> {
        self.roots.get(persona).map(|held| &held.read)
    }

    pub fn root_text(&self, persona: &Uuid) -> Option<&str> {
        self.roots.get(persona).map(|held| held.text.as_str())
    }

    pub fn persona_text(&self, persona: &Uuid) -> Option<&str> {
        let held = self.personas.get(persona)?;
        Some(&held.persona.text)
    }

    pub fn devices(
        &self,
        persona: &Uuid,
    ) -> impl Iterator<Item = (&str, &Dated<DeviceDocument>)> + '_ {
        let held = self.personas.get(persona);
        let devices = held.into_iter().flat_map(|held| &held.devices);
        devices.map(|(tag, device)| (tag.as_str(), &device.read))
    }

    pub fn device_texts(&self, persona: &Uuid) -> impl Iterator<Item = &str> + '_ {
        let held = self.personas.get(persona);
        let devices = held.into_iter().flat_map(|held| held.devices.values());
        devices.map(|device| device.text.as_str())
    }

    pub fn author(&self, key: &[u8; 32]) -> Result<Listed<'_>, Unlisted> {
        self.find(Role::Author, key, None)
    }

    pub fn author_of(&self, persona: &Uuid, key: &[u8; 32]) -> Result<Listed<'_>, Unlisted> {
        self.find(Role::Author, key, Some(persona))
    }

    pub fn carrier(&self, key: &[u8; 32]) -> Result<Listed<'_>, Unlisted> {
        self.find(Role::Carrier, key, None)
    }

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
        let (held, device) = held.zip(device).ok_or(Unlisted::Absent)?;
        Ok(Listed {
            persona: place.persona,
            master: held.persona.read.document().controller(),
            root: held.persona.read.document().signing_key(),
            device: device.read.document(),
            label: &place.label,
        })
    }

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

#[derive(Clone, Copy, Debug)]
pub struct Listed<'a> {
    persona: Uuid,
    master: &'a [u8; 32],
    root: &'a [u8; 32],
    device: &'a DeviceDocument,
    label: &'a str,
}

impl<'a> Listed<'a> {
    pub const fn persona(&self) -> Uuid {
        self.persona
    }

    pub const fn master(&self) -> &'a [u8; 32] {
        self.master
    }

    pub const fn root(&self) -> &'a [u8; 32] {
        self.root
    }

    pub fn tag(&self) -> &'a str {
        self.device.tag()
    }

    pub const fn label(&self) -> &'a str {
        self.label
    }

    pub const fn device(&self) -> &'a DeviceDocument {
        self.device
    }

    pub fn key(&self, role: Role) -> Option<&'a [u8; 32]> {
        self.device.keys(role).get(self.label)
    }

    pub fn services(&self) -> impl Iterator<Item = (&'a str, &'a Service)> + use<'a> {
        let label = self.label;
        let services = self.device.services().iter();
        services
            .filter(move |((_, listed), _)| listed == label)
            .map(|((carrier, _), service)| (carrier.as_str(), service))
    }
}
