use std::path::Path;

use custody_wire::contract::DeviceEntry;
use insigne::document::persona::PersonaDocument;
use personae::{DeviceDocumentKey, PersonaId};

use super::documents::{
    Clock, Published, acting_root, adopt_persona, device_face, held, held_persona, publish_device,
    publish_persona_listing, with_entries,
};
use super::storage;
use crate::Refusal;

fn purposes() -> [(&'static str, Vec<u8>); 2] {
    [
        (
            "carriage-lease",
            b"mere.graphshell/carriage-lease-key/v1".to_vec(),
        ),
        ("ssh-ca", personae::ssh_ca::ssh_ca_salt()),
    ]
}

const MAX_ENTRIES: usize = 64;
const MAX_SERVICES: usize = 16;
const MAX_SERVICE_TEXT: usize = 512;

pub struct Master<'a> {
    pub public_key: [u8; 32],
    pub persona: [u8; 32],
    pub derived: Derived<'a>,
    pub sign: Sign<'a>,
}

pub enum Signer<'a> {
    Master(Master<'a>),
    Elsewhere([u8; 32]),
}

impl Signer<'_> {
    pub fn public_key(&self) -> &[u8; 32] {
        match self {
            Self::Master(master) => &master.persona,
            Self::Elsewhere(public_key) => public_key,
        }
    }
}

pub type Derived<'a> = &'a dyn Fn(&[u8]) -> Result<[u8; 32], Refusal>;
pub type Sign<'a> = &'a dyn Fn(&[u8; 64]) -> Result<[u8; 64], Refusal>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Documents {
    pub persona: Option<String>,
    pub devices: Vec<String>,
    pub tag: Option<String>,
}

type Face = Option<(String, DeviceDocumentKey)>;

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
    acting_root(root, &master.persona, &master.public_key)?;
    let mut keys = Vec::new();
    for (name, salt) in purposes() {
        keys.push((name, (master.derived)(&salt)?));
    }
    keys.push((
        notochord::permits::SHARED_DATA_KEY,
        super::shared_data::owner(master.derived, |key| *key)?,
    ));
    let face = device_face(root, persona, device_label)?;
    let devices: Vec<_> = face
        .as_ref()
        .map(|(tag, key)| (tag.as_str(), key.public_key().to_bytes()))
        .into_iter()
        .chain(enrolled)
        .collect();
    let (listed, published) =
        publish_persona_listing(root, &master.persona, &keys, &devices, clock, master.sign)?;
    Ok((listed, face, published))
}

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

pub fn install(
    root: &Path,
    persona: PersonaId,
    text: &str,
    clock: Clock<'_>,
) -> Result<Published, Refusal> {
    let (tag, key) = device_face(root, persona, None)?.ok_or(Refusal("no-device-identity"))?;
    adopt_persona(root, persona, text, &tag, &key, clock)
}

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
    // A place never receives the full local device document (D39). Don't add
    // the place id to the ordinary document either, or the next contact leaks it.
    if entries.iter().any(|entry| is_place(&entry.label)) {
        let [entry] = entries else { return Err(Refusal("operation-or-scope")) };
        if !entry.author || !entry.carrier || entry.agree || !entry.services.is_empty() {
            return Err(Refusal("operation-or-scope"));
        }
        let empty = insigne::document::device::DeviceDocument::new(&listed, &tag)
            .map_err(|_| Refusal("device-not-listed"))?;
        let only = with_entries(root, &listed, &empty, entries)?;
        let created = clock(None).ok_or(Refusal("clock-behind"))?;
        let signed = only.sign(&created, |hash| Ok::<_, Refusal>(key.sign(hash).to_bytes()))
            .map_err(|_| Refusal("document-signing"))?;
        return Ok(Documents {
            persona: held(root, persona)?.0,
            devices: vec![serde_json::Value::Object(signed).to_string()],
            tag: Some(tag),
        });
    }
    let change = |base: &_| with_entries(root, &listed, base, entries);
    publish_device(root, &listed, &tag, &key, change, clock)?;
    read(root, persona, true)
}

fn is_place(label: &str) -> bool {
    label.strip_prefix("place-").is_some_and(|id| {
        id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}
