use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use custody_wire::contract::DeviceEntry;
use insigne::document::device::{DeviceDocument, Service};
use insigne::document::persona::PersonaDocument;
use insigne::document::root::SignedRoot;
use insigne::document::{Dated, Role, SignError, is_utc_seconds};
use personae::{
    DeviceAgreement, DeviceAuthor, DeviceDocumentKey, DeviceKeypair, PersonaId, device_tag,
};
use sporran::wallet_store::{
    device_document_path, list_device_documents, load_document, load_root_record,
    persona_document_path, root_record_path, save_document,
};
use zeroize::Zeroize;

use super::{local_device, storage};
use crate::Refusal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Published {
    Unchanged,
    Signed,
    ClockBehind,
}

pub type Clock<'a> = &'a dyn Fn(Option<&str>) -> Option<String>;

fn utc_seconds(time: SystemTime) -> Option<String> {
    let mut text = String::new();
    write!(text, "{}", humantime::format_rfc3339_seconds(time)).ok()?;
    is_utc_seconds(&text).then_some(text)
}

#[must_use]
pub fn system_clock(held: Option<&str>) -> Option<String> {
    let mut now = utc_seconds(SystemTime::now())?;
    for _ in 0..SAME_SECOND_LOOKS {
        if held != Some(now.as_str()) {
            break;
        }
        let into = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        let left = 1_000_000_000_u32.saturating_sub(into.subsec_nanos());
        std::thread::sleep(Duration::from_nanos(left.into()).max(Duration::from_millis(1)));
        now = utc_seconds(SystemTime::now())?;
    }
    held.is_none_or(|held| now.as_str() > held).then_some(now)
}

const SAME_SECOND_LOOKS: usize = 64;

pub fn device_face(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
) -> Result<Option<(String, DeviceDocumentKey)>, Refusal> {
    let mut device = match local_device(root, device_label) {
        Ok(device) => device,
        Err(Refusal("no-device-identity")) => return Ok(None),
        Err(refusal) => return Err(refusal),
    };
    let face = (
        device_tag(&device, persona),
        DeviceDocumentKey::new(&device, persona),
    );
    device.device_seed.zeroize();
    Ok(Some(face))
}

fn signing<E>(error: SignError<E>, signer: impl FnOnce(E) -> Refusal) -> Refusal {
    match error {
        SignError::Signer(error) => signer(error),
        _ => Refusal("document-signing"),
    }
}

fn invalid(error: insigne::document::PersonaError) -> Refusal {
    match error {
        insigne::document::PersonaError::RootReplaced => Refusal("root-replaced"),
        _ => Refusal("document-invalid"),
    }
}

fn bad<E>(_: E) -> Refusal {
    Refusal("operation-or-scope")
}

pub fn held(root: &Path, persona: PersonaId) -> Result<(Option<String>, Vec<String>), Refusal> {
    Ok((
        load_document(&persona_document_path(root, persona)).map_err(storage)?,
        list_device_documents(root, persona).map_err(storage)?,
    ))
}

pub fn root_record(root: &Path, persona: PersonaId) -> Result<Option<SignedRoot>, Refusal> {
    load_root_record(root, persona).map_err(|error| match error.kind() {
        std::io::ErrorKind::InvalidData => Refusal("document-invalid"),
        _ => storage(error),
    })
}

pub fn next_root_time(root: &Path, persona: PersonaId) -> Result<String, Refusal> {
    let held = root_record(root, persona)?;
    system_clock(held.as_ref().map(SignedRoot::created)).ok_or(Refusal("clock-behind"))
}

pub(super) fn acting_root(root: &Path, persona: &[u8; 32], signing: &[u8; 32]) -> Result<(), Refusal> {
    let held = root_record(root, PersonaId::for_master(persona))?;
    let acting = held.as_ref().map_or(persona, |held| held.record().root());
    match (acting == signing, held.is_some()) {
        (true, _) => Ok(()),
        (false, true) => Err(Refusal("root-replaced")),
        (false, false) => Err(Refusal("no-root-record")),
    }
}

fn read_persona(root: &Path, text: &str) -> Result<Dated<PersonaDocument>, Refusal> {
    let brought = PersonaDocument::parse_signed(text).map_err(invalid)?;
    let persona = PersonaId::for_master(brought.document().controller());
    let Some(held) = root_record(root, persona)? else {
        return Ok(brought);
    };
    let root = brought.document().root().ok_or(Refusal("document-invalid"))?;
    if root.record() != held.record() && !root.replaces(&held).map_err(invalid)? {
        return Err(Refusal("root-replaced"));
    }
    Ok(brought)
}

fn save_persona(root: &Path, brought: &PersonaDocument, text: &str) -> Result<(), Refusal> {
    let persona = PersonaId::for_master(brought.controller());
    if let Some(brought) = brought.root() {
        let held = root_record(root, persona)?;
        if held.is_none_or(|held| brought.replaces(&held) == Ok(true)) {
            let path = root_record_path(root, persona);
            save_document(&path, &brought.to_string()).map_err(storage)?;
        }
    }
    save_document(&persona_document_path(root, persona), text).map_err(storage)
}

pub(super) fn held_persona(root: &Path, master: &[u8; 32]) -> Result<Option<Dated<PersonaDocument>>, Refusal> {
    let persona = PersonaId::for_master(master);
    let Some(text) = load_document(&persona_document_path(root, persona)).map_err(storage)? else {
        return Ok(None);
    };
    let acting = root_record(root, persona)?;
    let acting = acting.as_ref().map(SignedRoot::record);
    Ok(PersonaDocument::parse_signed(&text).ok().filter(|held| {
        held.document().controller() == master
            && held.document().root().map(SignedRoot::record) == acting
    }))
}

pub fn publish_persona(
    root: &Path,
    master: &[u8; 32],
    purposes: &[(&str, [u8; 32])],
    device: Option<(&str, [u8; 32])>,
    clock: Clock<'_>,
    sign: impl FnOnce(&[u8; 64]) -> Result<[u8; 64], Refusal>,
) -> Result<(PersonaDocument, Published), Refusal> {
    publish_persona_listing(root, master, purposes, device.as_slice(), clock, sign)
}

pub fn publish_persona_listing(
    root: &Path,
    master: &[u8; 32],
    purposes: &[(&str, [u8; 32])],
    devices: &[(&str, [u8; 32])],
    clock: Clock<'_>,
    sign: impl FnOnce(&[u8; 64]) -> Result<[u8; 64], Refusal>,
) -> Result<(PersonaDocument, Published), Refusal> {
    let held = held_persona(root, master)?;
    let record = root_record(root, PersonaId::for_master(master))?;
    let mut wanted = match &record {
        Some(record) => PersonaDocument::under(record),
        None => PersonaDocument::new(*master),
    };
    for (name, key) in purposes {
        wanted = wanted.with_purpose_key(name, *key).map_err(invalid)?;
    }
    let persona = PersonaId::for_master(master);
    let revoked = castellan::custody::wallet::revoked_document_tags(root, persona);
    let revoked = revoked.map_err(storage)?;
    let named = devices.iter().map(|(tag, _)| *tag);
    let named: BTreeSet<&str> = named.chain(revoked.iter().map(String::as_str)).collect();
    for (tag, key) in held.iter().flat_map(|held| held.document().devices()) {
        if !named.contains(tag.as_str()) {
            wanted = wanted.with_device(tag, *key).map_err(invalid)?;
        }
    }
    for (tag, key) in devices {
        wanted = wanted.with_device(tag, *key).map_err(invalid)?;
    }
    if held.as_ref().is_some_and(|held| held.document() == &wanted) {
        return Ok((wanted, Published::Unchanged));
    }
    let Some(created) = clock(held.as_ref().map(Dated::created)) else {
        return held
            .map(|held| (held.into_document(), Published::ClockBehind))
            .ok_or(Refusal("clock-behind"));
    };
    let signed = wanted
        .sign(&created, sign)
        .map_err(|error| signing(error, |refusal| refusal))?;
    let path = persona_document_path(root, PersonaId::for_master(master));
    save_document(&path, &serde_json::Value::Object(signed).to_string()).map_err(storage)?;
    Ok((wanted, Published::Signed))
}

pub fn adopt_persona(
    root: &Path,
    persona: PersonaId,
    text: &str,
    tag: &str,
    key: &DeviceDocumentKey,
    clock: Clock<'_>,
) -> Result<Published, Refusal> {
    let brought = read_persona(root, text)?;
    let master = *brought.document().controller();
    if PersonaId::for_master(&master) != persona {
        return Err(Refusal("persona-not-enrolled"));
    }
    let own = key.public_key().to_bytes();
    let lists = |document: &PersonaDocument| document.device_key(tag) == Some(&own);
    if !lists(brought.document()) {
        return Err(Refusal("device-not-listed"));
    }
    let listed = match held_persona(root, &master)? {
        Some(held) if brought.replaces(&held) != Ok(true) => held.into_document(),
        _ => {
            save_persona(root, brought.document(), text)?;
            brought.into_document()
        },
    };
    if !lists(&listed) {
        return Err(Refusal("device-not-listed"));
    }
    publish_device(root, &listed, tag, key, |held| Ok(held.clone()), clock)
        .map(|(_, published)| published)
}

pub fn take_persona(root: &Path, text: &str) -> Result<([u8; 32], bool), Refusal> {
    let (brought, stored) = weigh(root, text)?;
    if stored {
        save_persona(root, &brought, text)?;
    }
    Ok((*brought.controller(), stored))
}

pub fn weigh_persona(root: &Path, text: &str) -> Result<([u8; 32], bool), Refusal> {
    weigh(root, text).map(|(brought, stored)| (*brought.controller(), stored))
}

fn weigh(root: &Path, text: &str) -> Result<(PersonaDocument, bool), Refusal> {
    let brought = read_persona(root, text)?;
    let held = held_persona(root, brought.document().controller())?.ok_or(Refusal("persona-not-held"))?;
    let stored = brought.replaces(&held).map_err(invalid)?;
    Ok((brought.into_document(), stored))
}

pub fn lists_this_machine(root: &Path, master: &[u8; 32]) -> Result<Option<bool>, Refusal> {
    let Some((tag, key)) = device_face(root, PersonaId::for_master(master), None)? else {
        return Ok(None);
    };
    let own = key.public_key().to_bytes();
    let held = held_persona(root, master)?;
    Ok(held.map(|held| held.document().device_key(&tag) == Some(&own)))
}

pub fn publish_device(
    root: &Path,
    listed: &PersonaDocument,
    tag: &str,
    key: &DeviceDocumentKey,
    change: impl FnOnce(&DeviceDocument) -> Result<DeviceDocument, Refusal>,
    clock: Clock<'_>,
) -> Result<(String, Published), Refusal> {
    let path = device_document_path(root, PersonaId::for_master(listed.controller()), tag);
    let text = load_document(&path).map_err(storage)?;
    let held = text.and_then(|text| {
        let held = DeviceDocument::parse_signed(listed, &text).ok()?;
        Some((held, text))
    });
    let base = match &held {
        Some((held, _)) => held.document().clone(),
        None => DeviceDocument::new(listed, tag).map_err(|_| Refusal("device-not-listed"))?,
    };
    let wanted = change(&base)?;
    if let Some((_, text)) = held.as_ref().filter(|(held, _)| held.document() == &wanted) {
        return Ok((text.clone(), Published::Unchanged));
    }
    let created =
        clock(held.as_ref().map(|(held, _)| held.created())).ok_or(Refusal("clock-behind"))?;
    let signed = wanted
        .sign(&created, |hash| Ok::<_, Refusal>(key.sign(hash).to_bytes()))
        .map_err(|error| signing(error, |refusal| refusal))?;
    let text = serde_json::Value::Object(signed).to_string();
    save_document(&path, &text).map_err(storage)?;
    Ok((text, Published::Signed))
}

pub fn with_entries(
    root: &Path,
    listed: &PersonaDocument,
    base: &DeviceDocument,
    entries: &[DeviceEntry],
) -> Result<DeviceDocument, Refusal> {
    let named: BTreeSet<&str> = entries.iter().map(|entry| entry.label.as_str()).collect();
    if named.len() != entries.len() {
        return Err(Refusal("operation-or-scope"));
    }
    let mut wanted = DeviceDocument::new(listed, base.tag()).map_err(bad)?;
    for role in Role::ALL {
        for (label, key) in base.keys(role) {
            if !named.contains(label.as_str()) {
                wanted = wanted.with_key(role, label, *key).map_err(bad)?;
            }
        }
    }
    for ((carrier, label), service) in base.services() {
        if !named.contains(label.as_str()) {
            wanted = wanted
                .with_service(carrier, label, service.clone())
                .map_err(bad)?;
        }
    }
    let persona = PersonaId::for_master(listed.controller());
    let mut device = local_device(root, None)?;
    let made = (|| {
        for entry in entries {
            let label = entry.label.as_bytes();
            if entry.author {
                let key = DeviceAuthor::new(&device, persona, label).map_err(bad)?;
                wanted = wanted
                    .with_key(Role::Author, &entry.label, key.public_key().to_bytes())
                    .map_err(bad)?;
            }
            if entry.carrier {
                let key = DeviceKeypair::carrier(&device, persona, label).map_err(bad)?;
                wanted = wanted
                    .with_key(Role::Carrier, &entry.label, key.public_key().to_bytes())
                    .map_err(bad)?;
            }
            if entry.agree {
                let key = DeviceAgreement::new(&device, persona, label).map_err(bad)?;
                wanted = wanted
                    .with_key(Role::Agree, &entry.label, key.public_key())
                    .map_err(bad)?;
            }
            for service in &entry.services {
                let listed = Service::new(service.kind.as_str(), service.endpoint.as_str());
                wanted = wanted
                    .with_service(&service.carrier, &entry.label, listed)
                    .map_err(bad)?;
            }
        }
        Ok(wanted)
    })();
    device.device_seed.zeroize();
    made
}
