// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A persona's signed documents in this wallet (persona document plan,
//! phase Pub): the persona document the master signs and this machine's
//! device document, built here from what custody itself derives (D34, D37)
//! and stored as the text that was signed. Callers own lock and admission
//! and supply the signing step and the clock.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use custody_wire::contract::DeviceEntry;
use insigne::document::device::{DeviceDocument, Service};
use insigne::document::persona::PersonaDocument;
use insigne::document::{Dated, Role, SignError, is_utc_seconds};
use personae::{
    DeviceAgreement, DeviceAuthor, DeviceDocumentKey, DeviceKeypair, PersonaId, device_tag,
};
use sporran::wallet_store::{
    device_document_path, list_device_documents, load_document, persona_document_path,
    save_document,
};
use zeroize::Zeroize;

use super::{local_device, storage};
use crate::Refusal;

/// What a publishing step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Published {
    /// The stored document already says this; no byte was written.
    Unchanged,
    /// A new document was signed and stored.
    Signed,
    /// The clock is not past the stored document's `created`; it stands and
    /// nothing was signed (D36).
    ClockBehind,
}

/// The time to sign with: given the `created` of the document being
/// replaced, a later time in UTC whole seconds, or `None` when the clock is
/// not past it.
pub type Clock<'a> = &'a dyn Fn(Option<&str>) -> Option<String>;

fn utc_seconds(time: SystemTime) -> Option<String> {
    let mut text = String::new();
    write!(text, "{}", humantime::format_rfc3339_seconds(time)).ok()?;
    is_utc_seconds(&text).then_some(text)
}

/// The system clock as a [`Clock`]. A document made within the second of
/// the one it replaces waits that second out, so the two never tie (D36).
#[must_use]
pub fn system_clock(held: Option<&str>) -> Option<String> {
    let mut now = utc_seconds(SystemTime::now())?;
    // The sleep runs on another clock than the one read, so the second may
    // not have turned when it returns: look again, a bounded number of times.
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

/// How often [`system_clock`] looks again while the second has not turned.
const SAME_SECOND_LOOKS: usize = 64;

/// This machine's tag and document key for `persona`, or `None` when it has
/// no device identity. A `device_label` mints the identity when none.
///
/// # Errors
///
/// `locked` when the identity is sealed, or a storage refusal.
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

fn invalid(_: insigne::document::PersonaError) -> Refusal {
    Refusal("document-invalid")
}

fn bad<E>(_: E) -> Refusal {
    Refusal("operation-or-scope")
}

/// The stored documents of `persona` as text, unchecked: its persona
/// document and every device document. Public, readable while locked.
///
/// # Errors
///
/// A storage refusal.
pub fn held(root: &Path, persona: PersonaId) -> Result<(Option<String>, Vec<String>), Refusal> {
    Ok((
        load_document(&persona_document_path(root, persona)).map_err(storage)?,
        list_device_documents(root, persona).map_err(storage)?,
    ))
}

/// The stored persona document of `master`, if it verifies under it.
pub(super) fn held_persona(root: &Path, master: &[u8; 32]) -> Result<Option<Dated<PersonaDocument>>, Refusal> {
    let path = persona_document_path(root, PersonaId::for_master(master));
    let text = load_document(&path).map_err(storage)?;
    Ok(text
        .and_then(|text| PersonaDocument::parse_signed(&text).ok())
        .filter(|held| held.document().controller() == master))
}

/// Bring `master`'s persona document up to date (D37): the purpose keys
/// (D35), every device the stored document lists, and this machine's own
/// tag and key. Signed through `sign` and stored only when the content
/// differs from the stored document's. Returns the document that stands.
///
/// # Errors
///
/// A storage refusal, `sign`'s refusal, `document-invalid` for content the
/// document type refuses, or `clock-behind` when there is no stored document
/// and the clock gives no time.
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

/// As [`publish_persona`], with every device to list or replace named: this
/// machine's own, and one being enrolled (D17, phase E3).
///
/// # Errors
///
/// As [`publish_persona`].
pub fn publish_persona_listing(
    root: &Path,
    master: &[u8; 32],
    purposes: &[(&str, [u8; 32])],
    devices: &[(&str, [u8; 32])],
    clock: Clock<'_>,
    sign: impl FnOnce(&[u8; 64]) -> Result<[u8; 64], Refusal>,
) -> Result<(PersonaDocument, Published), Refusal> {
    let held = held_persona(root, master)?;
    let mut wanted = PersonaDocument::new(*master);
    for (name, key) in purposes {
        wanted = wanted.with_purpose_key(name, *key).map_err(invalid)?;
    }
    // A device leaves only by being dropped on purpose: the ones listed
    // stay, but for a revoked device's (D50).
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

/// Take the persona document a pairing bundle carried, on the machine it
/// enrolled (phase E3). The document must verify, be `persona`'s, and list
/// `tag` with `key`. It is stored unless the one held is as new (D36), and
/// this machine's device document is then signed under whichever stands.
///
/// # Errors
///
/// `document-invalid`, `persona-not-enrolled` for another persona's
/// document, `device-not-listed`, `clock-behind` (D36), or a storage
/// refusal. A refusal before the store writes nothing.
pub fn adopt_persona(
    root: &Path,
    persona: PersonaId,
    text: &str,
    tag: &str,
    key: &DeviceDocumentKey,
    clock: Clock<'_>,
) -> Result<Published, Refusal> {
    let brought = PersonaDocument::parse_signed(text).map_err(invalid)?;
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
        Some(held) if held.created() >= brought.created() => held.into_document(),
        _ => {
            save_document(&persona_document_path(root, persona), text).map_err(storage)?;
            brought.into_document()
        },
    };
    if !lists(&listed) {
        return Err(Refusal("device-not-listed"));
    }
    publish_device(root, &listed, tag, key, |held| Ok(held.clone()), clock)
        .map(|(_, published)| published)
}

/// Take a persona document an app carried (persona document plan, P3c):
/// stored only where a document of the same persona is already held and
/// this one is later (D36). Returns the persona's master key and whether
/// it was stored.
///
/// # Errors
///
/// `document-invalid` for one that does not verify, or that shares the held
/// one's time with other content; `persona-not-held`; a storage refusal.
pub fn take_persona(root: &Path, text: &str) -> Result<([u8; 32], bool), Refusal> {
    let (master, stored) = weigh_persona(root, text)?;
    if stored {
        let path = persona_document_path(root, PersonaId::for_master(&master));
        save_document(&path, text).map_err(storage)?;
    }
    Ok((master, stored))
}

/// What [`take_persona`] would do with `text`, writing nothing: the
/// persona's master key, and whether the document would be stored.
///
/// # Errors
///
/// As [`take_persona`], but for storage on the write.
pub fn weigh_persona(root: &Path, text: &str) -> Result<([u8; 32], bool), Refusal> {
    let brought = PersonaDocument::parse_signed(text).map_err(invalid)?;
    let master = *brought.document().controller();
    let held = held_persona(root, &master)?.ok_or(Refusal("persona-not-held"))?;
    let stored = brought.replaces(&held).map_err(invalid)?;
    Ok((master, stored))
}

/// Whether the persona document held for `master` lists this machine: its
/// tag, under its own document key. `None` with no device identity.
///
/// # Errors
///
/// `locked` when the identity is sealed, or a storage refusal.
pub fn lists_this_machine(root: &Path, master: &[u8; 32]) -> Result<Option<bool>, Refusal> {
    let Some((tag, key)) = device_face(root, PersonaId::for_master(master), None)? else {
        return Ok(None);
    };
    let own = key.public_key().to_bytes();
    let held = held_persona(root, master)?;
    Ok(held.map(|held| held.document().device_key(&tag) == Some(&own)))
}

/// Bring this machine's device document under `listed` to what `change`
/// makes of the stored one (an empty one when none verifies), signed with
/// `key` and stored only when it differs. Returns the stored text.
///
/// # Errors
///
/// A storage refusal, `change`'s refusal, `device-not-listed` if `listed`
/// lacks `tag`, or `clock-behind` (D36).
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

/// `base` with every label `entries` names replaced by what it asks for
/// (D34, D39): custody derives each author, carrier and agreement key from
/// this machine's device seed and takes the services as given. A label named with nothing
/// is removed; labels not named keep what they hold.
///
/// # Errors
///
/// `operation-or-scope` for a label named twice or any name the document
/// type refuses, and the device identity's refusals.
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
