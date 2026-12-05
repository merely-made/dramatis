// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! What the persona and device documents share as controlled identifier
//! documents (W3C Controlled Identifiers v1.0): the context, the
//! name-based ids, Multikey values, and strict reading of members.
//!
//! Each verification method's `controller` is its own document's `id`, and
//! its `id` is absolute, `<document id>#<fragment>`, after §3.3 Retrieve
//! Verification Method:
//! - step 9, "If the absolute URL value of verificationMethod.id does not
//!   equal vmIdentifier, an error MUST be raised";
//! - step 10, "If the absolute URL value of verificationMethod.controller
//!   does not equal controllerDocumentUrl, an error MUST be raised", where
//!   `controllerDocumentUrl` is the method's URL without its fragment.

use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::PersonaError;

/// The two `@context` values, in order: the second defines the proof's terms,
/// which the first, being `@protected`, does not.
pub const CONTEXT: [&str; 2] = [
    "https://www.w3.org/ns/cid/v1",
    "https://w3id.org/security/data-integrity/v2",
];

/// The proof purpose of both documents, and the relationship a signing key
/// is listed under (persona document ruling: "assertionMethod").
pub const PROOF_PURPOSE: &str = "assertionMethod";

const MULTIKEY: &str = "Multikey";
const METHOD_MEMBERS: [&str; 4] = ["id", "type", "controller", "publicKeyMultibase"];

/// `urn:uuid:` version 5 under RFC 9562's URL namespace,
/// `6ba7b811-9dad-11d1-80b4-00c04fd430c8` (D11, D14).
pub fn uuid_urn(name: &str) -> String {
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes())
        .urn()
        .to_string()
}

/// The two Multikey families these documents hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyKind {
    /// `0xed01`.
    Ed25519,
    /// `0xec01`, the multicodec table's `x25519-pub`; Controlled Identifiers
    /// lists no X25519 header.
    X25519,
}

impl KeyKind {
    const fn prefix(self) -> [u8; 2] {
        match self {
            Self::Ed25519 => [0xed, 0x01],
            Self::X25519 => [0xec, 0x01],
        }
    }
}

/// A 32-byte key as a Multikey value, `z` and base58-btc.
pub(crate) fn multikey(kind: KeyKind, key: &[u8; 32]) -> String {
    let mut bytes = kind.prefix().to_vec();
    bytes.extend_from_slice(key);
    format!("z{}", bs58::encode(bytes).into_string())
}

/// The key bytes of a Multikey value of `kind`, or `None`.
pub(crate) fn from_multikey(kind: KeyKind, text: &str) -> Option<[u8; 32]> {
    let bytes = bs58::decode(text.strip_prefix('z')?).into_vec().ok()?;
    let key = bytes.strip_prefix(&kind.prefix())?;
    key.try_into().ok()
}

/// A verification method entry.
pub(crate) fn method(document_id: &str, fragment: &str, kind: KeyKind, key: &[u8; 32]) -> Value {
    json!({
        "id": format!("{document_id}#{fragment}"),
        "type": MULTIKEY,
        "controller": document_id,
        "publicKeyMultibase": multikey(kind, key),
    })
}

/// A list of references, `<document id>#<fragment>`.
pub(crate) fn references<'a>(
    document_id: &str,
    fragments: impl IntoIterator<Item = &'a String>,
) -> Vec<Value> {
    fragments
        .into_iter()
        .map(|fragment| Value::String(format!("{document_id}#{fragment}")))
        .collect()
}

/// Insert `list` under `name` unless it is empty.
pub(crate) fn insert_list(object: &mut Map<String, Value>, name: &str, list: Vec<Value>) {
    if !list.is_empty() {
        object.insert(name.into(), Value::Array(list));
    }
}

/// The context and id every document opens with.
pub(crate) fn head(id: &str, controller: &str) -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("@context".into(), json!(CONTEXT));
    object.insert("id".into(), id.into());
    object.insert("controller".into(), controller.into());
    object
}

/// Refuse any member of `object` outside `allowed`.
pub(crate) fn only(
    object: &Map<String, Value>,
    allowed: &[&str],
    refuse: fn(String) -> PersonaError,
) -> Result<(), PersonaError> {
    match object.keys().find(|name| !allowed.contains(&name.as_str())) {
        Some(name) => Err(refuse(name.clone())),
        None => Ok(()),
    }
}

/// `@context` must be exactly [`CONTEXT`].
pub(crate) fn check_context(object: &Map<String, Value>) -> Result<(), PersonaError> {
    if object.get("@context") == Some(&json!(CONTEXT)) {
        Ok(())
    } else {
        Err(PersonaError::WrongContext)
    }
}

pub(crate) fn string<'a>(
    object: &'a Map<String, Value>,
    name: &'static str,
) -> Result<&'a str, PersonaError> {
    match object.get(name) {
        None => Err(PersonaError::Missing(name)),
        Some(Value::String(text)) => Ok(text),
        Some(_) => Err(PersonaError::NotAString(name)),
    }
}

/// A list member; absent reads as empty.
pub(crate) fn list<'a>(
    object: &'a Map<String, Value>,
    name: &'static str,
) -> Result<&'a [Value], PersonaError> {
    match object.get(name) {
        None => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(PersonaError::NotAnArray(name)),
    }
}

/// The entries of a list of objects.
pub(crate) fn objects<'a>(
    object: &'a Map<String, Value>,
    name: &'static str,
) -> Result<Vec<&'a Map<String, Value>>, PersonaError> {
    list(object, name)?
        .iter()
        .map(|item| item.as_object().ok_or(PersonaError::NotAnObject(name)))
        .collect()
}

/// A verification method read from `entry`: its fragment and its
/// `publicKeyMultibase`, after checking members, `type` and `controller`.
pub(crate) fn read_method<'a>(
    document_id: &str,
    entry: &'a Map<String, Value>,
) -> Result<(&'a str, &'a str), PersonaError> {
    only(entry, &METHOD_MEMBERS, PersonaError::UnknownMethodMember)?;
    let id = string(entry, "id")?;
    let fragment = fragment_of(document_id, id)?;
    if string(entry, "type")? != MULTIKEY {
        return Err(PersonaError::WrongKeyType(id.into()));
    }
    if string(entry, "controller")? != document_id {
        return Err(PersonaError::WrongMethodController(id.into()));
    }
    Ok((fragment, string(entry, "publicKeyMultibase")?))
}

/// The fragment of an absolute id under `document_id`.
pub(crate) fn fragment_of<'a>(document_id: &str, id: &'a str) -> Result<&'a str, PersonaError> {
    id.strip_prefix(document_id)
        .and_then(|rest| rest.strip_prefix('#'))
        .ok_or_else(|| PersonaError::BadFragment(id.into()))
}

/// The entries a relationship names, each with its fragment under
/// `document_id`. Whether each names a method of the right role, once, is
/// the caller's to check.
pub(crate) fn read_references<'a>(
    object: &'a Map<String, Value>,
    document_id: &str,
    relationship: &'static str,
) -> Result<Vec<(&'a str, &'a str)>, PersonaError> {
    list(object, relationship)?
        .iter()
        .map(|entry| {
            let entry = entry
                .as_str()
                .ok_or(PersonaError::NotAReference(relationship))?;
            let fragment = entry
                .strip_prefix(document_id)
                .and_then(|rest| rest.strip_prefix('#'))
                .ok_or_else(|| PersonaError::DanglingReference(entry.into()))?;
            Ok((entry, fragment))
        })
        .collect()
}
