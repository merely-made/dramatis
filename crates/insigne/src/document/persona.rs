// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The persona document: the master's list of its devices' own keys.
//!
//! Its `id` is `urn:uuid:` version 5 over the master's `did:key` (D11, D14),
//! its `controller` that `did:key` (D10), and it lists one Ed25519 key per
//! device as `<id>#<tag>` under `assertionMethod`: the key that signs that
//! device's [`DeviceDocument`](super::device::DeviceDocument). The master
//! signs it, purpose `assertionMethod`.
//!
//! A `urn:uuid` id names no place to fetch from: retrieving either document
//! by its id always goes through the caller's resolver, never a lookup here.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::controlled::{
    KeyKind, PROOF_PURPOSE, check_context, from_multikey, head, insert_list, method, objects, only,
    read_method, read_references, references, string,
};
use super::did_key::{did_key, public_key_from_did_key, verification_method};
use super::names::check_tag;
use super::{
    CheckedDocument, Expectations, PersonaError, ProofOptions, SignError, SignedDocument, sign,
};

const MEMBERS: [&str; 5] = [
    "@context",
    "id",
    "controller",
    "verificationMethod",
    "assertionMethod",
];

/// A persona document: the master's key and each device's signing key by
/// tag. Built only through [`PersonaDocument::with_device`] or read from a
/// checked proof, so its invariants hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonaDocument {
    controller: [u8; 32],
    devices: BTreeMap<String, [u8; 32]>,
}

impl PersonaDocument {
    /// A document for the master's Ed25519 public key, listing no device.
    pub const fn new(controller: [u8; 32]) -> Self {
        Self {
            controller,
            devices: BTreeMap::new(),
        }
    }

    /// List a device's document-signing key under its tag.
    ///
    /// # Errors
    ///
    /// [`PersonaError::BadTag`], [`PersonaError::DuplicateTag`], or
    /// [`PersonaError::KeyOnTwoTags`].
    pub fn with_device(mut self, tag: &str, key: [u8; 32]) -> Result<Self, PersonaError> {
        check_tag(tag)?;
        if self.devices.contains_key(tag) {
            return Err(PersonaError::DuplicateTag(tag.into()));
        }
        if self.devices.values().any(|listed| *listed == key) {
            return Err(PersonaError::KeyOnTwoTags);
        }
        self.devices.insert(tag.into(), key);
        Ok(self)
    }

    /// The master's Ed25519 public key.
    pub const fn controller(&self) -> &[u8; 32] {
        &self.controller
    }

    /// The master's `did:key`, the document's `controller`.
    pub fn controller_did_key(&self) -> String {
        did_key(&self.controller)
    }

    /// `urn:uuid:` version 5 over the controller's `did:key`: the same
    /// value as the persona's wallet id ([`crate::persona_uuid`]).
    pub fn id(&self) -> String {
        crate::persona_uuid(&self.controller).urn().to_string()
    }

    /// Each device's signing key, by tag.
    pub const fn devices(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.devices
    }

    /// The signing key listed for `tag`.
    pub fn device_key(&self, tag: &str) -> Option<&[u8; 32]> {
        self.devices.get(tag)
    }

    /// The verification method URL of a device, `<id>#<tag>`.
    pub fn method_url(&self, tag: &str) -> String {
        format!("{}#{tag}", self.id())
    }

    /// The key a verification method URL names, if it is `<id>#<tag>` for a
    /// listed tag: the resolver a device document's check takes.
    pub fn resolve(&self, url: &str) -> Option<[u8; 32]> {
        self.tag_of(url)
            .and_then(|tag| self.device_key(tag))
            .copied()
    }

    /// The tag of a listed device's verification method URL.
    pub(crate) fn tag_of<'a>(&self, url: &'a str) -> Option<&'a str> {
        let tag = url.strip_prefix(&self.id())?.strip_prefix('#')?;
        self.devices.contains_key(tag).then_some(tag)
    }

    /// The unsigned document.
    pub fn to_object(&self) -> Map<String, Value> {
        let id = self.id();
        let mut object = head(&id, &self.controller_did_key());
        let methods = self
            .devices
            .iter()
            .map(|(tag, key)| method(&id, tag, KeyKind::Ed25519, key))
            .collect();
        insert_list(&mut object, "verificationMethod", methods);
        let named = references(&id, self.devices.keys());
        insert_list(&mut object, PROOF_PURPOSE, named);
        object
    }

    /// Sign the document with the master key, through `signer` as
    /// [`sign`] takes it, so custody keeps the key. `created` is
    /// an optional XML Schema `dateTimeStamp`.
    ///
    /// # Errors
    ///
    /// As [`sign`].
    pub fn sign<E>(
        &self,
        created: Option<String>,
        signer: impl FnOnce(&[u8; 64]) -> Result<[u8; 64], E>,
    ) -> Result<Map<String, Value>, SignError<E>> {
        let mut options = ProofOptions::new(verification_method(&self.controller), PROOF_PURPOSE);
        options.created = created;
        sign(self.to_object(), &options, signer)
    }

    /// Read and check a signed persona document from text.
    ///
    /// # Errors
    ///
    /// [`PersonaError::Proof`] if the envelope refuses it, then the errors
    /// of [`PersonaDocument::from_checked`].
    pub fn parse_signed(text: &str) -> Result<Self, PersonaError> {
        let checked = SignedDocument::parse(text)?.check(&Expectations::purpose(PROOF_PURPOSE))?;
        Self::from_checked(&checked)
    }

    /// Read a document whose proof has checked.
    ///
    /// # Errors
    ///
    /// The first refusal, in this order: purpose, members, `@context`,
    /// `controller`, signer, `id`, verification methods, `assertionMethod`.
    pub fn from_checked(checked: &CheckedDocument) -> Result<Self, PersonaError> {
        if checked.proof_purpose() != PROOF_PURPOSE {
            return Err(PersonaError::WrongPurpose);
        }
        let object = checked.document();
        only(object, &MEMBERS, PersonaError::UnknownMember)?;
        check_context(object)?;
        let controller = public_key_from_did_key(string(object, "controller")?)
            .map_err(|_| PersonaError::BadController)?;
        if checked.public_key() != &controller
            || checked.verification_method() != verification_method(&controller)
        {
            return Err(PersonaError::SignerNotController);
        }
        let mut document = Self::new(controller);
        let id = document.id();
        if string(object, "id")? != id {
            return Err(PersonaError::WrongId);
        }
        let mut listed = BTreeMap::new();
        for entry in objects(object, "verificationMethod")? {
            let (tag, multibase) = read_method(&id, entry)?;
            check_tag(tag)?;
            let key = from_multikey(KeyKind::Ed25519, multibase)
                .ok_or_else(|| PersonaError::BadMultikey(format!("{id}#{tag}")))?;
            document = document.with_device(tag, key)?;
            listed.insert(tag, false);
        }
        for (entry, tag) in read_references(object, &id, PROOF_PURPOSE)? {
            match listed.get_mut(tag) {
                None => return Err(PersonaError::DanglingReference(entry.into())),
                Some(true) => return Err(PersonaError::ReferencedTwice(entry.into())),
                Some(named) => *named = true,
            }
        }
        if let Some((tag, _)) = listed.iter().find(|(_, named)| !**named) {
            return Err(PersonaError::NotReferenced(format!("{id}#{tag}")));
        }
        Ok(document)
    }
}
