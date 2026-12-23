use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::controlled::{
    KeyKind, PROOF_PURPOSE, check_context, from_multikey, head, insert_list, method, objects, only,
    read_method, read_references, references, string,
};
use super::dated::{created_of, is_utc_seconds};
use super::did_key::{did_key, public_key_from_did_key, verification_method};
use super::names::{check_purpose_name, check_tag};
use super::root::{RootRecord, SignedRoot};
use super::{
    CheckedDocument, Dated, DocumentError, Expectations, Outranks, PersonaError, ProofOptions,
    SignError, SignedDocument, sign, sign_with_key,
};

const ROOT_RECORD: &str = "rootRecord";

const MEMBERS: [&str; 6] = [
    "@context",
    "id",
    "controller",
    "verificationMethod",
    "assertionMethod",
    ROOT_RECORD,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonaDocument {
    controller: [u8; 32],
    root: Option<SignedRoot>,
    devices: BTreeMap<String, [u8; 32]>,
    purposes: BTreeMap<String, [u8; 32]>,
}

impl Outranks for PersonaDocument {
    fn outranks(&self, held: &Self) -> Result<Option<bool>, PersonaError> {
        match (&self.root, &held.root) {
            (None, None) => Ok(None),
            (Some(_), None) => Ok(Some(true)),
            (None, Some(_)) => Err(PersonaError::UnderARoot),
            (Some(brought), Some(kept)) if brought.record() == kept.record() => Ok(None),
            (Some(brought), Some(kept)) => match brought.replaces(kept)? {
                true => Ok(Some(true)),
                false => Err(PersonaError::RootReplaced),
            },
        }
    }
}

impl PersonaDocument {
    pub const fn new(controller: [u8; 32]) -> Self {
        Self {
            controller,
            root: None,
            devices: BTreeMap::new(),
            purposes: BTreeMap::new(),
        }
    }

    pub fn under(root: &SignedRoot) -> Self {
        let mut document = Self::new(*root.record().persona());
        document.root = Some(root.clone());
        document
    }

    pub fn with_device(mut self, tag: &str, key: [u8; 32]) -> Result<Self, PersonaError> {
        check_tag(tag)?;
        if self.devices.contains_key(tag) {
            return Err(PersonaError::DuplicateTag(tag.into()));
        }
        if self.devices.values().any(|listed| *listed == key) {
            return Err(PersonaError::KeyOnTwoTags);
        }
        if self.purposes.values().any(|listed| *listed == key) {
            return Err(PersonaError::KeyListedTwice);
        }
        self.devices.insert(tag.into(), key);
        Ok(self)
    }

    pub fn with_purpose_key(mut self, name: &str, key: [u8; 32]) -> Result<Self, PersonaError> {
        check_purpose_name(name)?;
        if self.purposes.contains_key(name) {
            return Err(PersonaError::DuplicatePurpose(name.into()));
        }
        let listed = self.devices.values().chain(self.purposes.values());
        if listed.into_iter().any(|listed| *listed == key) {
            return Err(PersonaError::KeyListedTwice);
        }
        self.purposes.insert(name.into(), key);
        Ok(self)
    }

    pub const fn controller(&self) -> &[u8; 32] {
        &self.controller
    }

    pub const fn root(&self) -> Option<&SignedRoot> {
        self.root.as_ref()
    }

    fn record(&self) -> Option<&RootRecord> {
        self.root.as_ref().map(SignedRoot::record)
    }

    pub const fn signing_key(&self) -> &[u8; 32] {
        match &self.root {
            Some(root) => root.record().root(),
            None => &self.controller,
        }
    }

    pub fn controller_did_key(&self) -> String {
        did_key(&self.controller)
    }

    pub fn id(&self) -> String {
        crate::persona_uuid(&self.controller).urn().to_string()
    }

    pub const fn devices(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.devices
    }

    pub fn device_key(&self, tag: &str) -> Option<&[u8; 32]> {
        self.devices.get(tag)
    }

    pub const fn purpose_keys(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.purposes
    }

    pub fn purpose_key(&self, name: &str) -> Option<&[u8; 32]> {
        self.purposes.get(name)
    }

    pub fn method_url(&self, fragment: &str) -> String {
        format!("{}#{fragment}", self.id())
    }

    pub fn resolve(&self, url: &str) -> Option<[u8; 32]> {
        self.tag_of(url)
            .and_then(|tag| self.device_key(tag))
            .copied()
    }

    pub(crate) fn tag_of<'a>(&self, url: &'a str) -> Option<&'a str> {
        let tag = url.strip_prefix(&self.id())?.strip_prefix('#')?;
        self.devices.contains_key(tag).then_some(tag)
    }

    pub fn to_object(&self) -> Map<String, Value> {
        let id = self.id();
        let controller = match self.record() {
            Some(record) => record.id(),
            None => self.controller_did_key(),
        };
        let mut object = head(&id, &controller);
        let listed = || self.devices.iter().chain(&self.purposes);
        let methods = listed()
            .map(|(fragment, key)| method(&id, fragment, KeyKind::Ed25519, key))
            .collect();
        insert_list(&mut object, "verificationMethod", methods);
        let named = references(&id, listed().map(|(fragment, _)| fragment));
        insert_list(&mut object, PROOF_PURPOSE, named);
        if let Some(root) = &self.root {
            object.insert(ROOT_RECORD.into(), root.object().clone().into());
        }
        object
    }

    pub fn sign<E>(
        &self,
        created: &str,
        signer: impl FnOnce(&[u8; 64]) -> Result<[u8; 64], E>,
    ) -> Result<Map<String, Value>, SignError<E>> {
        if !is_utc_seconds(created) {
            return Err(DocumentError::InvalidCreated.into());
        }
        let url = match self.record() {
            Some(record) => record.method_url(),
            None => verification_method(&self.controller),
        };
        let mut options = ProofOptions::new(url, PROOF_PURPOSE);
        options.created = Some(created.into());
        match self.record() {
            Some(record) => sign_with_key(self.to_object(), &options, record.root(), signer),
            None => sign(self.to_object(), &options, signer),
        }
    }

    pub fn parse_signed(text: &str) -> Result<Dated<Self>, PersonaError> {
        let signed = SignedDocument::parse(text)?;
        match signed.as_object().get(ROOT_RECORD) {
            None => {
                let checked = signed.check(&Expectations::purpose(PROOF_PURPOSE))?;
                let document = Self::from_checked(&checked)?;
                Ok(Dated::new(document, created_of(&checked)?))
            },
            Some(Value::Object(root)) => {
                Self::read_under(&signed, &SignedRoot::from_object(root.clone())?)
            },
            Some(_) => Err(PersonaError::NotAnObject(ROOT_RECORD)),
        }
    }

    fn read_under(signed: &SignedDocument, root: &SignedRoot) -> Result<Dated<Self>, PersonaError> {
        let record = root.record();
        let url = record.method_url();
        let checked = signed.check_with(&Expectations::purpose(PROOF_PURPOSE), |asked| {
            (asked == url).then_some(*record.root())
        })?;
        let object = checked_object(&checked)?;
        if string(object, "controller")? != record.id() {
            return Err(PersonaError::WrongController);
        }
        let document = Self::under(root).read_listing(object)?;
        Ok(Dated::new(document, created_of(&checked)?))
    }

    pub fn from_checked(checked: &CheckedDocument) -> Result<Self, PersonaError> {
        let object = checked_object(checked)?;
        if object.contains_key(ROOT_RECORD) {
            return Err(PersonaError::UnderARoot);
        }
        let controller = public_key_from_did_key(string(object, "controller")?)
            .map_err(|_| PersonaError::BadController)?;
        if checked.public_key() != &controller
            || checked.verification_method() != verification_method(&controller)
        {
            return Err(PersonaError::SignerNotController);
        }
        Self::new(controller).read_listing(object)
    }

    fn read_listing(self, object: &Map<String, Value>) -> Result<Self, PersonaError> {
        let mut document = self;
        let id = document.id();
        if string(object, "id")? != id {
            return Err(PersonaError::WrongId);
        }
        let mut listed = BTreeMap::new();
        for entry in objects(object, "verificationMethod")? {
            let (fragment, multibase) = read_method(&id, entry)?;
            let key = from_multikey(KeyKind::Ed25519, multibase)
                .ok_or_else(|| PersonaError::BadMultikey(format!("{id}#{fragment}")))?;
            document = if check_tag(fragment).is_ok() {
                document.with_device(fragment, key)?
            } else {
                document.with_purpose_key(fragment, key)?
            };
            listed.insert(fragment, false);
        }
        for (entry, fragment) in read_references(object, &id, PROOF_PURPOSE)? {
            match listed.get_mut(fragment) {
                None => return Err(PersonaError::DanglingReference(entry.into())),
                Some(true) => return Err(PersonaError::ReferencedTwice(entry.into())),
                Some(named) => *named = true,
            }
        }
        if let Some((fragment, _)) = listed.iter().find(|(_, named)| !**named) {
            return Err(PersonaError::NotReferenced(format!("{id}#{fragment}")));
        }
        Ok(document)
    }
}

fn checked_object(checked: &CheckedDocument) -> Result<&Map<String, Value>, PersonaError> {
    if checked.proof_purpose() != PROOF_PURPOSE {
        return Err(PersonaError::WrongPurpose);
    }
    created_of(checked)?;
    let object = checked.document();
    only(object, &MEMBERS, PersonaError::UnknownMember)?;
    check_context(object)?;
    Ok(object)
}
