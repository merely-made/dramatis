use core::fmt;
use std::collections::BTreeSet;

use insigne::TypedKey;
use serde::{Deserialize, Serialize};

use crate::anchor::{Anchor, LocalId, PlcDid};
use crate::endpoint::Endpoint;
use crate::handle::Handle;
use crate::proof::KeyProof;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ContactTier {
    #[default]
    Kith,
    Kin,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootKey {
    pub key: TypedKey,
    pub proof: Option<KeyProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedKey {
    pub key: TypedKey,
    pub scope: String,
    pub root: TypedKey,
    pub proof: Option<KeyProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ContactRecord")]
pub struct Contact {
    pub petname: String,
    anchor: Anchor,
    root_line: Vec<RootKey>,
    attested: Vec<AttestedKey>,
    pub handles: Vec<Handle>,
    pub endpoints: Vec<Endpoint>,
    pub tier: ContactTier,
    pub last_contact_ms: Option<u64>,
    pub note: Option<String>,
}

#[derive(Deserialize)]
struct ContactRecord {
    petname: String,
    anchor: Anchor,
    root_line: Vec<RootKey>,
    attested: Vec<AttestedKey>,
    handles: Vec<Handle>,
    endpoints: Vec<Endpoint>,
    tier: ContactTier,
    last_contact_ms: Option<u64>,
    note: Option<String>,
}

impl TryFrom<ContactRecord> for Contact {
    type Error = ContactError;

    fn try_from(record: ContactRecord) -> Result<Self, ContactError> {
        let contact = Self {
            petname: record.petname,
            anchor: record.anchor,
            root_line: record.root_line,
            attested: record.attested,
            handles: record.handles,
            endpoints: record.endpoints,
            tier: record.tier,
            last_contact_ms: record.last_contact_ms,
            note: record.note,
        };
        contact.check()?;
        Ok(contact)
    }
}

impl Contact {
    pub fn new(petname: impl Into<String>, key: TypedKey) -> Self {
        Self::started(petname, Anchor::Key(key), Some(key))
    }

    pub fn new_plc(petname: impl Into<String>, did: PlcDid, signing_key: TypedKey) -> Self {
        Self::started(petname, Anchor::Plc(did), Some(signing_key))
    }

    pub fn new_local(petname: impl Into<String>, id: LocalId) -> Self {
        Self::started(petname, Anchor::Local(id), None)
    }

    fn started(petname: impl Into<String>, anchor: Anchor, first: Option<TypedKey>) -> Self {
        Self {
            petname: petname.into(),
            anchor,
            root_line: first
                .map(|key| RootKey { key, proof: None })
                .into_iter()
                .collect(),
            attested: Vec::new(),
            handles: Vec::new(),
            endpoints: Vec::new(),
            tier: ContactTier::default(),
            last_contact_ms: None,
            note: None,
        }
    }

    fn check(&self) -> Result<(), ContactError> {
        match &self.anchor {
            Anchor::Key(anchor) => match self.root_line.first() {
                None => return Err(ContactError::Rootless),
                Some(first) if first.key != *anchor => return Err(ContactError::AnchorNotFirst),
                Some(_) => {},
            },
            Anchor::Plc(_) if self.root_line.is_empty() => return Err(ContactError::Rootless),
            Anchor::Plc(_) | Anchor::Local(_) => {},
        }
        let mut seen = BTreeSet::new();
        let keys = self.root_line.iter().map(|root| &root.key);
        for key in keys.chain(self.attested.iter().map(|attested| &attested.key)) {
            if !seen.insert(key) {
                return Err(ContactError::DuplicateKey);
            }
        }
        if self
            .attested
            .iter()
            .any(|attested| !self.on_root_line(&attested.root))
        {
            return Err(ContactError::UnknownRoot);
        }
        for (index, root) in self.root_line.iter().enumerate() {
            let previous = index.checked_sub(1).map(|i| &self.root_line[i].key);
            if root
                .proof
                .as_ref()
                .is_some_and(|proof| !proof.binds(&root.key, previous))
            {
                return Err(ContactError::ProofMismatch);
            }
        }
        if self.attested.iter().any(|attested| {
            attested
                .proof
                .as_ref()
                .is_some_and(|proof| !proof.binds(&attested.key, Some(&attested.root)))
        }) {
            return Err(ContactError::ProofMismatch);
        }
        Ok(())
    }

    pub fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    pub fn root(&self) -> Option<&TypedKey> {
        self.root_line.last().map(|root| &root.key)
    }

    pub fn root_line(&self) -> &[RootKey] {
        &self.root_line
    }

    pub fn attested(&self) -> &[AttestedKey] {
        &self.attested
    }

    pub fn keys_for<'a>(&'a self, scope: &'a str) -> impl Iterator<Item = &'a TypedKey> + 'a {
        self.attested
            .iter()
            .filter(move |attested| attested.scope == scope)
            .map(|attested| &attested.key)
    }

    pub fn knows_key(&self, key: &TypedKey) -> bool {
        self.on_root_line(key) || self.attested.iter().any(|attested| attested.key == *key)
    }

    fn on_root_line(&self, key: &TypedKey) -> bool {
        self.root_line.iter().any(|root| root.key == *key)
    }

    pub fn rotate_to(
        &mut self,
        key: TypedKey,
        proof: Option<KeyProof>,
    ) -> Result<bool, ContactError> {
        if self.knows_key(&key) {
            return proof.map_or(Ok(false), |proof| self.prove(&key, proof));
        }
        if proof
            .as_ref()
            .is_some_and(|proof| !proof.binds(&key, self.root()))
        {
            return Err(ContactError::ProofMismatch);
        }
        self.root_line.push(RootKey { key, proof });
        Ok(true)
    }

    pub fn prove(&mut self, key: &TypedKey, proof: KeyProof) -> Result<bool, ContactError> {
        let unproven = |root: &RootKey| root.key == *key && root.proof.is_none();
        let Some(index) = self.root_line.iter().position(unproven) else {
            return Ok(false);
        };
        let previous = index.checked_sub(1).map(|i| &self.root_line[i].key);
        if !proof.binds(key, previous) {
            return Err(ContactError::ProofMismatch);
        }
        self.root_line[index].proof = Some(proof);
        Ok(true)
    }

    pub fn attest(
        &mut self,
        key: TypedKey,
        scope: impl Into<String>,
        root: TypedKey,
        proof: Option<KeyProof>,
    ) -> Result<bool, AttestError> {
        if !self.on_root_line(&root) {
            return Err(AttestError::UnknownRoot);
        }
        if self.on_root_line(&key) {
            return Err(AttestError::IsRoot);
        }
        if self.attested.iter().any(|attested| attested.key == key) {
            return Ok(false);
        }
        if proof
            .as_ref()
            .is_some_and(|proof| !proof.binds(&key, Some(&root)))
        {
            return Err(AttestError::ProofMismatch);
        }
        self.attested.push(AttestedKey {
            key,
            scope: scope.into(),
            root,
            proof,
        });
        Ok(true)
    }

    pub fn with_handle(mut self, handle: Handle) -> Self {
        self.handles.push(handle);
        self
    }

    pub fn with_endpoint(mut self, endpoint: Endpoint) -> Self {
        self.endpoints.push(endpoint);
        self
    }

    pub fn with_tier(mut self, tier: ContactTier) -> Self {
        self.tier = tier;
        self
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    pub fn reachable(&self) -> impl Iterator<Item = &Endpoint> {
        self.endpoints
            .iter()
            .filter(|endpoint| endpoint.is_usable())
    }

    pub fn has_alarm(&self) -> bool {
        self.endpoints
            .iter()
            .any(|endpoint| endpoint.trust.is_alarming())
            || self
                .handles
                .iter()
                .any(|handle| handle.binding.is_alarming())
            || self
                .root_line
                .iter()
                .skip(1)
                .any(|root| root.proof.is_none())
    }

    pub fn find_handle(&self, query: &str) -> Option<&Handle> {
        self.handles.iter().find(|handle| handle.matches(query))
    }

    pub fn find_endpoint(&self, address: &str) -> Option<&Endpoint> {
        self.endpoints
            .iter()
            .find(|endpoint| endpoint.address == address)
    }

    pub fn mark_contacted(&mut self, now_ms: u64) {
        if self.last_contact_ms.is_none_or(|last| now_ms > last) {
            self.last_contact_ms = Some(now_ms);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactError {
    Rootless,
    AnchorNotFirst,
    UnknownRoot,
    DuplicateKey,
    ProofMismatch,
}

impl fmt::Display for ContactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rootless => "a contact is key-rooted: a key or did:plc anchor needs a key",
            Self::AnchorNotFirst => "a key-anchored contact's root line must start with its anchor",
            Self::UnknownRoot => "an attested key names a root this contact does not hold",
            Self::DuplicateKey => "a key appears twice in one contact",
            Self::ProofMismatch => "a retained proof names a different key or root",
        })
    }
}

impl core::error::Error for ContactError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestError {
    UnknownRoot,
    IsRoot,
    ProofMismatch,
}

impl fmt::Display for AttestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownRoot => "the attesting key is not one of this contact's roots",
            Self::IsRoot => "the key is already one of this contact's roots",
            Self::ProofMismatch => "a retained proof names a different key or root",
        })
    }
}

impl core::error::Error for AttestError {}

#[cfg(test)]
#[path = "contact_tests.rs"]
mod tests;
