use serde_json::{Map, Value};

use super::controlled::{
    KeyKind, PROOF_PURPOSE, check_context, from_multikey, head, insert_list, method, objects, only,
    read_method, read_references, string, uuid_urn,
};
use super::dated::{created_of, is_utc_seconds};
use super::did_key::{did_key, public_key_from_did_key, verification_method};
use super::{
    CheckedDocument, Dated, DocumentError, Expectations, Outranks, PersonaError, ProofOptions,
    SignError, SignedDocument, sign,
};

const ROOT: &str = "root";

const MEMBERS: [&str; 5] = [
    "@context",
    "id",
    "controller",
    "verificationMethod",
    "assertionMethod",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootRecord {
    persona: [u8; 32],
    root: [u8; 32],
}

impl Outranks for RootRecord {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRoot {
    read: Dated<RootRecord>,
    signed: Map<String, Value>,
}

impl SignedRoot {
    pub fn parse(text: &str) -> Result<Self, PersonaError> {
        Self::read(SignedDocument::parse(text)?)
    }

    pub fn from_object(signed: Map<String, Value>) -> Result<Self, PersonaError> {
        Self::read(SignedDocument::from_object(signed)?)
    }

    fn read(signed: SignedDocument) -> Result<Self, PersonaError> {
        Ok(Self {
            read: RootRecord::read_signed(&signed)?,
            signed: signed.as_object().clone(),
        })
    }

    pub const fn record(&self) -> &RootRecord {
        self.read.document()
    }

    pub fn created(&self) -> &str {
        self.read.created()
    }

    pub const fn object(&self) -> &Map<String, Value> {
        &self.signed
    }

    pub fn replaces(&self, held: &Self) -> Result<bool, PersonaError> {
        self.read.replaces(&held.read)
    }
}

impl std::fmt::Display for SignedRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", Value::Object(self.signed.clone()))
    }
}

impl RootRecord {
    pub fn new(persona: [u8; 32], root: [u8; 32]) -> Result<Self, PersonaError> {
        if persona == root {
            return Err(PersonaError::RootIsPersona);
        }
        Ok(Self { persona, root })
    }

    pub const fn persona(&self) -> &[u8; 32] {
        &self.persona
    }

    pub const fn root(&self) -> &[u8; 32] {
        &self.root
    }

    pub fn id(&self) -> String {
        uuid_urn(&format!(
            "{}#{ROOT}",
            crate::persona_uuid(&self.persona).urn()
        ))
    }

    pub fn method_url(&self) -> String {
        format!("{}#{ROOT}", self.id())
    }

    pub fn to_object(&self) -> Map<String, Value> {
        let id = self.id();
        let mut object = head(&id, &did_key(&self.persona));
        let entry = method(&id, ROOT, KeyKind::Ed25519, &self.root);
        insert_list(&mut object, "verificationMethod", vec![entry]);
        insert_list(&mut object, PROOF_PURPOSE, vec![self.method_url().into()]);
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
        let mut options = ProofOptions::new(verification_method(&self.persona), PROOF_PURPOSE);
        options.created = Some(created.into());
        sign(self.to_object(), &options, signer)
    }

    pub fn parse_signed(text: &str) -> Result<Dated<Self>, PersonaError> {
        Self::read_signed(&SignedDocument::parse(text)?)
    }

    fn read_signed(signed: &SignedDocument) -> Result<Dated<Self>, PersonaError> {
        let checked = signed.check(&Expectations::purpose(PROOF_PURPOSE))?;
        let record = Self::from_checked(&checked)?;
        Ok(Dated::new(record, created_of(&checked)?))
    }

    pub fn from_checked(checked: &CheckedDocument) -> Result<Self, PersonaError> {
        if checked.proof_purpose() != PROOF_PURPOSE {
            return Err(PersonaError::WrongPurpose);
        }
        created_of(checked)?;
        let object = checked.document();
        only(object, &MEMBERS, PersonaError::UnknownMember)?;
        check_context(object)?;
        let persona = public_key_from_did_key(string(object, "controller")?)
            .map_err(|_| PersonaError::BadController)?;
        if checked.public_key() != &persona
            || checked.verification_method() != verification_method(&persona)
        {
            return Err(PersonaError::SignerNotController);
        }
        let id = string(object, "id")?;
        let methods = objects(object, "verificationMethod")?;
        let [entry] = methods.as_slice() else {
            return Err(PersonaError::NotOneRoot);
        };
        let (fragment, multibase) = read_method(id, entry)?;
        let named = read_references(object, id, PROOF_PURPOSE)?;
        if fragment != ROOT || !matches!(named.as_slice(), [(_, ROOT)]) {
            return Err(PersonaError::NotOneRoot);
        }
        let root = from_multikey(KeyKind::Ed25519, multibase)
            .ok_or_else(|| PersonaError::BadMultikey(format!("{id}#{ROOT}")))?;
        let record = Self::new(persona, root)?;
        if id != record.id() {
            return Err(PersonaError::WrongId);
        }
        Ok(record)
    }
}
