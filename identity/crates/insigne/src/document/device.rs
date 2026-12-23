use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::controlled::{
    KeyKind, PROOF_PURPOSE, check_context, fragment_of, from_multikey, head, insert_list, method,
    objects, only, read_method, read_references, references, string, uuid_urn,
};
use super::dated::{created_of, is_utc_seconds};
use super::names::{Role, check_carrier_name, check_label, fragment, split_fragment};
use super::persona::PersonaDocument;
use super::{
    CheckedDocument, Dated, DocumentError, Expectations, PersonaError, ProofOptions, SignError,
    SignedDocument, sign_with_key,
};

const MEMBERS: [&str; 8] = [
    "@context",
    "id",
    "controller",
    "verificationMethod",
    "assertionMethod",
    "authentication",
    "keyAgreement",
    "service",
];
const SERVICE_MEMBERS: [&str; 3] = ["id", "type", "serviceEndpoint"];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Service {
    kind: String,
    endpoint: String,
}

impl Service {
    pub fn new(kind: impl Into<String>, endpoint: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            endpoint: endpoint.into(),
        }
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceDocument {
    persona_id: String,
    tag: String,
    signing_key: [u8; 32],
    keys: BTreeMap<Role, BTreeMap<String, [u8; 32]>>,
    services: BTreeMap<(String, String), Service>,
}

impl super::Outranks for DeviceDocument {}

impl DeviceDocument {
    pub fn new(persona: &PersonaDocument, tag: &str) -> Result<Self, PersonaError> {
        let signing_key = *persona
            .device_key(tag)
            .ok_or_else(|| PersonaError::UnlistedTag(tag.into()))?;
        Ok(Self {
            persona_id: persona.id(),
            tag: tag.into(),
            signing_key,
            keys: BTreeMap::new(),
            services: BTreeMap::new(),
        })
    }

    pub fn with_key(
        mut self,
        role: Role,
        label: &str,
        key: [u8; 32],
    ) -> Result<Self, PersonaError> {
        check_label(label)?;
        self.claim(role.word(), label)?;
        let other = match role {
            Role::Author => Some(Role::Carrier),
            Role::Carrier => Some(Role::Author),
            Role::Agree => None,
        };
        if other.is_some_and(|other| self.keys(other).values().any(|held| *held == key)) {
            return Err(PersonaError::AuthorIsCarrier);
        }
        self.keys.entry(role).or_default().insert(label.into(), key);
        Ok(self)
    }

    pub fn with_service(
        mut self,
        carrier: &str,
        label: &str,
        service: Service,
    ) -> Result<Self, PersonaError> {
        check_carrier_name(carrier)?;
        check_label(label)?;
        self.claim(carrier, label)?;
        self.services
            .insert((carrier.into(), label.into()), service);
        Ok(self)
    }

    fn claim(&self, middle: &str, label: &str) -> Result<(), PersonaError> {
        let as_key =
            Role::from_word(middle).is_some_and(|role| self.keys(role).contains_key(label));
        let as_service = self.services.contains_key(&(middle.into(), label.into()));
        if as_key || as_service {
            return Err(PersonaError::DuplicateFragment(fragment(
                &self.tag, middle, label,
            )));
        }
        Ok(())
    }

    pub fn persona_id(&self) -> &str {
        &self.persona_id
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub const fn signing_key(&self) -> &[u8; 32] {
        &self.signing_key
    }

    pub fn method_url(&self) -> String {
        format!("{}#{}", self.persona_id, self.tag)
    }

    pub fn id(&self) -> String {
        uuid_urn(&self.method_url())
    }

    pub fn keys(&self, role: Role) -> &BTreeMap<String, [u8; 32]> {
        static EMPTY: BTreeMap<String, [u8; 32]> = BTreeMap::new();
        self.keys.get(&role).unwrap_or(&EMPTY)
    }

    pub const fn services(&self) -> &BTreeMap<(String, String), Service> {
        &self.services
    }

    pub fn to_object(&self) -> Map<String, Value> {
        let id = self.id();
        let mut object = head(&id, &self.persona_id);
        let mut methods = Vec::new();
        let mut named = Vec::new();
        for role in Role::ALL {
            let fragments: Vec<String> = self
                .keys(role)
                .keys()
                .map(|label| fragment(&self.tag, role.word(), label))
                .collect();
            for (name, key) in fragments.iter().zip(self.keys(role).values()) {
                methods.push(method(&id, name, key_kind(role), key));
            }
            named.push((role, references(&id, &fragments)));
        }
        insert_list(&mut object, "verificationMethod", methods);
        for (role, references) in named {
            insert_list(&mut object, role.relationship(), references);
        }
        let services = self
            .services
            .iter()
            .map(|((carrier, label), service)| {
                json!({
                    "id": format!("{id}#{}", fragment(&self.tag, carrier, label)),
                    "type": service.kind,
                    "serviceEndpoint": service.endpoint,
                })
            })
            .collect();
        insert_list(&mut object, "service", services);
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
        let mut options = ProofOptions::new(self.method_url(), PROOF_PURPOSE);
        options.created = Some(created.into());
        sign_with_key(self.to_object(), &options, &self.signing_key, signer)
    }

    pub fn parse_signed(
        persona: &PersonaDocument,
        text: &str,
    ) -> Result<Dated<Self>, PersonaError> {
        Self::read_signed(persona, &SignedDocument::parse(text)?)
    }

    pub(crate) fn read_signed(
        persona: &PersonaDocument,
        signed: &SignedDocument,
    ) -> Result<Dated<Self>, PersonaError> {
        let mut asked = String::new();
        let checked = signed
            .check_with(&Expectations::purpose(PROOF_PURPOSE), |url| {
                url.clone_into(&mut asked);
                persona.resolve(url)
            })
            .map_err(|error| match error {
                DocumentError::UnresolvedVerificationMethod => {
                    PersonaError::UnlistedSigner(asked.clone())
                },
                other => PersonaError::Proof(other),
            })?;
        let document = Self::from_checked(persona, &checked)?;
        Ok(Dated::new(document, created_of(&checked)?))
    }

    pub fn from_checked(
        persona: &PersonaDocument,
        checked: &CheckedDocument,
    ) -> Result<Self, PersonaError> {
        if checked.proof_purpose() != PROOF_PURPOSE {
            return Err(PersonaError::WrongPurpose);
        }
        created_of(checked)?;
        let url = checked.verification_method();
        let tag = persona
            .tag_of(url)
            .ok_or_else(|| PersonaError::UnlistedSigner(url.into()))?;
        let mut document = Self::new(persona, tag)?;
        if checked.public_key() != document.signing_key() {
            return Err(PersonaError::WrongSignerKey);
        }
        let object = checked.document();
        only(object, &MEMBERS, PersonaError::UnknownMember)?;
        check_context(object)?;
        if string(object, "controller")? != persona.id() {
            return Err(PersonaError::WrongController);
        }
        let id = document.id();
        if string(object, "id")? != id {
            return Err(PersonaError::WrongId);
        }
        let mut taken = BTreeSet::new();
        let mut methods: BTreeMap<&str, (Role, &str, [u8; 32], bool)> = BTreeMap::new();
        for entry in objects(object, "verificationMethod")? {
            let (name, multibase) = read_method(&id, entry)?;
            let whole = || format!("{id}#{name}");
            let (role, label) = own_parts(tag, &whole(), name)?;
            let role = Role::from_word(role).ok_or_else(|| PersonaError::UnknownRole(whole()))?;
            let key = from_multikey(key_kind(role), multibase)
                .ok_or_else(|| PersonaError::BadMultikey(whole()))?;
            if !taken.insert(name) {
                return Err(PersonaError::DuplicateFragment(name.into()));
            }
            methods.insert(name, (role, label, key, false));
        }
        let mut services = Vec::new();
        for entry in objects(object, "service")? {
            only(entry, &SERVICE_MEMBERS, PersonaError::UnknownServiceMember)?;
            let whole = string(entry, "id")?;
            let name = fragment_of(&id, whole)?;
            let (carrier, label) = own_parts(tag, whole, name)?;
            check_carrier_name(carrier)?;
            if !taken.insert(name) {
                return Err(PersonaError::DuplicateFragment(name.into()));
            }
            let service = Service::new(string(entry, "type")?, string(entry, "serviceEndpoint")?);
            services.push((carrier, label, service));
        }
        for role in Role::ALL {
            for (entry, name) in read_references(object, &id, role.relationship())? {
                let Some(method) = methods.get_mut(name) else {
                    return Err(PersonaError::DanglingReference(entry.into()));
                };
                if method.0 != role {
                    return Err(PersonaError::WrongRelationship(entry.into()));
                }
                if method.3 {
                    return Err(PersonaError::ReferencedTwice(entry.into()));
                }
                method.3 = true;
            }
        }
        if let Some((name, _)) = methods.iter().find(|(_, method)| !method.3) {
            return Err(PersonaError::NotReferenced(format!("{id}#{name}")));
        }
        for (role, label, key, _) in methods.into_values() {
            document = document.with_key(role, label, key)?;
        }
        for (carrier, label, service) in services {
            document = document.with_service(carrier, label, service)?;
        }
        Ok(document)
    }
}

const fn key_kind(role: Role) -> KeyKind {
    match role {
        Role::Author | Role::Carrier => KeyKind::Ed25519,
        Role::Agree => KeyKind::X25519,
    }
}

fn own_parts<'a>(tag: &str, id: &str, name: &'a str) -> Result<(&'a str, &'a str), PersonaError> {
    let (own, middle, label) = split_fragment(id, name)?;
    if own != tag {
        return Err(PersonaError::ForeignTag(id.into()));
    }
    Ok((middle, label))
}
