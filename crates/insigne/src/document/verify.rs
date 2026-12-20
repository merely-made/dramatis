use serde_json::{Map, Value};

use super::datetime::is_date_time_stamp;
use super::did_key::{did_key, public_key_from_verification_method};
use super::json::{parse_object, refuse_numbers};
use super::suite::{configure, hash, transform, verify_signature};
use super::{DocumentError, PROOF_TYPE};
use crate::key::TypedKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expectations<'a> {
    pub proof_purpose: &'a str,
    pub domain: Option<&'a str>,
    pub challenge: Option<&'a str>,
}

impl<'a> Expectations<'a> {
    pub fn purpose(proof_purpose: &'a str) -> Self {
        Self {
            proof_purpose,
            domain: None,
            challenge: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDocument {
    object: Map<String, Value>,
}

impl SignedDocument {
    pub fn parse(text: &str) -> Result<Self, DocumentError> {
        parse_object(text).map(|object| Self { object })
    }

    pub fn from_object(object: Map<String, Value>) -> Result<Self, DocumentError> {
        refuse_numbers(&object)?;
        Ok(Self { object })
    }

    pub fn as_object(&self) -> &Map<String, Value> {
        &self.object
    }

    pub fn check(&self, expected: &Expectations<'_>) -> Result<CheckedDocument, DocumentError> {
        self.check_resolving(expected, public_key_from_verification_method)
    }

    pub fn check_with(
        &self,
        expected: &Expectations<'_>,
        resolve: impl FnOnce(&str) -> Option<[u8; 32]>,
    ) -> Result<CheckedDocument, DocumentError> {
        self.check_resolving(expected, |url| {
            resolve(url).ok_or(DocumentError::UnresolvedVerificationMethod)
        })
    }

    fn check_resolving(
        &self,
        expected: &Expectations<'_>,
        resolve: impl FnOnce(&str) -> Result<[u8; 32], DocumentError>,
    ) -> Result<CheckedDocument, DocumentError> {
        let proof = match self.object.get("proof") {
            Some(Value::Object(proof)) => proof,
            Some(Value::Array(_)) => return Err(DocumentError::ProofIsArray),
            Some(_) => return Err(DocumentError::ProofNotObject),
            None => return Err(DocumentError::ProofMissing),
        };
        check_proof_fields(proof, expected)?;
        let mut unsecured = self.object.clone();
        unsecured.remove("proof");
        let mut options = proof.clone();
        let proof_value = options
            .remove("proofValue")
            .ok_or(DocumentError::MissingProofValue)?;
        let signature = decode_proof_value(&proof_value)?;
        if let Some(context) = options.get("@context") {
            if !starts_with(unsecured.get("@context"), context) {
                return Err(DocumentError::ContextMismatch);
            }
            unsecured.insert("@context".into(), context.clone());
        }
        let verification_method = string(proof, "verificationMethod")?;
        let public_key = resolve(verification_method)?;
        let transformed = transform(&unsecured, &options)?;
        let configuration = configure(&options)?;
        let hash_data = hash(&transformed, &configuration);
        if !verify_signature(&public_key, &signature, &hash_data)? {
            return Err(DocumentError::BadSignature);
        }
        Ok(CheckedDocument {
            verification_method: verification_method.into(),
            proof_purpose: expected.proof_purpose.into(),
            created: optional_string(proof, "created")?.map(Into::into),
            document: unsecured,
            public_key,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedDocument {
    document: Map<String, Value>,
    public_key: [u8; 32],
    verification_method: String,
    proof_purpose: String,
    created: Option<String>,
}

impl CheckedDocument {
    pub fn document(&self) -> &Map<String, Value> {
        &self.document
    }

    pub fn into_document(self) -> Map<String, Value> {
        self.document
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn verification_method(&self) -> &str {
        &self.verification_method
    }

    pub fn proof_purpose(&self) -> &str {
        &self.proof_purpose
    }

    pub fn created(&self) -> Option<&str> {
        self.created.as_deref()
    }

    pub fn signer(&self) -> TypedKey {
        TypedKey::ed25519(self.public_key)
    }

    pub fn did_key(&self) -> String {
        did_key(&self.public_key)
    }
}

fn check_proof_fields(
    proof: &Map<String, Value>,
    expected: &Expectations<'_>,
) -> Result<(), DocumentError> {
    if proof.contains_key("previousProof") {
        return Err(DocumentError::PreviousProof);
    }
    if proof.get("type").and_then(Value::as_str) != Some(PROOF_TYPE) {
        return Err(DocumentError::WrongProofType);
    }
    if proof.get("cryptosuite").and_then(Value::as_str) != Some(super::CRYPTOSUITE) {
        return Err(DocumentError::WrongCryptosuite);
    }
    if !proof.contains_key("verificationMethod") {
        return Err(DocumentError::MissingVerificationMethod);
    }
    string(proof, "verificationMethod")?;
    if !proof.contains_key("proofPurpose") {
        return Err(DocumentError::MissingProofPurpose);
    }
    if string(proof, "proofPurpose")? != expected.proof_purpose {
        return Err(DocumentError::WrongPurpose);
    }
    if optional_string(proof, "domain")? != expected.domain {
        return Err(DocumentError::WrongDomain);
    }
    if optional_string(proof, "challenge")? != expected.challenge {
        return Err(DocumentError::WrongChallenge);
    }
    if optional_string(proof, "created")?.is_some_and(|created| !is_date_time_stamp(created)) {
        return Err(DocumentError::InvalidCreated);
    }
    Ok(())
}

fn string<'a>(
    object: &'a Map<String, Value>,
    name: &'static str,
) -> Result<&'a str, DocumentError> {
    optional_string(object, name)?.ok_or(DocumentError::FieldNotString(name))
}

fn optional_string<'a>(
    object: &'a Map<String, Value>,
    name: &'static str,
) -> Result<Option<&'a str>, DocumentError> {
    match object.get(name) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(DocumentError::FieldNotString(name)),
    }
}

fn decode_proof_value(value: &Value) -> Result<[u8; 64], DocumentError> {
    let text = value
        .as_str()
        .ok_or(DocumentError::FieldNotString("proofValue"))?;
    let encoded = text
        .strip_prefix('z')
        .ok_or(DocumentError::ProofValueEncoding)?;
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| DocumentError::ProofValueEncoding)?;
    bytes
        .try_into()
        .map_err(|_| DocumentError::ProofValueLength)
}

fn starts_with(document: Option<&Value>, proof: &Value) -> bool {
    fn values(context: &Value) -> &[Value] {
        match context {
            Value::Array(items) => items,
            single => std::slice::from_ref(single),
        }
    }
    let Some(document) = document else {
        return false;
    };
    values(document).starts_with(values(proof))
}
