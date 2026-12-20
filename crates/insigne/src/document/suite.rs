use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::datetime::is_date_time_stamp;
use super::did_key::public_key_from_verification_method;
use super::json::refuse_numbers;
use super::{DocumentError, SignError};

pub const PROOF_TYPE: &str = "DataIntegrityProof";
pub const CRYPTOSUITE: &str = "eddsa-jcs-2022";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofOptions {
    pub verification_method: String,
    pub proof_purpose: String,
    pub created: Option<String>,
    pub domain: Option<String>,
    pub challenge: Option<String>,
}

impl ProofOptions {
    pub fn new(verification_method: impl Into<String>, proof_purpose: impl Into<String>) -> Self {
        Self {
            verification_method: verification_method.into(),
            proof_purpose: proof_purpose.into(),
            created: None,
            domain: None,
            challenge: None,
        }
    }

    pub fn to_object(&self) -> Map<String, Value> {
        let mut object = Map::new();
        object.insert("type".into(), PROOF_TYPE.into());
        object.insert("cryptosuite".into(), CRYPTOSUITE.into());
        object.insert(
            "verificationMethod".into(),
            self.verification_method.as_str().into(),
        );
        object.insert("proofPurpose".into(), self.proof_purpose.as_str().into());
        let optional = [
            ("created", &self.created),
            ("domain", &self.domain),
            ("challenge", &self.challenge),
        ];
        for (name, value) in optional {
            if let Some(value) = value {
                object.insert(name.into(), value.as_str().into());
            }
        }
        object
    }
}

pub fn transform(
    document: &Map<String, Value>,
    options: &Map<String, Value>,
) -> Result<String, DocumentError> {
    check_suite(options)?;
    canonicalize(document)
}

pub fn configure(options: &Map<String, Value>) -> Result<String, DocumentError> {
    check_suite(options)?;
    if let Some(created) = options.get("created") {
        let created = created
            .as_str()
            .ok_or(DocumentError::FieldNotString("created"))?;
        if !is_date_time_stamp(created) {
            return Err(DocumentError::InvalidCreated);
        }
    }
    canonicalize(options)
}

pub fn hash(transformed_document: &str, proof_configuration: &str) -> [u8; 64] {
    let mut hash_data = [0; 64];
    hash_data[..32].copy_from_slice(&Sha256::digest(proof_configuration));
    hash_data[32..].copy_from_slice(&Sha256::digest(transformed_document));
    hash_data
}

pub fn sign<E>(
    document: Map<String, Value>,
    options: &ProofOptions,
    signer: impl FnOnce(&[u8; 64]) -> Result<[u8; 64], E>,
) -> Result<Map<String, Value>, SignError<E>> {
    if document.contains_key("proof") {
        return Err(DocumentError::AlreadySigned.into());
    }
    refuse_numbers(&document)?;
    let public_key = public_key_from_verification_method(&options.verification_method)?;
    create_proof(document, options, &public_key, signer)
}

pub fn sign_with_key<E>(
    document: Map<String, Value>,
    options: &ProofOptions,
    public_key: &[u8; 32],
    signer: impl FnOnce(&[u8; 64]) -> Result<[u8; 64], E>,
) -> Result<Map<String, Value>, SignError<E>> {
    if document.contains_key("proof") {
        return Err(DocumentError::AlreadySigned.into());
    }
    refuse_numbers(&document)?;
    create_proof(document, options, public_key, signer)
}

fn create_proof<E>(
    mut document: Map<String, Value>,
    options: &ProofOptions,
    public_key: &[u8; 32],
    signer: impl FnOnce(&[u8; 64]) -> Result<[u8; 64], E>,
) -> Result<Map<String, Value>, SignError<E>> {
    let options = options.to_object();
    let mut proof = options.clone();
    if let Some(context) = document.get("@context") {
        proof.insert("@context".into(), context.clone());
    }
    let proof_configuration = configure(&proof)?;
    let transformed = transform(&document, &options)?;
    let hash_data = hash(&transformed, &proof_configuration);
    let signature = signer(&hash_data).map_err(SignError::Signer)?;
    if !verify_signature(public_key, &signature, &hash_data)? {
        return Err(DocumentError::SignerKeyMismatch.into());
    }
    let proof_value = format!("z{}", bs58::encode(signature).into_string());
    proof.insert("proofValue".into(), proof_value.into());
    document.insert("proof".into(), Value::Object(proof));
    Ok(document)
}

pub(crate) fn verify_signature(
    public_key: &[u8; 32],
    signature: &[u8; 64],
    hash_data: &[u8; 64],
) -> Result<bool, DocumentError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| DocumentError::BadPublicKey)?;
    Ok(key
        .verify_strict(hash_data, &Signature::from_bytes(signature))
        .is_ok())
}

fn check_suite(options: &Map<String, Value>) -> Result<(), DocumentError> {
    if options.get("type").and_then(Value::as_str) != Some(PROOF_TYPE) {
        return Err(DocumentError::WrongProofType);
    }
    if options.get("cryptosuite").and_then(Value::as_str) != Some(CRYPTOSUITE) {
        return Err(DocumentError::WrongCryptosuite);
    }
    Ok(())
}

fn canonicalize(object: &Map<String, Value>) -> Result<String, DocumentError> {
    serde_json_canonicalizer::to_string(object)
        .map_err(|error| DocumentError::Canonicalization(error.to_string()))
}
