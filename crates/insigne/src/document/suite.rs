// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! `eddsa-jcs-2022`'s transformation, hashing and proof configuration
//! (Data Integrity EdDSA Cryptosuites v1.0 §3.3.3 to §3.3.5), and Create
//! Proof (§3.3.1) over a caller-supplied signing function (§3.3.6).

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::datetime::is_date_time_stamp;
use super::did_key::public_key_from_verification_method;
use super::json::refuse_numbers;
use super::{DocumentError, SignError};

/// The proof `type` this suite writes and accepts.
pub const PROOF_TYPE: &str = "DataIntegrityProof";
/// The `cryptosuite` this suite writes and accepts.
pub const CRYPTOSUITE: &str = "eddsa-jcs-2022";

/// What a signer chooses for a proof; `type` and `cryptosuite` are fixed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofOptions {
    /// A `did:key` verification method URL, `did:key:<mb>#<mb>`.
    pub verification_method: String,
    /// The proof purpose, such as `assertionMethod`.
    pub proof_purpose: String,
    /// An XML Schema `dateTimeStamp`, if the proof records when it was made.
    pub created: Option<String>,
    /// The security domain the proof is restricted to.
    pub domain: Option<String>,
    /// A challenge the verifier supplied.
    pub challenge: Option<String>,
}

impl ProofOptions {
    /// Options with the two required fields and nothing else.
    pub fn new(verification_method: impl Into<String>, proof_purpose: impl Into<String>) -> Self {
        Self {
            verification_method: verification_method.into(),
            proof_purpose: proof_purpose.into(),
            created: None,
            domain: None,
            challenge: None,
        }
    }

    /// The options as the JSON object the suite's algorithms take.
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

/// §3.3.3 Transformation: the JCS form of `document`, after checking the
/// options name this suite.
///
/// # Errors
///
/// [`DocumentError::WrongProofType`] or [`DocumentError::WrongCryptosuite`]
/// if either is wrong (the stricter reading of the step's "and"), and
/// [`DocumentError::Canonicalization`] if JCS refuses the document.
pub fn transform(
    document: &Map<String, Value>,
    options: &Map<String, Value>,
) -> Result<String, DocumentError> {
    check_suite(options)?;
    canonicalize(document)
}

/// §3.3.5 Proof Configuration: the JCS form of the proof options.
///
/// # Errors
///
/// [`DocumentError::WrongProofType`] or [`DocumentError::WrongCryptosuite`]
/// if either is wrong, [`DocumentError::InvalidCreated`] if `created` is not
/// a `dateTimeStamp`, and [`DocumentError::Canonicalization`] if JCS refuses
/// the options.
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

/// §3.3.4 Hashing: SHA-256 of the proof configuration, then of the
/// transformed document, joined in that order.
pub fn hash(transformed_document: &str, proof_configuration: &str) -> [u8; 64] {
    let mut hash_data = [0; 64];
    hash_data[..32].copy_from_slice(&Sha256::digest(proof_configuration));
    hash_data[32..].copy_from_slice(&Sha256::digest(transformed_document));
    hash_data
}

/// §3.3.1 Create Proof: sign `document` and return it with its `proof`.
///
/// `signer` receives the 64 bytes of hash data and returns the pure Ed25519
/// signature over them (§3.3.6), so the key may stay inside a custody
/// process. The signature is checked under the verification method's key
/// before the proof is written.
///
/// # Errors
///
/// [`SignError::Signer`] if `signer` fails; otherwise
/// [`SignError::Document`] with [`DocumentError::AlreadySigned`],
/// [`DocumentError::NumberPresent`], a `did:key` error for the verification
/// method, [`DocumentError::InvalidCreated`], or
/// [`DocumentError::SignerKeyMismatch`].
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

/// §3.3.1 Create Proof under a verification method that is not a `did:key`:
/// as [`sign`], but the caller names the Ed25519 key the verification method
/// stands for, and the returned signature is checked under it.
///
/// # Errors
///
/// As [`sign`], without the `did:key` errors.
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
    // Step 1: proof is a clone of the options.
    let mut proof = options.clone();
    // Step 2: copy the document's @context into the proof.
    if let Some(context) = document.get("@context") {
        proof.insert("@context".into(), context.clone());
    }
    // Step 3: proof configuration from the proof (with its @context).
    let proof_configuration = configure(&proof)?;
    // Step 4: transform the document under the options.
    let transformed = transform(&document, &options)?;
    // Step 5: hash.
    let hash_data = hash(&transformed, &proof_configuration);
    // Step 6: proof serialization, by the caller's signing function.
    let signature = signer(&hash_data).map_err(SignError::Signer)?;
    if !verify_signature(public_key, &signature, &hash_data)? {
        return Err(DocumentError::SignerKeyMismatch.into());
    }
    // Step 7: proofValue is base58-btc multibase of the signature.
    let proof_value = format!("z{}", bs58::encode(signature).into_string());
    proof.insert("proofValue".into(), proof_value.into());
    // Step 8: return the proof, attached to the document.
    document.insert("proof".into(), Value::Object(proof));
    Ok(document)
}

/// §3.3.7 Proof Verification with `verify_strict`: `Ok(false)` if the
/// signature does not check, an error if the key bytes are not a point.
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
