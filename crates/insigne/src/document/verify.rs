// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! §3.3.2 Verify Proof, with the checks Data Integrity §4.4 leaves to the
//! verifier: purpose, domain and challenge as expected, the key from a
//! `did:key` verification method or from the caller's resolver.

use serde_json::{Map, Value};

use super::datetime::is_date_time_stamp;
use super::did_key::{did_key, public_key_from_verification_method};
use super::json::{parse_object, refuse_numbers};
use super::suite::{configure, hash, transform, verify_signature};
use super::{DocumentError, PROOF_TYPE};
use crate::key::TypedKey;

/// What the caller expects of a proof. A `domain` or `challenge` the caller
/// does not expect is refused, as is one that differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expectations<'a> {
    /// The proof purpose the caller requires.
    pub proof_purpose: &'a str,
    /// The `domain` the proof must carry, or `None` for none.
    pub domain: Option<&'a str>,
    /// The `challenge` the proof must carry, or `None` for none.
    pub challenge: Option<&'a str>,
}

impl<'a> Expectations<'a> {
    /// Expect `proof_purpose`, and no domain or challenge.
    pub fn purpose(proof_purpose: &'a str) -> Self {
        Self {
            proof_purpose,
            domain: None,
            challenge: None,
        }
    }
}

/// A JSON object holding one `proof`, read but not yet checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDocument {
    object: Map<String, Value>,
}

impl SignedDocument {
    /// Read a signed document from JSON text.
    ///
    /// # Errors
    ///
    /// [`DocumentError::Json`], [`DocumentError::DuplicateKey`],
    /// [`DocumentError::NotAnObject`] or [`DocumentError::NumberPresent`].
    pub fn parse(text: &str) -> Result<Self, DocumentError> {
        parse_object(text).map(|object| Self { object })
    }

    /// Take an object already parsed. Duplicate keys cannot be detected here,
    /// since the parser kept one of them; prefer [`SignedDocument::parse`].
    ///
    /// # Errors
    ///
    /// [`DocumentError::NumberPresent`].
    pub fn from_object(object: Map<String, Value>) -> Result<Self, DocumentError> {
        refuse_numbers(&object)?;
        Ok(Self { object })
    }

    /// The document as read, proof included.
    pub fn as_object(&self) -> &Map<String, Value> {
        &self.object
    }

    /// Check the proof (§3.3.2) against what the caller expects.
    ///
    /// # Errors
    ///
    /// The first [`DocumentError`] whose check fails, in this order: the
    /// proof's shape, suite, verification method and purpose fields, the
    /// expectations, `created`, `proofValue`, the `@context` prefix, the
    /// verification method's key, and the signature.
    pub fn check(&self, expected: &Expectations<'_>) -> Result<CheckedDocument, DocumentError> {
        self.check_resolving(expected, public_key_from_verification_method)
    }

    /// Check the proof as [`SignedDocument::check`] does, but find the key
    /// through `resolve`, which maps the proof's verification method URL to
    /// the Ed25519 key it names, or `None`. For a verification method that is
    /// not a `did:key`, such as one listed in a controlled identifier
    /// document the caller has already verified.
    ///
    /// # Errors
    ///
    /// As [`SignedDocument::check`], with
    /// [`DocumentError::UnresolvedVerificationMethod`] in place of the
    /// `did:key` errors when `resolve` returns `None`.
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
        // Step 1: the document without its proof (the stricter reading of
        // "with the proof value removed": the whole `proof`).
        let mut unsecured = self.object.clone();
        unsecured.remove("proof");
        // Step 2: the options are the proof without proofValue.
        let mut options = proof.clone();
        let proof_value = options
            .remove("proofValue")
            .ok_or(DocumentError::MissingProofValue)?;
        // Step 3: decode the proofValue.
        let signature = decode_proof_value(&proof_value)?;
        // Step 4: the document's @context must begin with the proof's, and
        // then becomes it.
        if let Some(context) = options.get("@context") {
            if !starts_with(unsecured.get("@context"), context) {
                return Err(DocumentError::ContextMismatch);
            }
            unsecured.insert("@context".into(), context.clone());
        }
        let verification_method = string(proof, "verificationMethod")?;
        let public_key = resolve(verification_method)?;
        // Steps 5 to 7: transform, configure, hash.
        let transformed = transform(&unsecured, &options)?;
        let configuration = configure(&options)?;
        let hash_data = hash(&transformed, &configuration);
        // Step 8: §3.3.7 with verify_strict.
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

/// A document whose proof checked: the key named by its verification method
/// signed exactly this content, for the purpose, domain and challenge the
/// caller expected.
///
/// A local conclusion: only [`SignedDocument::check`] makes one, and it is not
/// serializable, so it never travels as one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedDocument {
    document: Map<String, Value>,
    public_key: [u8; 32],
    verification_method: String,
    proof_purpose: String,
    created: Option<String>,
}

impl CheckedDocument {
    /// The verified document, without its proof, with the proof's
    /// `@context` (§3.3.2 step 4).
    pub fn document(&self) -> &Map<String, Value> {
        &self.document
    }

    /// The verified document, owned.
    pub fn into_document(self) -> Map<String, Value> {
        self.document
    }

    /// The signer's Ed25519 public key bytes.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// The proof's verification method URL.
    pub fn verification_method(&self) -> &str {
        &self.verification_method
    }

    /// The proof purpose that was checked.
    pub fn proof_purpose(&self) -> &str {
        &self.proof_purpose
    }

    /// The proof's `created`, a checked `dateTimeStamp`, if it carries one.
    pub fn created(&self) -> Option<&str> {
        self.created.as_deref()
    }

    /// The signer's key, typed.
    pub fn signer(&self) -> TypedKey {
        TypedKey::ed25519(self.public_key)
    }

    /// The signer's `did:key`.
    pub fn did_key(&self) -> String {
        did_key(&self.public_key)
    }
}

/// Data Integrity §4.4's checks of the proof's own fields, before any bytes
/// are hashed.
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
    // §3.3.5 step 3, checked early so the order of faults is fixed.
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

/// `z` then base58-btc of exactly 64 bytes.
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

/// Whether `document`'s `@context` begins with every value of `proof`'s, in
/// order. A single value counts as a list of one.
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
