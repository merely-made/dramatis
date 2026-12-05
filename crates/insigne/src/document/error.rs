// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Why a document was not signed or did not check.

use std::fmt;

/// Why a document, its proof, or a `did:key` was refused.
///
/// A check runs its steps in a fixed order and reports the first that fails.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocumentError {
    /// The text is not JSON. Holds the parser's message.
    Json(String),
    /// An object in the input text names the same key twice. Holds the key.
    DuplicateKey(String),
    /// The document is not a JSON object.
    NotAnObject,
    /// A JSON number appears somewhere in the document or its proof.
    NumberPresent,
    /// The document has no `proof`.
    ProofMissing,
    /// The `proof` is an array: proof sets are not accepted.
    ProofIsArray,
    /// The `proof` is neither an object nor an array.
    ProofNotObject,
    /// A document handed to `sign` already carries a `proof`.
    AlreadySigned,
    /// The proof names a `previousProof`: proof chains are not accepted.
    PreviousProof,
    /// The proof's `type` is missing or not `DataIntegrityProof`.
    WrongProofType,
    /// The proof's `cryptosuite` is missing or not `eddsa-jcs-2022`.
    WrongCryptosuite,
    /// The proof has no `verificationMethod`.
    MissingVerificationMethod,
    /// The proof has no `proofPurpose`.
    MissingProofPurpose,
    /// A proof field that must be a string is not one. Holds its name.
    FieldNotString(&'static str),
    /// The proof's purpose is not the one the caller expects.
    WrongPurpose,
    /// The proof's `domain` is not the one the caller expects, or is present
    /// when none is expected.
    WrongDomain,
    /// The proof's `challenge` is not the one the caller expects, or is
    /// present when none is expected.
    WrongChallenge,
    /// The proof's `created` is not an XML Schema `dateTimeStamp`.
    InvalidCreated,
    /// The document's `@context` does not begin with the proof's `@context`
    /// values in order.
    ContextMismatch,
    /// The proof has no `proofValue`.
    MissingProofValue,
    /// The `proofValue` is not base58-btc multibase (`z…`).
    ProofValueEncoding,
    /// The `proofValue` does not decode to 64 bytes.
    ProofValueLength,
    /// The verification method is not a `did:key` URL whose fragment repeats
    /// its multibase value.
    NotDidKey,
    /// A Multikey value is not base58-btc multibase (`z…`).
    MultikeyEncoding,
    /// A Multikey value does not begin with the Ed25519 prefix `0xed01`.
    MultikeyPrefix,
    /// A Multikey value is not exactly 34 bytes.
    MultikeyLength,
    /// The caller's resolver found no key for the verification method.
    UnresolvedVerificationMethod,
    /// The 32 key bytes are not an Ed25519 point.
    BadPublicKey,
    /// The signature returned by the signing function does not check under
    /// the key the verification method names.
    SignerKeyMismatch,
    /// The signature does not check under the verification method's key.
    BadSignature,
    /// JCS refused a value. Holds the canonicalizer's message.
    Canonicalization(String),
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(message) => write!(f, "not JSON: {message}"),
            Self::DuplicateKey(key) => write!(f, "duplicate object key {key:?}"),
            Self::NotAnObject => f.write_str("document is not a JSON object"),
            Self::NumberPresent => f.write_str("document holds a JSON number"),
            Self::ProofMissing => f.write_str("document has no proof"),
            Self::ProofIsArray => f.write_str("proof sets are not accepted"),
            Self::ProofNotObject => f.write_str("proof is not an object"),
            Self::AlreadySigned => f.write_str("document already carries a proof"),
            Self::PreviousProof => f.write_str("proof chains are not accepted"),
            Self::WrongProofType => f.write_str("proof type is not DataIntegrityProof"),
            Self::WrongCryptosuite => f.write_str("cryptosuite is not eddsa-jcs-2022"),
            Self::MissingVerificationMethod => f.write_str("proof has no verificationMethod"),
            Self::MissingProofPurpose => f.write_str("proof has no proofPurpose"),
            Self::FieldNotString(name) => write!(f, "proof field {name} is not a string"),
            Self::WrongPurpose => f.write_str("proof purpose is not the expected one"),
            Self::WrongDomain => f.write_str("proof domain is not the expected one"),
            Self::WrongChallenge => f.write_str("proof challenge is not the expected one"),
            Self::InvalidCreated => f.write_str("created is not an XML Schema dateTimeStamp"),
            Self::ContextMismatch => {
                f.write_str("document @context does not begin with the proof's")
            },
            Self::MissingProofValue => f.write_str("proof has no proofValue"),
            Self::ProofValueEncoding => f.write_str("proofValue is not base58-btc multibase"),
            Self::ProofValueLength => f.write_str("proofValue is not 64 bytes"),
            Self::NotDidKey => f.write_str("verification method is not a did:key URL"),
            Self::MultikeyEncoding => f.write_str("Multikey is not base58-btc multibase"),
            Self::MultikeyPrefix => f.write_str("Multikey is not an Ed25519 key (0xed01)"),
            Self::MultikeyLength => f.write_str("Multikey is not 34 bytes"),
            Self::UnresolvedVerificationMethod => {
                f.write_str("verification method names no key the caller knows")
            },
            Self::BadPublicKey => f.write_str("key bytes are not an Ed25519 point"),
            Self::SignerKeyMismatch => {
                f.write_str("signing function's signature does not match the verification method")
            },
            Self::BadSignature => f.write_str("signature does not check"),
            Self::Canonicalization(message) => write!(f, "JCS refused the value: {message}"),
        }
    }
}

impl std::error::Error for DocumentError {}

/// Why `sign` produced no proof: the document or options were refused, or the
/// caller's signing function failed.
#[derive(Debug)]
pub enum SignError<E> {
    /// The document or the proof options were refused.
    Document(DocumentError),
    /// The signing function returned an error.
    Signer(E),
}

impl<E> From<DocumentError> for SignError<E> {
    fn from(error: DocumentError) -> Self {
        Self::Document(error)
    }
}

impl<E: fmt::Display> fmt::Display for SignError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document(error) => error.fmt(f),
            Self::Signer(error) => write!(f, "signing function failed: {error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for SignError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Document(error) => Some(error),
            Self::Signer(error) => Some(error),
        }
    }
}
