// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The envelope under a verification method that is not a `did:key`: the
//! caller resolves the key when checking and names it when signing.

#![cfg(feature = "document")]

mod document_common;

use document_common::{key, object};
use ed25519_dalek::Signer;
use insigne::document::{
    DocumentError, Expectations, ProofOptions, SignError, SignedDocument, sign_with_key,
};
use serde_json::{Map, Value, json};

const METHOD: &str = "urn:uuid:509bf747-ace8-576b-abc9-2508e82582dd#aaaaaaaaaaaaaaaa";

fn signed_text() -> String {
    let signing = key(2);
    let document =
        object(json!({ "@context": ["https://www.w3.org/ns/cid/v1"], "name": "device" }));
    let signed = sign_with_key(
        document,
        &ProofOptions::new(METHOD, "assertionMethod"),
        &signing.verifying_key().to_bytes(),
        |hash_data| Ok::<_, std::convert::Infallible>(signing.sign(hash_data).to_bytes()),
    )
    .expect("sign");
    Value::Object(signed).to_string()
}

fn check(
    resolve: impl FnOnce(&str) -> Option<[u8; 32]>,
) -> Result<Map<String, Value>, DocumentError> {
    SignedDocument::parse(&signed_text())?
        .check_with(&Expectations::purpose("assertionMethod"), resolve)
        .map(|checked| {
            assert_eq!(checked.verification_method(), METHOD);
            assert_eq!(checked.proof_purpose(), "assertionMethod");
            checked.into_document()
        })
}

#[test]
fn the_resolved_key_checks() {
    let public = key(2).verifying_key().to_bytes();
    let document = check(|url| (url == METHOD).then_some(public)).expect("checks");
    assert_eq!(document["name"], json!("device"));
}

#[test]
fn a_resolver_with_no_key_is_refused() {
    assert_eq!(
        check(|_| None),
        Err(DocumentError::UnresolvedVerificationMethod)
    );
}

#[test]
fn a_resolved_key_that_did_not_sign_is_refused() {
    let other = key(3).verifying_key().to_bytes();
    assert_eq!(check(|_| Some(other)), Err(DocumentError::BadSignature));
}

#[test]
fn the_did_key_path_refuses_a_method_it_cannot_resolve() {
    let checked = SignedDocument::parse(&signed_text())
        .and_then(|signed| signed.check(&Expectations::purpose("assertionMethod")));
    assert_eq!(checked, Err(DocumentError::NotDidKey));
}

#[test]
fn signing_refuses_a_signature_not_under_the_named_key() {
    let signing = key(2);
    let result = sign_with_key(
        object(json!({ "name": "device" })),
        &ProofOptions::new(METHOD, "assertionMethod"),
        &key(3).verifying_key().to_bytes(),
        |hash_data| Ok::<_, std::convert::Infallible>(signing.sign(hash_data).to_bytes()),
    );
    assert!(matches!(
        result,
        Err(SignError::Document(DocumentError::SignerKeyMismatch))
    ));
}
