// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Measure 1 (persona document D9): the worked example of Data Integrity
//! EdDSA Cryptosuites v1.0, appendix B.3, Examples 29 to 39
//! (https://www.w3.org/TR/vc-di-eddsa/, read 2026-12-04). Each stage is its
//! own test, so a failure names the stage.

#![cfg(feature = "document")]

mod document_common;

use document_common::{hex, object};
use ed25519_dalek::{Signer, SigningKey};
use insigne::document::{
    Expectations, ProofOptions, SignedDocument, configure, did_key, hash, sign, transform,
};
use serde_json::{Map, Value, json};

// Example 29.
const PUBLIC_KEY_MULTIBASE: &str = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
const SECRET_KEY_MULTIBASE: &str = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq";
const VERIFICATION_METHOD: &str = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
// Example 31.
const CANONICAL_DOCUMENT: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"credentialSubject":{"alumniOf":"The School of Examples","id":"did:example:abcdefgh"},"description":"A minimum viable example of an Alumni Credential.","id":"urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33","issuer":"https://vc.example/issuers/5678","name":"Alumni Credential","type":["VerifiableCredential","AlumniCredential"],"validFrom":"2023-01-01T00:00:00Z"}"#;
// Example 32.
const DOCUMENT_HASH: &str = "59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19";
// Example 34.
const CANONICAL_PROOF_OPTIONS: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/examples/v2"],"created":"2023-02-24T23:36:38Z","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","type":"DataIntegrityProof","verificationMethod":"did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"}"#;
// Example 35.
const OPTIONS_HASH: &str = "66ab154f5c2890a140cb8388a22a160454f80575f6eae09e5a097cabe539a1db";
// Example 36.
const HASH_DATA: &str = "66ab154f5c2890a140cb8388a22a160454f80575f6eae09e5a097cabe539a1db59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19";
// Example 37.
const SIGNATURE: &str = "407cd12654b33d718ecbb99179a1506daaa849450bf3fc523cce3e1c96f8b80351da3f253d725c6f00b07c9e5448d50b3ef78012b9ab54255116d069c6dd2808";
// Example 38.
const PROOF_VALUE: &str =
    "z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX";

// Example 39, as printed.
const SIGNED_CREDENTIAL: &str = r#"{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://www.w3.org/ns/credentials/examples/v2"
  ],
  "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
  "type": [
    "VerifiableCredential",
    "AlumniCredential"
  ],
  "name": "Alumni Credential",
  "description": "A minimum viable example of an Alumni Credential.",
  "issuer": "https://vc.example/issuers/5678",
  "validFrom": "2023-01-01T00:00:00Z",
  "credentialSubject": {
    "id": "did:example:abcdefgh",
    "alumniOf": "The School of Examples"
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2023-02-24T23:36:38Z",
    "verificationMethod": "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
    "proofPurpose": "assertionMethod",
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://www.w3.org/ns/credentials/examples/v2"
    ],
    "proofValue": "z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX"
  }
}"#;

// Example 30.
fn unsigned_credential() -> Map<String, Value> {
    object(json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2"
        ],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
        "type": ["VerifiableCredential", "AlumniCredential"],
        "name": "Alumni Credential",
        "description": "A minimum viable example of an Alumni Credential.",
        "issuer": "https://vc.example/issuers/5678",
        "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:example:abcdefgh",
            "alumniOf": "The School of Examples"
        }
    }))
}

// Example 33.
fn proof_options() -> ProofOptions {
    let mut options = ProofOptions::new(VERIFICATION_METHOD, "assertionMethod");
    options.created = Some("2023-02-24T23:36:38Z".into());
    options
}

/// The options with the document's @context, as Create Proof step 2 makes.
fn proof_options_with_context() -> Map<String, Value> {
    let mut options = proof_options().to_object();
    options.insert("@context".into(), unsigned_credential()["@context"].clone());
    options
}

/// Example 29's secret key: multibase `z`, base58-btc of `0x8026` and the
/// 32 seed bytes.
fn secret_key() -> SigningKey {
    let bytes = bs58::decode(&SECRET_KEY_MULTIBASE[1..])
        .into_vec()
        .expect("base58");
    assert_eq!(&bytes[..2], &[0x80, 0x26], "secret Multikey prefix");
    let seed: [u8; 32] = bytes[2..].try_into().expect("32 seed bytes");
    SigningKey::from_bytes(&seed)
}

#[test]
fn stage_0_key_pair_matches_example_29() {
    let public_key = secret_key().verifying_key().to_bytes();
    assert_eq!(did_key::ed25519_multikey(&public_key), PUBLIC_KEY_MULTIBASE);
    assert_eq!(
        did_key::verification_method(&public_key),
        VERIFICATION_METHOD
    );
}

#[test]
fn stage_1_canonical_document_matches_example_31() {
    let canonical =
        transform(&unsigned_credential(), &proof_options().to_object()).expect("transform");
    assert_eq!(canonical, CANONICAL_DOCUMENT);
}

#[test]
fn stage_2_canonical_proof_options_match_example_34() {
    let canonical = configure(&proof_options_with_context()).expect("configure");
    assert_eq!(canonical, CANONICAL_PROOF_OPTIONS);
}

#[test]
fn stage_3_document_hash_matches_example_32() {
    let hash_data = hash(CANONICAL_DOCUMENT, CANONICAL_PROOF_OPTIONS);
    assert_eq!(hash_data[32..], hex::<32>(DOCUMENT_HASH));
}

#[test]
fn stage_4_options_hash_matches_example_35() {
    let hash_data = hash(CANONICAL_DOCUMENT, CANONICAL_PROOF_OPTIONS);
    assert_eq!(hash_data[..32], hex::<32>(OPTIONS_HASH));
}

#[test]
fn stage_5_hash_data_matches_example_36() {
    let document = unsigned_credential();
    let hash_data = hash(
        &transform(&document, &proof_options().to_object()).expect("transform"),
        &configure(&proof_options_with_context()).expect("configure"),
    );
    assert_eq!(hash_data, hex::<64>(HASH_DATA));
}

#[test]
fn stage_6_signature_matches_example_37() {
    let signature = secret_key().sign(&hex::<64>(HASH_DATA)).to_bytes();
    assert_eq!(signature, hex::<64>(SIGNATURE));
}

#[test]
fn stage_7_signed_credential_matches_examples_38_and_39() {
    let key = secret_key();
    let mut seen = None;
    let signed = sign(unsigned_credential(), &proof_options(), |hash_data| {
        seen = Some(*hash_data);
        Ok::<_, std::convert::Infallible>(key.sign(hash_data).to_bytes())
    })
    .expect("sign");
    assert_eq!(
        seen,
        Some(hex::<64>(HASH_DATA)),
        "hash data handed to the signer"
    );
    assert_eq!(signed["proof"]["proofValue"], PROOF_VALUE);
    let expected: Value = serde_json::from_str(SIGNED_CREDENTIAL).expect("example 39");
    assert_eq!(Value::Object(signed), expected);
}

#[test]
fn stage_8_example_39_verifies() {
    let checked = SignedDocument::parse(SIGNED_CREDENTIAL)
        .expect("parse")
        .check(&Expectations::purpose("assertionMethod"))
        .expect("example 39 checks");
    assert_eq!(checked.document(), &unsigned_credential());
    assert_eq!(checked.did_key(), format!("did:key:{PUBLIC_KEY_MULTIBASE}"));
    assert_eq!(
        checked.public_key(),
        secret_key().verifying_key().as_bytes()
    );
}
