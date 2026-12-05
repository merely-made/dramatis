// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Measures 3 and 4 (persona document D9): each refusal by its own error,
//! tampering after signing, a malleated signature, a small-order key, and
//! JSON numbers in every form.

#![cfg(feature = "document")]

mod document_common;

use document_common::{key, object, options_for, sign_with};
use ed25519_dalek::{Signature, VerifyingKey};
use insigne::document::{
    DocumentError, Expectations, ProofOptions, SignError, SignedDocument, configure, did_key, hash,
    sign, transform,
};
use serde_json::{Map, Value, json};

const CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
const PURPOSE: Expectations<'static> = Expectations {
    proof_purpose: "assertionMethod",
    domain: None,
    challenge: None,
};

fn signed() -> Map<String, Value> {
    sign_with(
        &key(1),
        json!({ "@context": [CONTEXT, "https://example.org/v1"], "name": "persona" }),
    )
}

fn check_text(text: &str) -> Result<(), DocumentError> {
    check_text_expecting(text, &PURPOSE)
}

fn check_text_expecting(text: &str, expected: &Expectations<'_>) -> Result<(), DocumentError> {
    SignedDocument::parse(text)?.check(expected).map(|_| ())
}

fn check(document: Map<String, Value>) -> Result<(), DocumentError> {
    check_text(&Value::Object(document).to_string())
}

/// The signed document with `edit` applied to its proof.
fn with_proof(edit: impl FnOnce(&mut Map<String, Value>)) -> Map<String, Value> {
    let mut document = signed();
    let Value::Object(proof) = document.get_mut("proof").expect("proof") else {
        panic!("proof is an object");
    };
    edit(proof);
    document
}

fn proof_value(bytes: &[u8]) -> Value {
    format!("z{}", bs58::encode(bytes).into_string()).into()
}

fn signature_bytes(document: &Map<String, Value>) -> Vec<u8> {
    let value = document["proof"]["proofValue"]
        .as_str()
        .expect("proofValue");
    bs58::decode(&value[1..]).into_vec().expect("base58")
}

#[test]
fn the_untouched_document_checks() {
    assert_eq!(check(signed()), Ok(()));
}

#[test]
fn numbers_are_refused_in_every_form_and_place() {
    for number in ["0", "-1", "42", "1.5", "-0.0", "1e3", "2E-7", "1.0e+2"] {
        for text in [
            format!(r#"{{"n":{number}}}"#),
            format!(r#"{{"a":{{"b":[true,{{"c":{number}}}]}}}}"#),
            format!(r#"{{"a":[{number}]}}"#),
            format!(r#"{{"proof":{{"type":"DataIntegrityProof","n":{number}}}}}"#),
        ] {
            assert_eq!(
                SignedDocument::parse(&text).err(),
                Some(DocumentError::NumberPresent),
                "{text}"
            );
        }
    }
    let nested = object(json!({ "a": [{ "b": 1.5 }] }));
    assert_eq!(
        SignedDocument::from_object(nested.clone()).err(),
        Some(DocumentError::NumberPresent)
    );
    let refused = sign(nested, &options_for(&key(1)), |_| {
        Ok::<_, std::convert::Infallible>([0; 64])
    });
    assert!(matches!(
        refused,
        Err(SignError::Document(DocumentError::NumberPresent))
    ));
    // A number inside a string is text, not a number.
    assert!(SignedDocument::parse(r#"{"n":"1e3"}"#).is_ok());
}

#[test]
fn duplicate_keys_are_refused() {
    for text in [
        r#"{"a":"1","a":"2"}"#,
        r#"{"x":{"a":"1","b":"2","a":"1"}}"#,
        r#"{"x":[{"a":"1","a":"2"}]}"#,
    ] {
        assert_eq!(
            SignedDocument::parse(text).err(),
            Some(DocumentError::DuplicateKey("a".into())),
            "{text}"
        );
    }
    // In a signed document's proof.
    let text = Value::Object(signed()).to_string().replacen(
        r#""type":"DataIntegrityProof""#,
        r#""type":"DataIntegrityProof","type":"DataIntegrityProof""#,
        1,
    );
    assert_eq!(
        check_text(&text),
        Err(DocumentError::DuplicateKey("type".into()))
    );
}

#[test]
fn malformed_text_is_refused() {
    assert!(matches!(
        SignedDocument::parse(r#"{"a":"\ud800"}"#),
        Err(DocumentError::Json(_))
    ));
    assert_eq!(
        SignedDocument::parse(r#"["a"]"#).err(),
        Some(DocumentError::NotAnObject)
    );
}

#[test]
fn a_missing_proof_is_refused() {
    let mut document = signed();
    document.remove("proof");
    assert_eq!(check(document), Err(DocumentError::ProofMissing));
}

#[test]
fn a_proof_array_is_refused() {
    let mut document = signed();
    let proof = document.remove("proof").expect("proof");
    document.insert("proof".into(), json!([proof]));
    assert_eq!(check(document), Err(DocumentError::ProofIsArray));
}

#[test]
fn a_proof_that_is_not_an_object_is_refused() {
    let mut document = signed();
    document.insert("proof".into(), json!("z123"));
    assert_eq!(check(document), Err(DocumentError::ProofNotObject));
}

#[test]
fn previous_proof_is_refused() {
    let document = with_proof(|proof| {
        proof.insert("previousProof".into(), json!("urn:uuid:1"));
    });
    assert_eq!(check(document), Err(DocumentError::PreviousProof));
}

#[test]
fn a_wrong_type_or_cryptosuite_is_refused() {
    for (field, value, error) in [
        (
            "type",
            json!("Ed25519Signature2020"),
            DocumentError::WrongProofType,
        ),
        ("type", json!(null), DocumentError::WrongProofType),
        (
            "cryptosuite",
            json!("eddsa-rdfc-2022"),
            DocumentError::WrongCryptosuite,
        ),
        (
            "cryptosuite",
            json!(["eddsa-jcs-2022"]),
            DocumentError::WrongCryptosuite,
        ),
    ] {
        let document = with_proof(|proof| {
            proof.insert(field.into(), value.clone());
        });
        assert_eq!(check(document), Err(error), "{field} {value}");
    }
    let document = with_proof(|proof| {
        proof.remove("cryptosuite");
    });
    assert_eq!(check(document), Err(DocumentError::WrongCryptosuite));
}

#[test]
fn a_missing_verification_method_or_purpose_is_refused() {
    let document = with_proof(|proof| {
        proof.remove("verificationMethod");
    });
    assert_eq!(
        check(document),
        Err(DocumentError::MissingVerificationMethod)
    );
    let document = with_proof(|proof| {
        proof.remove("proofPurpose");
    });
    assert_eq!(check(document), Err(DocumentError::MissingProofPurpose));
}

#[test]
fn an_unexpected_purpose_is_refused() {
    let text = Value::Object(signed()).to_string();
    assert_eq!(
        check_text_expecting(&text, &Expectations::purpose("authentication")),
        Err(DocumentError::WrongPurpose)
    );
}

#[test]
fn domain_and_challenge_must_be_as_expected() {
    let signer = key(2);
    let mut options = options_for(&signer);
    options.domain = Some("example.org".into());
    options.challenge = Some("nonce-1".into());
    let document = sign(object(json!({ "a": "b" })), &options, |data| {
        use ed25519_dalek::Signer;
        Ok::<_, std::convert::Infallible>(signer.sign(data).to_bytes())
    })
    .expect("sign");
    let text = Value::Object(document).to_string();
    let expect = |domain, challenge| Expectations {
        proof_purpose: "assertionMethod",
        domain,
        challenge,
    };
    assert_eq!(
        check_text_expecting(&text, &expect(Some("example.org"), Some("nonce-1"))),
        Ok(())
    );
    for (domain, challenge, error) in [
        (
            Some("example.com"),
            Some("nonce-1"),
            DocumentError::WrongDomain,
        ),
        (None, Some("nonce-1"), DocumentError::WrongDomain),
        (
            Some("example.org"),
            Some("nonce-2"),
            DocumentError::WrongChallenge,
        ),
        (Some("example.org"), None, DocumentError::WrongChallenge),
    ] {
        assert_eq!(
            check_text_expecting(&text, &expect(domain, challenge)),
            Err(error)
        );
    }
    // Expected but absent.
    assert_eq!(
        check_text_expecting(
            &Value::Object(signed()).to_string(),
            &expect(Some("example.org"), None)
        ),
        Err(DocumentError::WrongDomain)
    );
}

#[test]
fn an_invalid_created_is_refused() {
    for created in ["2023-02-30T00:00:00Z", "2023-02-24T23:36:38", "yesterday"] {
        let document = with_proof(|proof| {
            proof.insert("created".into(), json!(created));
        });
        assert_eq!(
            check(document),
            Err(DocumentError::InvalidCreated),
            "{created}"
        );
    }
    let mut options = options_for(&key(1));
    options.created = Some("2023-02-24 23:36:38Z".into());
    let refused = sign(object(json!({})), &options, |_| {
        Ok::<_, std::convert::Infallible>([0; 64])
    });
    assert!(matches!(
        refused,
        Err(SignError::Document(DocumentError::InvalidCreated))
    ));
}

#[test]
fn a_context_not_beginning_with_the_proofs_is_refused() {
    for context in [
        json!(["https://example.org/v1", CONTEXT]),
        json!([CONTEXT]),
        json!(CONTEXT),
        json!([]),
        json!(["https://other.example/v2", "https://example.org/v1"]),
    ] {
        let mut document = signed();
        document.insert("@context".into(), context.clone());
        assert_eq!(
            check(document),
            Err(DocumentError::ContextMismatch),
            "{context}"
        );
    }
    let mut document = signed();
    document.remove("@context");
    assert_eq!(check(document), Err(DocumentError::ContextMismatch));
}

#[test]
fn appended_context_values_are_dropped_from_the_verified_document() {
    // §3.3.2 step 4: the document's @context becomes the proof's, so a value
    // appended after signing is never returned as verified.
    let mut document = signed();
    let mut context = document["@context"].clone();
    context
        .as_array_mut()
        .expect("array")
        .push(json!("https://appended.example/v1"));
    document.insert("@context".into(), context);
    let checked = SignedDocument::parse(&Value::Object(document).to_string())
        .expect("parse")
        .check(&PURPOSE)
        .expect("checks");
    assert_eq!(checked.document()["@context"], signed()["@context"]);
}

#[test]
fn a_proof_value_in_another_encoding_or_length_is_refused() {
    let signature = signature_bytes(&signed());
    let base64url = format!("u{}", "A".repeat(86));
    for (value, error) in [
        (json!(base64url), DocumentError::ProofValueEncoding),
        (json!("z0OIl"), DocumentError::ProofValueEncoding),
        (
            json!(bs58::encode(&signature).into_string()),
            DocumentError::ProofValueEncoding,
        ),
        (
            proof_value(&signature[..63]),
            DocumentError::ProofValueLength,
        ),
        (
            proof_value(&[signature.as_slice(), &[0]].concat()),
            DocumentError::ProofValueLength,
        ),
    ] {
        let document = with_proof(|proof| {
            proof.insert("proofValue".into(), value.clone());
        });
        assert_eq!(check(document), Err(error), "{value}");
    }
    let document = with_proof(|proof| {
        proof.remove("proofValue");
    });
    assert_eq!(check(document), Err(DocumentError::MissingProofValue));
}

#[test]
fn a_wrong_multikey_prefix_or_length_is_refused() {
    let public_key = key(1).verifying_key().to_bytes();
    let multikey = |bytes: &[u8]| format!("z{}", bs58::encode(bytes).into_string());
    for (bytes, error) in [
        // secp256k1's prefix.
        (
            [&[0xe7, 0x01][..], &public_key].concat(),
            DocumentError::MultikeyPrefix,
        ),
        (
            [&[0xed, 0x02][..], &public_key].concat(),
            DocumentError::MultikeyPrefix,
        ),
        (
            [&[0xed, 0x01][..], &public_key[..31]].concat(),
            DocumentError::MultikeyLength,
        ),
        (
            [&[0xed, 0x01][..], &public_key, &[0]].concat(),
            DocumentError::MultikeyLength,
        ),
    ] {
        let value = multikey(&bytes);
        let document = with_proof(|proof| {
            proof.insert(
                "verificationMethod".into(),
                json!(format!("did:key:{value}#{value}")),
            );
        });
        assert_eq!(check(document), Err(error.clone()));
        assert_eq!(did_key::public_key_from_multikey(&value), Err(error));
    }
    let base64 = format!("u{}", "A".repeat(46));
    assert_eq!(
        did_key::public_key_from_multikey(&base64),
        Err(DocumentError::MultikeyEncoding)
    );
}

#[test]
fn a_verification_method_that_is_not_a_did_key_is_refused() {
    let did = did_key::did_key(&key(1).verifying_key().to_bytes());
    let other = did_key::ed25519_multikey(&key(2).verifying_key().to_bytes());
    for method in [
        "did:web:example.org#key-1".to_owned(),
        did.clone(),
        format!("{did}#{other}"),
        format!("{did}#key-1"),
        format!("did:key:#{}", &did[8..]),
    ] {
        let document = with_proof(|proof| {
            proof.insert("verificationMethod".into(), json!(method));
        });
        assert_eq!(check(document), Err(DocumentError::NotDidKey), "{method}");
    }
    let mut options = options_for(&key(1));
    options.verification_method = "did:web:example.org#key-1".into();
    let refused = sign(object(json!({})), &options, |_| {
        Ok::<_, std::convert::Infallible>([0; 64])
    });
    assert!(matches!(
        refused,
        Err(SignError::Document(DocumentError::NotDidKey))
    ));
}

#[test]
fn a_signature_by_another_key_is_refused() {
    let document = with_proof(|proof| {
        let other = did_key::verification_method(&key(2).verifying_key().to_bytes());
        proof.insert("verificationMethod".into(), json!(other));
    });
    assert_eq!(check(document), Err(DocumentError::BadSignature));
}

#[test]
fn a_document_changed_after_signing_is_refused() {
    let mut document = signed();
    document.insert("name".into(), json!("someone else"));
    assert_eq!(check(document), Err(DocumentError::BadSignature));
    let mut document = signed();
    document.insert("added".into(), json!(true));
    assert_eq!(check(document), Err(DocumentError::BadSignature));
}

#[test]
fn a_proof_option_changed_after_signing_is_refused() {
    let document = with_proof(|proof| {
        proof.insert("created".into(), json!("2025-01-01T00:00:01Z"));
    });
    assert_eq!(check(document), Err(DocumentError::BadSignature));
    let document = with_proof(|proof| {
        proof.insert("nonce".into(), json!("added"));
    });
    assert_eq!(check(document), Err(DocumentError::BadSignature));
}

#[test]
fn a_signature_with_s_plus_the_group_order_is_refused() {
    // L = 2^252 + 27742317777372353535851937790883648493, little-endian.
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut signature = signature_bytes(&signed());
    let mut carry = 0_u16;
    for (byte, order) in signature[32..].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes");
    let document = with_proof(|proof| {
        proof.insert("proofValue".into(), proof_value(&signature));
    });
    assert_eq!(check(document), Err(DocumentError::BadSignature));
}

#[test]
fn a_small_order_key_is_refused_though_a_lax_verifier_accepts() {
    // The identity point as key and as R, with S = 0: [0]B = R + [k]A holds
    // for every message, so only a check of the key's order refuses it.
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    let mut options = ProofOptions::new(did_key::verification_method(&identity), "assertionMethod");
    options.created = Some("2025-01-01T00:00:00Z".into());
    let mut signature = [0_u8; 64];
    signature[..32].copy_from_slice(&identity);
    let document = object(json!({ "@context": [CONTEXT], "name": "forged" }));
    let mut proof = options.to_object();
    proof.insert("@context".into(), document["@context"].clone());
    let hash_data = hash(
        &transform(&document, &options.to_object()).expect("transform"),
        &configure(&proof).expect("configure"),
    );
    let lax = VerifyingKey::from_bytes(&identity).expect("a point");
    assert!(
        lax.verify_strict(&hash_data, &Signature::from_bytes(&signature))
            .is_err()
            && ed25519_dalek::Verifier::verify(
                &lax,
                &hash_data,
                &Signature::from_bytes(&signature)
            )
            .is_ok(),
        "positive control: the lax check accepts, the strict one refuses"
    );
    proof.insert("proofValue".into(), proof_value(&signature));
    let mut forged = document;
    forged.insert("proof".into(), Value::Object(proof));
    assert_eq!(check(forged), Err(DocumentError::BadSignature));
}

#[test]
fn sign_refuses_a_signed_document_a_wrong_signer_and_passes_signer_errors() {
    let refused = sign(signed(), &options_for(&key(1)), |_| {
        Ok::<_, std::convert::Infallible>([0; 64])
    });
    assert!(matches!(
        refused,
        Err(SignError::Document(DocumentError::AlreadySigned))
    ));
    let wrong = key(2);
    let refused = sign(object(json!({})), &options_for(&key(1)), |data| {
        use ed25519_dalek::Signer;
        Ok::<_, std::convert::Infallible>(wrong.sign(data).to_bytes())
    });
    assert!(matches!(
        refused,
        Err(SignError::Document(DocumentError::SignerKeyMismatch))
    ));
    let failed = sign(object(json!({})), &options_for(&key(1)), |_| Err("locked"));
    assert!(matches!(failed, Err(SignError::Signer("locked"))));
}

#[test]
fn jcs_sorts_keys_by_utf16_code_units() {
    // RFC 8785 §3.2.3's sorting example.
    let document = object(json!({
        "\u{20ac}": "Euro Sign", "\r": "Carriage Return", "\u{fb33}": "Hebrew Letter Dalet With Dagesh",
        "1": "One", "\u{1f600}": "Emoji: Grinning Face", "\u{80}": "Control", "\u{f6}": "Latin Small Letter O With Diaeresis"
    }));
    let canonical = transform(&document, &options_for(&key(1)).to_object()).expect("transform");
    let order = [
        "\\r",
        "1",
        "\u{80}",
        "\u{f6}",
        "\u{20ac}",
        "\u{1f600}",
        "\u{fb33}",
    ];
    let positions: Vec<usize> = order
        .iter()
        .map(|key| canonical.find(&format!("\"{key}\":")).expect(key))
        .collect();
    assert!(positions.is_sorted(), "{canonical}");
}
