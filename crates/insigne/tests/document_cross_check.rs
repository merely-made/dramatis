#![cfg(feature = "document")]

mod document_common;

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, SignOptions, VerifyOptions};
use affinidi_secrets_resolver::secrets::Secret;
use document_common::{key, object, sign_with};
use insigne::document::{Expectations, SignedDocument, did_key};
use serde_json::{Map, Value, json};

const CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";

fn documents() -> Vec<Value> {
    let mut documents = vec![
        json!({}),
        json!({ "@context": [CONTEXT] }),
        json!({ "name": "plain, no @context" }),
        json!({ "@context": [CONTEXT], "name": "Ünïcödé café naïve Ελληνικά 日本語" }),
        json!({ "@context": [CONTEXT], "astral": "😀 𝄞 𐐷 🜁", "😀": "emoji key" }),
        json!({ "@context": [CONTEXT], "\u{FB33}": "hebrew", "😀": "emoji", "\u{FFFF}": "max bmp" }),
        json!({ "@context": [CONTEXT], "€": 'x'.to_string(), "\r": "cr key", "1": "one", "a": "a", "A": "A" }),
        json!({ "@context": [CONTEXT], "controls": "\u{0}\u{1}\u{7}\u{8}\t\n\u{b}\u{c}\r\u{1f}\u{7f}" }),
        json!({ "@context": [CONTEXT], "escapes": "quote \" backslash \\ slash / \u{2028}\u{2029}" }),
        json!({ "@context": [CONTEXT], "nested": { "b": { "c": [ { "z": "1", "y": [] }, [], {} ] }, "a": null } }),
        json!({ "@context": [CONTEXT], "list": [true, false, null, "s", ["deep", ["deeper"]]] }),
        json!({ "@context": [CONTEXT, "https://www.w3.org/ns/credentials/examples/v2"], "id": "urn:example:1" }),
    ];
    let pieces = ["a", "é", "\u{FB33}", "😀", "\u{1f}", "\"", "\\", "\u{FFFD}"];
    let mut generated = Map::new();
    for first in pieces {
        for second in pieces {
            generated.insert(
                format!("{first}{second}"),
                json!([first, { second: first }]),
            );
        }
    }
    documents.push(Value::Object(generated.clone()));
    generated.insert("@context".into(), json!([CONTEXT]));
    documents.push(Value::Object(generated));
    documents
}

fn run<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

fn context_list(document: &Value) -> Option<Vec<String>> {
    match document.get("@context")? {
        Value::Array(items) => Some(
            items
                .iter()
                .map(|item| item.as_str().expect("string context").to_owned())
                .collect(),
        ),
        other => panic!("context {other}"),
    }
}

#[test]
fn documents_signed_here_verify_in_affinidi() {
    for (index, document) in documents().into_iter().enumerate() {
        let signer = key(index as u8 + 1);
        let mut signed = sign_with(&signer, document);
        let proof: DataIntegrityProof =
            serde_json::from_value(signed.remove("proof").expect("proof")).expect("proof parses");
        proof
            .verify_with_public_key(
                &signed,
                signer.verifying_key().as_bytes(),
                VerifyOptions::new(),
            )
            .unwrap_or_else(|error| panic!("document {index}: {error}"));
    }
}

#[test]
fn documents_signed_by_affinidi_verify_here() {
    for (index, document) in documents().into_iter().enumerate() {
        let seed = [index as u8 + 101; 32];
        let public_key = key(index as u8 + 101).verifying_key().to_bytes();
        let method = did_key::verification_method(&public_key);
        let secret = Secret::generate_ed25519(Some(&method), Some(&seed));
        assert_eq!(secret.get_public_bytes(), public_key);
        let mut options = SignOptions::new().with_cryptosuite(CryptoSuite::EddsaJcs2022);
        if let Some(context) = context_list(&document).filter(|_| index % 3 != 0) {
            options = options.with_context(context);
        }
        let proof = run(DataIntegrityProof::sign(&document, &secret, options))
            .unwrap_or_else(|error| panic!("document {index}: {error}"));
        let mut signed = object(document.clone());
        signed.insert("proof".into(), serde_json::to_value(&proof).expect("proof"));
        let text = serde_json::to_string(&signed).expect("text");
        let checked = SignedDocument::parse(&text)
            .and_then(|document| document.check(&Expectations::purpose("assertionMethod")))
            .unwrap_or_else(|error| panic!("document {index}: {error}"));
        assert_eq!(checked.public_key(), &public_key);
        assert_eq!(Value::Object(checked.into_document()), document);
    }
}

#[test]
fn both_canonicalize_every_document_alike() {
    for (index, document) in documents().into_iter().enumerate() {
        let signer = key(index as u8 + 1);
        let ours = sign_with(&signer, document.clone());
        let method = did_key::verification_method(signer.verifying_key().as_bytes());
        let secret = Secret::generate_ed25519(Some(&method), Some(&signer.to_bytes()));
        let created = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_735_689_600);
        let mut options = SignOptions::new()
            .with_cryptosuite(CryptoSuite::EddsaJcs2022)
            .with_created(created);
        if let Some(context) = context_list(&document) {
            options = options.with_context(context);
        }
        let theirs = run(DataIntegrityProof::sign(&document, &secret, options)).expect("sign");
        assert_eq!(
            ours["proof"]["proofValue"].as_str(),
            theirs.proof_value.as_deref(),
            "document {index}"
        );
    }
}
