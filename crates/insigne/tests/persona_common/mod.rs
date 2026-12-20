#![allow(dead_code)]

use std::convert::Infallible;

use ed25519_dalek::{Signer, SigningKey};
use insigne::document::device::{DeviceDocument, Service};
use insigne::document::persona::PersonaDocument;
use insigne::document::{ProofOptions, Role, did_key, sign, sign_with_key};
use serde_json::{Map, Value};

pub const TAG_A: &str = "aaaaaaaaaaaaaaaa";
pub const TAG_B: &str = "bbbbbbbbbbbbbbb2";
pub const CREATED: &str = "2026-12-04T00:00:00Z";

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

pub fn master() -> SigningKey {
    key(1)
}

pub fn persona() -> PersonaDocument {
    PersonaDocument::new(public(1))
        .with_device(TAG_A, public(2))
        .and_then(|document| document.with_device(TAG_B, public(3)))
        .expect("persona document")
}

pub fn device_signing_key(tag: &str) -> SigningKey {
    if tag == TAG_A { key(2) } else { key(3) }
}

pub fn device(persona: &PersonaDocument, tag: &str) -> DeviceDocument {
    let seed = if tag == TAG_A { 10 } else { 20 };
    DeviceDocument::new(persona, tag)
        .and_then(|document| document.with_key(Role::Author, "mesh", public(seed)))
        .and_then(|document| document.with_key(Role::Carrier, "mesh", public(seed + 1)))
        .and_then(|document| document.with_key(Role::Agree, "mesh", [seed + 2; 32]))
        .and_then(|document| {
            document.with_service(
                "iroh",
                "mesh",
                Service::new("IrohCarrier", format!("iroh:{tag}")),
            )
        })
        .expect("device document")
}

fn signer(key: &SigningKey) -> impl FnOnce(&[u8; 64]) -> Result<[u8; 64], Infallible> + '_ {
    |hash_data| Ok(key.sign(hash_data).to_bytes())
}

pub fn text(object: Map<String, Value>) -> String {
    Value::Object(object).to_string()
}

pub fn sign_persona(document: &PersonaDocument) -> String {
    sign_persona_at(document, CREATED)
}

pub fn sign_persona_at(document: &PersonaDocument, created: &str) -> String {
    text(document.sign(created, signer(&master())).expect("sign"))
}

pub fn sign_device(document: &DeviceDocument) -> String {
    let key = device_signing_key(document.tag());
    text(document.sign(CREATED, signer(&key)).expect("sign"))
}

pub fn sign_object_as(key: &SigningKey, object: Map<String, Value>) -> String {
    sign_object_as_at(key, object, Some(CREATED))
}

pub fn sign_object_as_at(
    key: &SigningKey,
    object: Map<String, Value>,
    created: Option<&str>,
) -> String {
    let mut options = ProofOptions::new(
        did_key::verification_method(key.verifying_key().as_bytes()),
        "assertionMethod",
    );
    options.created = created.map(Into::into);
    text(sign(object, &options, signer(key)).expect("sign"))
}

pub fn sign_object_under(url: &str, key: &SigningKey, object: Map<String, Value>) -> String {
    sign_object_under_at(url, key, object, Some(CREATED))
}

pub fn sign_object_under_at(
    url: &str,
    key: &SigningKey,
    object: Map<String, Value>,
    created: Option<&str>,
) -> String {
    let mut options = ProofOptions::new(url, "assertionMethod");
    options.created = created.map(Into::into);
    let public = key.verifying_key().to_bytes();
    text(sign_with_key(object, &options, &public, signer(key)).expect("sign"))
}

pub fn edited(
    mut object: Map<String, Value>,
    edit: impl FnOnce(&mut Map<String, Value>),
) -> Map<String, Value> {
    edit(&mut object);
    object
}

pub fn array<'a>(object: &'a mut Map<String, Value>, name: &str) -> &'a mut Vec<Value> {
    object
        .get_mut(name)
        .and_then(Value::as_array_mut)
        .expect("array member")
}
