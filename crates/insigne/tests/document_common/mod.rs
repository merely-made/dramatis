// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Helpers shared by the `document` tests.

#![allow(dead_code)]

use ed25519_dalek::{Signer, SigningKey};
use insigne::document::{ProofOptions, did_key};
use serde_json::{Map, Value};

pub fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2, "hex length");
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("hex");
    }
    bytes
}

pub fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(object) => object,
        other => panic!("not an object: {other}"),
    }
}

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn options_for(key: &SigningKey) -> ProofOptions {
    let mut options = ProofOptions::new(
        did_key::verification_method(key.verifying_key().as_bytes()),
        "assertionMethod",
    );
    options.created = Some("2025-01-01T00:00:00Z".into());
    options
}

/// Sign `document` with `key` in process.
pub fn sign_with(key: &SigningKey, document: Value) -> Map<String, Value> {
    insigne::document::sign(object(document), &options_for(key), |hash_data| {
        Ok::<_, std::convert::Infallible>(key.sign(hash_data).to_bytes())
    })
    .expect("sign")
}
