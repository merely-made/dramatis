// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! JSON documents signed with the W3C Data Integrity cryptosuite
//! `eddsa-jcs-2022` (Data Integrity EdDSA Cryptosuites v1.0 §3.3) under a
//! `did:key` verification method. Behind the `document` feature.
//!
//! JCS is `serde_json_canonicalizer`, the hash `sha2`, the signature check
//! `ed25519-dalek`'s `verify_strict`, base58-btc `bs58`. Only the envelope
//! is here (persona document D9).
//!
//! What is refused beyond the suite's own checks, so that no rule of JCS or
//! of proof sets is ever reached: any JSON number, duplicate keys in input
//! text, a proof array, `previousProof`, and any verification method other
//! than a `did:key` unless the caller resolves it
//! ([`SignedDocument::check_with`], [`sign_with_key`]).
//!
//! [`sign`] takes the signing step as a function, so the key can stay in a
//! custody process. [`SignedDocument::check`] yields a [`CheckedDocument`],
//! which only a passing check makes.
//!
//! On the envelope sit two controlled identifier documents: the
//! [`persona::PersonaDocument`], the master's list of its devices' signing
//! keys and its purpose keys, and the [`device::DeviceDocument`], one
//! device's own keys and services, signed by the key the persona document
//! lists for it. Each is read as a [`Dated`] document: its proof must say
//! when it was made, and the later one stands (persona document D36). A
//! [`directory::Directory`] holds them for any number of personas and says
//! where a key is listed (D44).

mod controlled;
mod dated;
mod datetime;
pub mod device;
pub mod did_key;
pub mod directory;
mod error;
mod json;
mod names;
pub mod persona;
mod persona_error;
mod suite;
mod verify;

pub use controlled::{CONTEXT, PROOF_PURPOSE, uuid_urn};
pub use dated::{Dated, is_utc_seconds};
pub use datetime::is_date_time_stamp;
pub use error::{DocumentError, SignError};
pub use names::Role;
pub use persona_error::PersonaError;
pub use suite::{
    CRYPTOSUITE, PROOF_TYPE, ProofOptions, configure, hash, sign, sign_with_key, transform,
};
pub use verify::{CheckedDocument, Expectations, SignedDocument};
