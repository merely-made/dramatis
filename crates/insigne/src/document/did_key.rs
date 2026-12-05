// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Ed25519 keys as Multikey, `did:key` and `did:key` verification methods.
//!
//! Multikey for Ed25519 is base58-btc multibase (`z`) over `0xed01` and the
//! 32 key bytes; "any other encoding MUST NOT be allowed" (Data Integrity
//! EdDSA Cryptosuites v1.0 §2.1.1). The verification method of a `did:key` is
//! `did:key:<multikey>#<multikey>` (did:key Method v0.9 §3.1.2).

use super::DocumentError;

const DID_KEY: &str = "did:key:";
const MULTIBASE_BASE58_BTC: char = 'z';
const ED25519_PREFIX: [u8; 2] = [0xed, 0x01];
const MULTIKEY_LENGTH: usize = 34;

/// An Ed25519 public key as a Multikey value (`z6Mk…`).
pub fn ed25519_multikey(public_key: &[u8; 32]) -> String {
    let mut bytes = Vec::with_capacity(MULTIKEY_LENGTH);
    bytes.extend_from_slice(&ED25519_PREFIX);
    bytes.extend_from_slice(public_key);
    format!(
        "{MULTIBASE_BASE58_BTC}{}",
        bs58::encode(bytes).into_string()
    )
}

/// An Ed25519 public key as a `did:key`.
pub fn did_key(public_key: &[u8; 32]) -> String {
    format!("{DID_KEY}{}", ed25519_multikey(public_key))
}

/// The verification method URL of an Ed25519 key's `did:key`:
/// `did:key:<multikey>#<multikey>`.
pub fn verification_method(public_key: &[u8; 32]) -> String {
    let multikey = ed25519_multikey(public_key);
    format!("{DID_KEY}{multikey}#{multikey}")
}

/// The 32 key bytes of an Ed25519 Multikey value.
///
/// # Errors
///
/// [`DocumentError::MultikeyEncoding`] if the value is not `z` base58-btc,
/// [`DocumentError::MultikeyPrefix`] if it does not begin `0xed01`, and
/// [`DocumentError::MultikeyLength`] if it is not 34 bytes.
pub fn public_key_from_multikey(multikey: &str) -> Result<[u8; 32], DocumentError> {
    let encoded = multikey
        .strip_prefix(MULTIBASE_BASE58_BTC)
        .ok_or(DocumentError::MultikeyEncoding)?;
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| DocumentError::MultikeyEncoding)?;
    if !bytes.starts_with(&ED25519_PREFIX) {
        return Err(DocumentError::MultikeyPrefix);
    }
    if bytes.len() != MULTIKEY_LENGTH {
        return Err(DocumentError::MultikeyLength);
    }
    let mut key = [0; 32];
    key.copy_from_slice(&bytes[ED25519_PREFIX.len()..]);
    Ok(key)
}

/// The 32 key bytes of an Ed25519 `did:key` (no fragment).
///
/// # Errors
///
/// [`DocumentError::NotDidKey`] if the text is not `did:key:` followed by a
/// value, and the errors of [`public_key_from_multikey`].
pub fn public_key_from_did_key(did: &str) -> Result<[u8; 32], DocumentError> {
    let multikey = did.strip_prefix(DID_KEY).ok_or(DocumentError::NotDidKey)?;
    if multikey.is_empty() || multikey.contains(['#', '?', '/', ':']) {
        return Err(DocumentError::NotDidKey);
    }
    public_key_from_multikey(multikey)
}

/// The 32 key bytes named by a `did:key` verification method URL, which must
/// repeat the same Multikey value as its fragment.
///
/// # Errors
///
/// [`DocumentError::NotDidKey`] if the URL is not `did:key:<mb>#<mb>` with
/// the same value twice, and the errors of [`public_key_from_multikey`].
pub fn public_key_from_verification_method(url: &str) -> Result<[u8; 32], DocumentError> {
    let (did, fragment) = url.split_once('#').ok_or(DocumentError::NotDidKey)?;
    if did.strip_prefix(DID_KEY) != Some(fragment) {
        return Err(DocumentError::NotDidKey);
    }
    public_key_from_did_key(did)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::TypedKey;

    #[test]
    fn agrees_with_typed_key_and_round_trips() {
        for seed in [0_u8, 1, 0x7f, 0xff] {
            let key = [seed; 32];
            assert_eq!(did_key(&key), TypedKey::ed25519(key).to_text());
            assert_eq!(public_key_from_did_key(&did_key(&key)), Ok(key));
            assert_eq!(
                public_key_from_verification_method(&verification_method(&key)),
                Ok(key)
            );
        }
    }
}
