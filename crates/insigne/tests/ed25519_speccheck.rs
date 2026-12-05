// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Measure 5 (persona document D9): the twelve Ed25519 edge vectors of
//! "Taming the many EdDSAs" (Chalkias, Garillot, Nikolaenko, SSR 2020) run
//! against `ed25519_dalek::VerifyingKey::verify_strict`, the call the
//! `document` proof checks with.
//!
//! Vectors copied from `cases.json` of
//! https://github.com/novifinancial/ed25519-speccheck (main, read
//! 2026-12-04), Copyright the ed25519-speccheck authors, licensed under the
//! Apache License, Version 2.0 (https://www.apache.org/licenses/LICENSE-2.0).
//!
//! Expected outcomes, from the repository README's condition table: a
//! verifier that is strongly unforgeable and strongly binding refuses a
//! small-order key or R (vectors 0 to 2, 10, 11), S ≥ L (6, 7) and a
//! non-canonical R or key (8 to 11). Vectors 4 and 5 separate the cofactored
//! from the cofactorless equation, which either property allows; the
//! README's "Dalek strict" and "LibSodium" rows, both cofactorless, refuse
//! them. That leaves vector 3 alone accepted. The README's plain "Dalek" row
//! is checked too, against `verify`, so the vectors are known to be read
//! right.

#![cfg(feature = "document")]

mod document_common;

use document_common::hex;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

/// (message, public key, signature), in the order of `cases.json`.
const CASES: [(&str, &str, &str); 12] = [
    (
        "8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a0000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
    ),
    (
        "aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab",
        "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e",
    ),
    (
        "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
        "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
        "9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009",
    ),
    (
        "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
        "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
        "160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed5125ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09",
    ),
    (
        "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
        "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
        "21122a84e0b5fca4052f5b1235c80a537878b38f3142356b2c2384ebad4668b7e40bc836dac0f71076f9abe3a53f9c03c1ceeeddb658d0030494ace586687405",
    ),
    (
        "85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
        "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
        "e96f66be976d82e60150baecff9906684aebb1ef181f67a7189ac78ea23b6c0e547f7690a0e2ddcd04d87dbc3490dc19b3b3052f7ff0538cb68afb369ba3a514",
    ),
    (
        "85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
        "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
        "8ce5b96c8f26d0ab6c47958c9e68b937104cd36e13c33566acd2fe8d38aa19427e71f98a473474f2f13f06f97c20d58cc3f54b8bd0d272f42b695dd7e89a8c22",
    ),
    (
        "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
        "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff03be9678ac102edcd92b0210bb34d7428d12ffc5df5f37e359941266a4e35f0f",
    ),
    (
        "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
        "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908",
    ),
    (
        "e96b7021eb39c1a163b6da4e3093dcd3f21387da4cc4572be588fafae23c155b",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dca5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
    ),
    (
        "39a591f5321bbe07fd5a23dc2f39d025d74526615746727ceefd6e82ae65c06f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dca5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
    ),
];

/// A strongly unforgeable, strongly binding, cofactorless verifier: only
/// vector 3 verifies.
const STRICT: [bool; 12] = [
    false, false, false, true, false, false, false, false, false, false, false, false,
];

/// The README's "Dalek" row (`verify`, not strict): the instrument's
/// positive control.
const DALEK_LAX: [bool; 12] = [
    true, true, true, true, false, false, false, false, false, false, false, true,
];

fn outcomes(check: impl Fn(&VerifyingKey, &[u8], &Signature) -> bool) -> [bool; 12] {
    CASES.map(|(message, key, signature)| {
        let message = hex::<32>(message);
        let Ok(key) = VerifyingKey::from_bytes(&hex::<32>(key)) else {
            return false;
        };
        check(
            &key,
            &message,
            &Signature::from_bytes(&hex::<64>(signature)),
        )
    })
}

#[test]
fn verify_strict_gives_the_strongly_binding_outcome_for_every_vector() {
    let strict = outcomes(|key, message, signature| key.verify_strict(message, signature).is_ok());
    assert_eq!(strict, STRICT);
}

#[test]
fn lax_verify_reproduces_the_readme_dalek_row() {
    let lax = outcomes(|key, message, signature| key.verify(message, signature).is_ok());
    assert_eq!(lax, DALEK_LAX);
}
