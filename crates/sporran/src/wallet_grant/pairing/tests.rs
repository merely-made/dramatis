// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The pairing exchange (phase E1): one code and one key for two honest
//! machines, and a refusal or a different code for everything else.

use super::super::test_support::*;
use super::*;

const NOW: u64 = 1_700_000_002;

fn claims(label: &str) -> PairingClaims {
    PairingClaims {
        device_id: fixture_device(),
        delegatee_pubkey: DevicePublicKey::from(delegatee().public_key()),
        label: label.into(),
        exposure: DeviceExposure::ExposedEgress,
        documents: vec![PairingDeviceDocument {
            persona_id: fixture_persona(),
            tag: "abcdefghijk23456".into(),
            key: [9; 32],
        }],
    }
}

/// A ticket as the second machine reads it off the first's screen.
fn scanned(offer: &PairingOffer) -> RemoteAuthPairingTicket {
    let bytes = encode_remote_auth_pairing_ticket(offer.ticket()).unwrap();
    decode_remote_auth_pairing_ticket(&bytes).unwrap()
}

fn offer() -> PairingOffer {
    PairingOffer::mint(&sample_pairing_ticket_request()).unwrap()
}

#[test]
fn both_machines_reach_one_code_and_one_wrapping_key() {
    let offer = offer();
    let answer = PairingAnswer::new(scanned(&offer), claims("Pocket"), NOW).unwrap();
    let (reveal, first) = offer.accept(answer.response(), NOW).unwrap();
    let second = answer.reveal(&reveal, NOW).unwrap();
    assert_eq!(first.code(), second.code());
    // Three numbers of four digits, 1000 to 9191, as Matrix's `decimal` gives.
    let numbers: Vec<u16> = first
        .code()
        .split('-')
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(numbers.len(), 3);
    assert!(numbers.iter().all(|n| (1000..=9191).contains(n)));
    let (first, second) = (first.confirm(), second.confirm());
    assert_eq!(first.wrapping_key(), second.wrapping_key());
    assert_eq!(first.response(), second.response());
    assert_eq!(first.ticket(), second.ticket());
}

#[test]
fn two_pairings_never_share_a_key_or_a_commitment() {
    let (one, two) = (offer(), offer());
    assert_ne!(one.ticket().commitment, two.ticket().commitment);
    assert_ne!(one.ticket().pairing_secret, two.ticket().pairing_secret);
    let pair = |offer: PairingOffer| {
        let answer = PairingAnswer::new(scanned(&offer), claims("Pocket"), NOW).unwrap();
        let (reveal, _) = offer.accept(answer.response(), NOW).unwrap();
        answer
            .reveal(&reveal, NOW)
            .unwrap()
            .confirm()
            .wrapping_key()
    };
    assert_ne!(pair(one), pair(two));
}

#[test]
fn a_key_that_is_not_the_committed_one_is_refused() {
    let offer = offer();
    let answer = PairingAnswer::new(scanned(&offer), claims("Pocket"), NOW).unwrap();
    let (mut reveal, _) = offer.accept(answer.response(), NOW).unwrap();
    reveal.exchange_key = Sas::new().public_key().to_bytes();
    assert_eq!(
        answer.reveal(&reveal, NOW).err(),
        Some(PairingError::Commitment)
    );
}

#[test]
fn a_ticket_changed_on_the_way_fails_its_commitment() {
    let offer = offer();
    let mut ticket = scanned(&offer);
    ticket.scopes.push("device.admin".into());
    let answer = PairingAnswer::new(ticket, claims("Pocket"), NOW).unwrap();
    let (reveal, _) = offer.accept(answer.response(), NOW).unwrap();
    assert_eq!(
        answer.reveal(&reveal, NOW).err(),
        Some(PairingError::Commitment)
    );
}

#[test]
fn a_changed_response_gives_another_code_and_another_key() {
    let offer = offer();
    let answer = PairingAnswer::new(scanned(&offer), claims("Pocket"), NOW).unwrap();
    // Someone between them rewrites what the second machine says of itself.
    let mut changed = answer.response().clone();
    changed.documents[0].key = [8; 32];
    let (reveal, first) = offer.accept(&changed, NOW).unwrap();
    let second = answer.reveal(&reveal, NOW).unwrap();
    assert_ne!(first.code(), second.code());
    assert_ne!(
        first.confirm().wrapping_key(),
        second.confirm().wrapping_key()
    );
}

#[test]
fn a_machine_in_the_middle_leaves_the_two_screens_with_different_codes() {
    let offer = offer();
    let answer = PairingAnswer::new(scanned(&offer), claims("Pocket"), NOW).unwrap();
    // It answers the first machine with a key of its own. To the second it
    // can only pass the first's real key, the one the ticket committed to.
    let middle = Sas::new();
    let mut forged = answer.response().clone();
    forged.exchange_key = middle.public_key().to_bytes();
    let (reveal, first) = offer.accept(&forged, NOW).unwrap();
    let second = answer.reveal(&reveal, NOW).unwrap();
    assert_ne!(first.code(), second.code());
}

#[test]
fn an_expired_ticket_another_tickets_messages_and_another_version_are_refused() {
    let late = sample_pairing_ticket_request().pair_by_ms;
    let offer_one = offer();
    assert_eq!(
        PairingAnswer::new(scanned(&offer_one), claims("Pocket"), late).err(),
        Some(PairingError::Expired)
    );
    let answer = PairingAnswer::new(scanned(&offer_one), claims("Pocket"), NOW).unwrap();
    assert_eq!(
        offer_one.accept(answer.response(), late).err(),
        Some(PairingError::Expired)
    );
    // Another pairing's response and reveal.
    let (one, two) = (offer(), offer());
    let answer_two = PairingAnswer::new(scanned(&two), claims("Pocket"), NOW).unwrap();
    assert_eq!(
        one.accept(answer_two.response(), NOW).err(),
        Some(PairingError::WrongTicket)
    );
    let three = offer();
    let answer_three = PairingAnswer::new(scanned(&three), claims("Pocket"), NOW).unwrap();
    let (reveal_three, _) = three.accept(answer_three.response(), NOW).unwrap();
    assert_eq!(
        answer_two.reveal(&reveal_three, NOW).err(),
        Some(PairingError::WrongTicket)
    );
    // The first machine's reveal arrives after the deadline.
    let four = offer();
    let answer_four = PairingAnswer::new(scanned(&four), claims("Pocket"), NOW).unwrap();
    let (reveal_four, _) = four.accept(answer_four.response(), NOW).unwrap();
    assert_eq!(
        answer_four.reveal(&reveal_four, late).err(),
        Some(PairingError::Expired)
    );
    let mut old = scanned(&two);
    old.schema_version = 1;
    assert_eq!(
        PairingAnswer::new(old, claims("Pocket"), NOW).err(),
        Some(PairingError::Version)
    );
}

#[test]
fn a_confirmed_pairings_mac_passes_only_its_own_bytes_between_its_own_machines() {
    let confirmed = || {
        let offer = offer();
        let answer = PairingAnswer::new(scanned(&offer), claims("Pocket"), NOW).unwrap();
        let (reveal, first) = offer.accept(answer.response(), NOW).unwrap();
        (
            first.confirm(),
            answer.reveal(&reveal, NOW).unwrap().confirm(),
        )
    };
    let (first, second) = confirmed();
    let mac = first.mac(b"bundle");
    assert_eq!(second.verify(b"bundle", &mac), Ok(()));
    assert_eq!(second.verify(b"bundlf", &mac), Err(PairingError::Mac));
    assert_eq!(
        second.verify(b"bundle", "not base64!"),
        Err(PairingError::Mac)
    );
    let (_, other) = confirmed();
    assert_eq!(other.verify(b"bundle", &mac), Err(PairingError::Mac));
}

#[test]
fn the_commitment_is_sha256_over_the_keys_base64_then_the_terms() {
    let offer = offer();
    let answer = PairingAnswer::new(scanned(&offer), claims("Pocket"), NOW).unwrap();
    let ticket = offer.ticket().clone();
    let (reveal, _) = offer.accept(answer.response(), NOW).unwrap();
    let key = Curve25519PublicKey::from_bytes(reveal.exchange_key);
    let mut hasher = Sha256::new();
    hasher.update(key.to_base64());
    hasher.update(terms(&ticket).unwrap());
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(ticket.commitment, expected);
    assert!(!key.to_base64().ends_with('='), "unpadded");
}
