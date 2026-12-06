// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The credential export over a fixture catalog (never real data): the
//! output parses as Bitwarden's schema, every item and field is there, and
//! `--count` prints no secret.

use std::collections::BTreeMap;

use castellan::cxf::{Destination, Import};
use personae::{PersonaId, ProfileId};
use serde_json::json;

use super::PASSPHRASE;
use super::h2_tests::{base, config, data, vault};
use crate::credentials_export::{self as export, bitwarden as bw};
use crate::host::HostCustody;

const PASSWORD: &str = "hunter2-fixture";
const CARD: &str = "4111111111111111";
const WIFI_KEY: &str = "wifi-fixture-key";
const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const SECRETS: [&str; 5] = [PASSWORD, CARD, WIFI_KEY, SEED, "fixture-api-key"];

fn field(value: &str) -> serde_json::Value {
    json!({"fieldType": "string", "value": value})
}

fn concealed(value: &str) -> serde_json::Value {
    json!({"fieldType": "concealed-string", "value": value})
}

fn document() -> Vec<u8> {
    let items = json!([
        {"id": "aQ", "title": "Example login", "scope": {"urls": ["https://example.invalid/login"], "androidApps": []}, "credentials": [
            {"type": "basic-auth", "username": field("alice"), "password": concealed(PASSWORD)},
            {"type": "totp", "secret": SEED, "period": 30, "digits": 6, "algorithm": "sha1", "username": "alice", "issuer": "Example"}]},
        {"id": "bQ", "title": "Fixture card", "credentials": [
            {"type": "credit-card", "number": concealed(CARD), "fullName": field("Alice Example"), "cardType": field("Visa"),
             "expiryDate": {"fieldType": "year-month", "value": "2030-05"}}]},
        {"id": "cQ", "title": "Home wifi", "credentials": [
            {"type": "wifi", "ssid": field("home-net"), "passphrase": concealed(WIFI_KEY)}]},
        {"id": "dQ", "title": "A note", "credentials": [{"type": "note", "content": field("remember the milk")}]},
        {"id": "eQ", "title": "API", "credentials": [{"type": "api-key", "key": concealed("fixture-api-key"), "url": field("https://api.invalid")}]},
        {"id": "fQ", "title": "Alice Example", "credentials": [{"type": "person-name", "given": field("Alice"), "surname": field("Example")}]}
    ]);
    serde_json::to_vec(&json!({"version": {"major": 1, "minor": 0}, "exporterRpId": "example.invalid", "exporterDisplayName": "Fixture",
        "timestamp": 1, "accounts": [{"id": "YQ", "username": "Account", "email": "test@example.invalid", "collections": [], "items": items}]}))
    .unwrap()
}

/// A vault whose `work` catalog holds the fixture items, then locked.
fn fixture() -> tempfile::TempDir {
    let dir = vault();
    let mut custody = HostCustody::locked(&dir.path().join("vault"), Some("work"), Some(&data(&dir))).unwrap();
    custody.unlock(PASSPHRASE.as_bytes()).unwrap();
    let work = ProfileId("work".into());
    let persona = PersonaId::new();
    let store = &custody.credential_stores()[&work];
    let destinations = BTreeMap::from([("YQ".to_string(), Destination { persona, profile: work.clone() })]);
    let receipt = Import::read(document()).unwrap().commit(destinations, store, custody.host().unwrap().as_ref()).unwrap();
    assert_eq!(receipt.items, 6, "the fixture imports whole");
    let otp = store.otp_items(persona);
    otp.import_otpauth_uri("otpauth://hotp/Counter:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Counter&counter=7").unwrap();
    otp.import_steam_guard("steamer", "AAECAwQFBgcICQoLDA0ODxAREhM=").unwrap();
    custody.lock();
    dir
}

fn exported(dir: &tempfile::TempDir) -> (bw::Export, String) {
    let file = dir.path().join("export.json");
    let cfg = config(dir, "deny", base(json!([])));
    let said = export::run(&cfg, PASSPHRASE.as_bytes(), Some(&file), false).unwrap();
    assert!(said.contains("wrote 8 items") && !SECRETS.iter().any(|s| said.contains(s)));
    let text = std::fs::read_to_string(file).unwrap();
    (serde_json::from_str(&text).expect("parses as the Bitwarden schema"), text)
}

fn named<'a>(export: &'a bw::Export, name: &str) -> &'a bw::Entry {
    export.items.iter().find(|e| e.name == name).unwrap_or_else(|| panic!("{name} is exported"))
}

fn value<'a>(entry: &'a bw::Entry, name: &str) -> &'a str {
    &entry.fields.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("field {name}")).value
}

#[test]
fn every_fixture_item_is_exported_with_its_fields() {
    let dir = fixture();
    let (out, text) = exported(&dir);
    let raw: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(raw["encrypted"], false);
    assert!(raw["folders"].is_array());
    assert!(out.items.iter().all(|e| (1..=4).contains(&e.r#type) && e.reprompt == 0));
    assert_eq!(out.items.len(), 8);

    let login = named(&out, "Example login");
    let l = login.login.as_ref().unwrap();
    assert_eq!((login.r#type, l.username.as_deref(), l.password.as_deref()), (bw::LOGIN, Some("alice"), Some(PASSWORD)));
    assert_eq!(l.uris[0].uri, "https://example.invalid/login");
    let totp = l.totp.as_deref().unwrap();
    assert!(totp.starts_with("otpauth://totp/Example:alice?") && totp.contains(&format!("secret={SEED}")));

    let card = named(&out, "Fixture card");
    let c = card.card.as_ref().unwrap();
    assert_eq!((card.r#type, c.number.as_deref(), c.brand.as_deref()), (bw::CARD, Some(CARD), Some("Visa")));
    assert_eq!((c.exp_year.as_deref(), c.exp_month.as_deref(), c.cardholder_name.as_deref()), (Some("2030"), Some("5"), Some("Alice Example")));
    assert_eq!(value(card, "castellan-state"), "quarantined", "a card is quarantined on import and still exported");

    let wifi = named(&out, "Home wifi");
    assert_eq!(wifi.r#type, bw::NOTE);
    assert_eq!((value(wifi, "ssid"), value(wifi, "passphrase")), ("home-net", WIFI_KEY));
    assert_eq!(wifi.fields.iter().find(|f| f.name == "passphrase").unwrap().r#type, bw::FIELD_HIDDEN);

    assert_eq!(named(&out, "A note").notes.as_deref(), Some("remember the milk"));
    let api = named(&out, "API");
    assert_eq!((value(api, "key"), value(api, "url")), ("fixture-api-key", "https://api.invalid"));
    let name = named(&out, "Alice Example").identity.as_ref().unwrap();
    assert_eq!((name.first_name.as_deref(), name.last_name.as_deref()), (Some("Alice"), Some("Example")));

    let hotp = out.items.iter().find(|e| e.fields.iter().any(|f| f.name == "otpauth-hotp")).expect("an HOTP item");
    assert!(value(hotp, "otpauth-hotp").starts_with("otpauth://hotp/") && value(hotp, "otpauth-hotp").contains("counter=7"));
    assert!(hotp.login.as_ref().unwrap().totp.is_none());
    let steam = out.items.iter().find_map(|e| e.login.as_ref()?.totp.as_deref().filter(|t| t.starts_with("steam://"))).expect("a Steam item");
    assert!(steam.len() > "steam://".len());
    assert!(out.items.iter().all(|e| !value(e, "castellan-persona").is_empty()));
}

#[test]
fn the_export_is_never_written_over_a_file_and_the_count_holds_no_secret() {
    let dir = fixture();
    let file = dir.path().join("export.json");
    std::fs::write(&file, b"keep").unwrap();
    let cfg = config(&dir, "deny", base(json!([])));
    assert!(export::run(&cfg, PASSPHRASE.as_bytes(), Some(&file), false).unwrap_err().contains("already exists"));
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");

    let counted = export::run(&cfg, PASSPHRASE.as_bytes(), None, true).unwrap();
    assert!(counted.contains("items: 8") && counted.contains("quarantined items: 1") && counted.contains("credential basic-auth: 1"));
    assert!(counted.contains("credential totp: 3"), "TOTP, HOTP and Steam share a kind: {counted}");
    let lowered = counted.to_lowercase();
    for secret in SECRETS.iter().chain(&["alice", "example.invalid", "home-net"]) {
        assert!(!lowered.contains(&secret.to_lowercase()), "count leaks {secret}");
    }
    assert!(export::run(&cfg, b"wrong", None, true).is_err());
}

#[test]
fn seeds_of_sixteen_and_thirty_two_bytes_survive_the_base32_round_trip() {
    let dir = vault();
    let mut custody = HostCustody::locked(&dir.path().join("vault"), Some("work"), Some(&data(&dir))).unwrap();
    custody.unlock(PASSPHRASE.as_bytes()).unwrap();
    let work = ProfileId("work".into());
    let persona = PersonaId::new();
    let otp = custody.credential_stores()[&work].otp_items(persona);
    let seeds: [Vec<u8>; 2] = [(1..=16).collect(), (1..=32).map(|b| b * 7).collect()];
    for (i, seed) in seeds.iter().enumerate() {
        let encoded = data_encoding::BASE32_NOPAD.encode(seed);
        otp.import_otpauth_uri(&format!("otpauth://totp/Seed:{i}?secret={encoded}&issuer=Seed&digits=8")).unwrap();
    }
    let gathered = export::gather(&custody).unwrap();
    let built = export::build(&gathered);
    let mut found = Vec::new();
    for entry in &built.items {
        let uri = entry.login.as_ref().unwrap().totp.as_deref().unwrap();
        let secret = uri.split("secret=").nth(1).unwrap().split('&').next().unwrap();
        found.push(castellan::otp::base32::decode(secret).unwrap());
    }
    found.sort();
    let mut expected = seeds.to_vec();
    expected.sort();
    assert_eq!(found, expected);
}
