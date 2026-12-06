//! Djinn's grants come from the binary, for the entry named `djinn`.

use serde_json::json;

use crate::policy::{Config, DJINN, Matcher, djinn_grants};

fn parse(value: serde_json::Value) -> Config {
    Config::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}

#[test]
fn a_signed_djinn_entry_without_grants_takes_the_builtins_and_nothing_is_implied() {
    let dir = tempfile::tempdir().unwrap();
    let signed = json!({"signed": {"team": "TEAM", "identifier": "com.merely.djinn", "certificate_sha1": "ab".repeat(20)}});
    let config = parse(json!({
        "vault": {"directory": dir.path()}, "owner": {"unix_uid": 501},
        "envelope": {"access_group": "TEAM.com.merely.djinn.custodian"},
        "principals": [{"name": "djinn", "match": signed}]
    }));
    assert_eq!(config.principals.len(), 1);
    assert!(matches!(config.principals[0].matcher, Matcher::Signed { .. }));
    let built: Vec<_> = serde_json::from_value::<Vec<crate::policy::Grant>>(djinn_grants("per-generation", "per-operation")).unwrap();
    assert_eq!(config.principals[0].grants.len(), built.len());
}

#[test]
fn other_entries_carry_their_own_grants_and_djinn_is_still_implied_from_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let config = parse(json!({
        "vault": {"directory": dir.path()}, "owner": {"unix_uid": 1000},
        "principals": [{"name": "tool", "match": {"unix-uid": 2000}, "grants": [{"operation": "status"}]}]
    }));
    let names: Vec<_> = config.principals.iter().map(|rule| rule.name.as_str()).collect();
    assert_eq!(names, ["tool", DJINN]);
    assert_eq!(config.principals[0].grants.len(), 1);
    assert_eq!(config.principals[1].matcher, Matcher::UnixUid(1000));
}

#[test]
fn the_builtins_cover_device_keys_under_any_label_and_any_stays_in_device_grants() {
    let dir = tempfile::tempdir().unwrap();
    let base = |grant: serde_json::Value| {
        let value = json!({
            "vault": {"directory": dir.path()}, "owner": {"unix_uid": 1000},
            "principals": [{"name": "tool", "match": {"unix-uid": 2000}, "grants": [grant]}]
        });
        Config::parse(&serde_json::to_vec(&value).unwrap())
    };
    let device = base(json!({"operation": "sign", "profile": "current", "consent": "per-generation",
        "purpose": {"purpose": "device", "labels": ["any"]}}));
    assert!(device.is_ok(), "an owner's device grant may name any label");
    for grant in [
        json!({"operation": "release", "profile": "current", "consent": "per-generation", "salts": ["any"]}),
        json!({"operation": "attest", "profile": "current", "consent": "per-generation", "salts": ["any"]}),
        json!({"operation": "sign", "profile": "current", "consent": "per-generation",
            "purpose": {"purpose": "derived", "salts": ["any"]}}),
    ] {
        let error = base(grant).unwrap_err().to_string();
        assert!(error.contains("device labels only"), "{error}");
    }
    let built = djinn_grants("per-generation", "per-operation");
    let has_device = built.as_array().unwrap().iter().any(|g| g["purpose"]["purpose"] == "device" && g["purpose"]["labels"] == json!(["any"]) && g["consent"] == "per-generation");
    assert!(has_device, "the built-ins carry the device grant");
    assert!(crate::policy::SaltRule::Any.allows(b"mesh") && !crate::policy::SaltRule::Any.allows(b""));
}
