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
