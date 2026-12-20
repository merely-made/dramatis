use crate::policy::Config;

fn with(envelope: &str, development: bool) -> Result<Config, crate::policy::PolicyError> {
    let directory = serde_json::to_string(&std::env::temp_dir().join("djinn-envelope-vault")).unwrap();
    let json = format!(
        r#"{{"vault": {{"directory": {directory}}}, "owner": {{"unix_uid": 501}}, "consent": "deny",
            "development": {development}, "envelope": {envelope}, "principals": []}}"#
    );
    Config::parse(json.as_bytes())
}

#[test]
fn a_team_prefixed_group_parses_with_the_default_service() {
    let config = with(
        r#"{"access_group": "HWVZ5S7ACJ.com.merely.djinn.custodian"}"#,
        false,
    )
    .unwrap();
    let envelope = config.envelope.unwrap();
    assert_eq!(
        envelope.access_group,
        "HWVZ5S7ACJ.com.merely.djinn.custodian"
    );
    assert_eq!(envelope.service, "com.merely.djinn.custodian.envelope");
}

#[test]
fn a_malformed_group_or_service_is_refused() {
    for bad in [
        r#"{"access_group": ""}"#,
        r#"{"access_group": "NoTeamDot"}"#,
        r#"{"access_group": "TEAM.id with space"}"#,
        r#"{"access_group": "TEAM.id", "service": ""}"#,
        r#"{"access_group": "TEAM.id", "service": "a/b"}"#,
        r#"{"access_group": "TEAM.id", "extra": 1}"#,
    ] {
        assert!(with(bad, false).is_err(), "{bad}");
    }
}

#[test]
fn a_development_custodian_cannot_hold_an_envelope() {
    assert!(with(r#"{"access_group": "TEAM.id"}"#, true).is_err());
    assert!(with(r#"{"access_group": "TEAM.id"}"#, false).is_ok());
}
