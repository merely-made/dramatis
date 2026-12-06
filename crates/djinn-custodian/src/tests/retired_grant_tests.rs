//! An installed policy from before the credential catalog left the custodian.

use crate::policy::Config;

#[test]
fn a_retired_credentials_grant_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = serde_json::to_vec(&serde_json::json!({
        "vault": {"directory": dir.path()}, "owner": {"unix_uid": 1000}, "consent": "prompt",
        "principals": [{"name": "djinn", "match": {"unix-uid": 1000}, "grants": [
            {"operation": "status"}, {"operation": "credentials", "consent": "per-generation"}]}]
    }))
    .unwrap();
    let error = Config::parse(&bytes).unwrap_err().to_string();
    assert!(error.contains("\"credentials\"") && error.contains("retired") && error.contains("reinstall the policy from the template"), "{error}");
}
