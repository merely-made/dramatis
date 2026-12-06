// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The owner's client file and configuration as the custodian reads them.
//! Forms an earlier build wrote (a service install's) are refused by name
//! and left where they are.

use std::path::Path;

use custody_wire::{ServerExpectation, place::old_form};
use serde::Deserialize;
use serde_json::Value;

/// The client file Djinn reads (`dramatis_resident::custodian::InstalledCustodian`),
/// found under [`custody_wire::place`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFile {
    pub endpoint: String,
    pub server: ServerExpectation,
}

impl ClientFile {
    pub fn read(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let value = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_value(path, value)
    }

    pub fn from_value(path: &Path, value: Value) -> Result<Self, String> {
        if value.get("agent").is_some() {
            return Err(old_form(path, "it names an SSH agent endpoint"));
        }
        serde_json::from_value(value).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// Refuse a configuration written for a service install, a consent channel,
/// or from before Djinn's grants and the consent mode left the file.
pub fn check_config(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(());
    };
    let rules = value.get("principals").and_then(Value::as_array);
    let form = if value.get("consent").is_some() {
        Some("it states a consent mode; the custodian reads that from the host. Move it aside and rerun `djinn-custodian setup`")
    } else if rules.is_some_and(|rules| rules.iter().any(|rule| rule["name"] == crate::policy::DJINN && rule.get("grants").is_some())) {
        Some("its djinn entry states grants; they live in the binary. Move it aside and rerun `djinn-custodian setup`")
    } else if value.get("vault").is_some_and(|vault| vault.get("agent_endpoint").is_some()) {
        Some("it names an SSH agent endpoint")
    } else if value.get("principals").and_then(Value::as_array).is_some_and(|rules| {
        rules.iter().any(|rule| rule.get("consent_channel").is_some() || rule.pointer("/match/windows-image").is_some())
    }) {
        Some("it names a consent channel principal")
    } else {
        None
    };
    form.map_or(Ok(()), |form| Err(old_form(path, form)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_file_with_an_agent_is_an_old_form() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.json");
        std::fs::write(&path, br#"{"endpoint": "pipe-x", "server": {"windows_sids": ["S-1-5-21-1"]}}"#).unwrap();
        assert_eq!(ClientFile::read(&path).unwrap().server.windows_sids, vec!["S-1-5-21-1".to_string()]);
        std::fs::write(&path, br#"{"endpoint": "x", "server": {}, "agent": "a"}"#).unwrap();
        let old = ClientFile::read(&path).unwrap_err();
        assert!(old.contains("is in an old form this build does not read (it names an SSH agent endpoint); it is left as it is"), "{old}");
        std::fs::write(&path, br#"{"endpoint": "x", "server": {}, "extra": 1}"#).unwrap();
        assert!(ClientFile::read(&path).is_err(), "unknown fields are refused");
        assert!(ClientFile::read(&dir.path().join("absent.json")).is_err());
    }

    #[test]
    fn a_service_era_configuration_is_an_old_form() {
        let path = Path::new("o.json");
        for old in [
            r#"{"consent": "channel", "principals": []}"#,
            r#"{"consent": "polkit", "principals": []}"#,
            r#"{"principals": [{"name": "djinn", "match": {"unix-uid": 1}, "grants": []}]}"#,
            r#"{"consent": "polkit", "vault": {"directory": "/v", "agent_endpoint": "/a"}, "principals": []}"#,
            r#"{"consent": "polkit", "principals": [{"name": "c", "match": {"unix-uid": 1}, "consent_channel": true}]}"#,
            r#"{"consent": "polkit", "principals": [{"name": "c", "match": {"windows-image": {"sid": "S", "image": "C:/x"}}}]}"#,
        ] {
            let error = check_config(path, old.as_bytes()).unwrap_err();
            assert!(error.starts_with("o.json is in an old form this build does not read ("), "{error}");
            assert!(error.ends_with("); it is left as it is"), "{error}");
        }
        assert!(check_config(path, br#"{"principals": [{"name": "djinn", "match": {"unix-uid": 1}}, {"name": "x", "match": {"unix-uid": 2}, "grants": []}]}"#).is_ok());
        let said = check_config(path, br#"{"consent": "polkit"}"#).unwrap_err();
        assert!(said.contains("rerun `djinn-custodian setup`"), "{said}");
    }
}
