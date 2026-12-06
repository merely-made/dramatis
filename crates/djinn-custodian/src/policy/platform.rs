// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use serde::Deserialize;

/// The data-protection Keychain envelope (custody plan H1): where the
/// custodian's sealing root lives, and under which access group.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeConfig {
    /// The custodian's own Keychain access group, `TEAMID.identifier`; the
    /// signed bundle's entitlement and provisioning profile must carry it.
    pub access_group: String,
    /// The Keychain service the sealing root is filed under.
    #[serde(default = "default_envelope_service")]
    pub service: String,
}

fn default_envelope_service() -> String {
    "com.merely.djinn.custodian.envelope".into()
}

impl EnvelopeConfig {
    /// Why this envelope is refused in a configuration, if it is.
    pub(super) fn check(&self, development: bool) -> Result<(), String> {
        let plain = |text: &str| {
            !text.is_empty()
                && text.len() <= 128
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        };
        if !(plain(&self.service)
            && self
                .access_group
                .split_once('.')
                .is_some_and(|(team, id)| plain(team) && plain(id)))
        {
            return Err("the envelope names an invalid Keychain access group or service".into());
        }
        if development {
            return Err("a custodian with a Keychain envelope is never a development one: its configuration would be caller-chosen".into());
        }
        Ok(())
    }
}

/// The vault owner's desktop account.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    #[serde(default)]
    pub unix_uid: Option<u32>,
    #[serde(default)]
    pub windows_sid: Option<String>,
}

/// Which prompt decides petitions. Each is run by the custodian itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentMode {
    /// Nobody: every petition is refused.
    #[default]
    Deny,
    /// The OS's own owner check in the custodian's desktop session: Windows
    /// Hello, or macOS LocalAuthentication. Without a desktop it refuses.
    Prompt,
    /// Linux polkit with an interactive authentication of the requester's
    /// session (`auth_self`), run by the custodian itself.
    Polkit,
}

impl ConsentMode {
    /// The mode this host supports, read at start: Windows Hello or macOS
    /// LocalAuthentication; on Linux polkit when it declares the custody
    /// action (`pkaction` exits 0), else nobody.
    #[must_use]
    pub fn for_host() -> Self {
        if cfg!(any(windows, target_os = "macos")) {
            Self::Prompt
        } else if polkit_declared() {
            Self::Polkit
        } else {
            Self::Deny
        }
    }
}

/// Whether polkit declares the custody action: `pkaction` at its absolute
/// path exits 0. Anything else means no.
#[must_use]
pub fn polkit_declared() -> bool {
    cfg!(unix)
        && std::process::Command::new("/usr/bin/pkaction")
            .args(["--action-id", crate::consent::POLKIT_ACTION])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
}
