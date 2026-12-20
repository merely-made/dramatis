use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeConfig {
    pub access_group: String,
    #[serde(default = "default_envelope_service")]
    pub service: String,
}

fn default_envelope_service() -> String {
    "com.merely.djinn.custodian.envelope".into()
}

impl EnvelopeConfig {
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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    #[serde(default)]
    pub unix_uid: Option<u32>,
    #[serde(default)]
    pub windows_sid: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentMode {
    #[default]
    Deny,
    Prompt,
    Polkit,
}

impl ConsentMode {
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
