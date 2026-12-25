use serde::Deserialize;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum SaltRule {
    Any,
    Exact(String),
    Prefix(String),
    ExactHex(String),
    PrefixHex(String),
    Delegation(String),
    Named(String),
}

fn hex(text: &str) -> Option<Vec<u8>> {
    (text.len() % 2 == 0)
        .then(|| (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect())
        .flatten()
}

fn prefixed(salt: &[u8], prefix: &[u8]) -> bool {
    salt.len() > prefix.len() && salt.starts_with(prefix)
}

impl SaltRule {
    pub fn allows(&self, salt: &[u8]) -> bool {
        if salt.is_empty() {
            return false;
        }
        match self {
            Self::Any => true,
            Self::Exact(exact) => salt == exact.as_bytes(),
            Self::Prefix(prefix) => prefixed(salt, prefix.as_bytes()),
            Self::ExactHex(exact) => hex(exact).is_some_and(|exact| salt == exact.as_slice()),
            Self::PrefixHex(prefix) => hex(prefix).is_some_and(|prefix| prefixed(salt, &prefix)),
            Self::Delegation(domain) => prefixed(salt, &insigne::delegation::delegation_signing_prefix(domain)),
            Self::Named(name) => match name.as_str() {
                "reticulum" => personae::reticulum::is_reticulum_salt(salt),
                "tucket-station" => personae::tucket::is_station_salt(salt),
                "sennet-station" => personae::sennet::is_station_salt(salt),
                _ => false,
            },
        }
    }

    pub(super) fn valid(&self) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(text) | Self::Prefix(text) | Self::Delegation(text) => !text.is_empty(),
            Self::ExactHex(text) | Self::PrefixHex(text) => hex(text).is_some_and(|b| !b.is_empty()),
            Self::Named(name) => matches!(name.as_str(), "reticulum" | "tucket-station" | "sennet-station"),
        }
    }

    pub(super) fn describe(&self) -> String {
        match self {
            Self::Any => "any".into(),
            Self::Exact(exact) => exact.clone(),
            Self::Prefix(prefix) => format!("{prefix}*"),
            Self::ExactHex(exact) => format!("hex:{exact}"),
            Self::PrefixHex(prefix) => format!("hex:{prefix}*"),
            Self::Delegation(domain) => format!("delegation:{domain}*"),
            Self::Named(name) => format!("named:{name}"),
        }
    }
}
