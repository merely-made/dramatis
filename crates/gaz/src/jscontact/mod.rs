use core::fmt;

use serde::{Deserialize, Serialize};

use crate::{Anchor, AttestedKey, Contact, EndpointKind, HandleKind, RootKey, TypedKey};

mod card;
mod exchange;
mod strict_json;

pub use card::Card;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExchangeError {
    Invalid(String),
    LocalAnchorRequired,
    ExtensionDomain,
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => write!(f, "JSContact: {message}"),
            Self::LocalAnchorRequired => {
                f.write_str("JSContact uid requires a caller-supplied local anchor")
            },
            Self::ExtensionDomain => {
                f.write_str("JSContact extensions require a host-controlled domain prefix")
            },
        }
    }
}

impl std::error::Error for ExchangeError {}

pub(super) fn invalid(message: impl Into<String>) -> ExchangeError {
    ExchangeError::Invalid(message.into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityClaim {
    pub anchor: Anchor,
    pub root_line: Vec<RootKey>,
    pub attested: Vec<AttestedKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicHandle {
    pub kind: HandleKind,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicEndpoint {
    pub kind: EndpointKind,
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicCard {
    pub name: String,
    pub identity: IdentityClaim,
    pub handles: Vec<PublicHandle>,
    pub endpoints: Vec<PublicEndpoint>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ImportedCard {
    pub contact: Contact,
    pub source: Card,
    pub unbound_keys: Vec<TypedKey>,
}

#[derive(Clone, Debug)]
pub struct JsContactFormat {
    domain: String,
}

impl JsContactFormat {
    pub fn new(domain: &str) -> Result<Self, ExchangeError> {
        let domain = domain.to_ascii_lowercase();
        if domain == "ietf.org"
            || domain.ends_with(".ietf.org")
            || !domain.contains('.')
            || !domain.split('.').all(|label| {
                let bytes = label.as_bytes();
                !bytes.is_empty()
                    && bytes[0].is_ascii_alphanumeric()
                    && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            })
        {
            return Err(ExchangeError::ExtensionDomain);
        }
        Ok(Self { domain })
    }

    pub(super) fn property(&self, name: &str) -> String {
        format!("{}:{name}", self.domain)
    }
}

#[cfg(test)]
mod tests;
