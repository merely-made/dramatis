// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Salt rules: the namespaces a release, attestation or signing grant names.

use serde::Deserialize;

/// One release namespace. An empty salt is the master's place and no rule
/// admits it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum SaltRule {
    /// Any non-empty label. Only a device grant's labels may use it: the
    /// door decides which label an application gets, so the custodian does
    /// not list them. Policy validation refuses it anywhere else.
    Any,
    /// Exactly this UTF-8 salt.
    Exact(String),
    /// Any longer salt with this UTF-8 prefix.
    Prefix(String),
    /// Exactly these bytes, as hex.
    ExactHex(String),
    /// Any longer salt beginning with these bytes, as hex.
    PrefixHex(String),
    /// Every delegation scope key in this insigne domain.
    Delegation(String),
    /// A family matcher: `reticulum`, `tucket-station` or `sennet-station`;
    /// or `djinn-door`, exactly the open profile's two door keys.
    Named(String),
}

/// Djinn's door keys for the profile whose master is `master`: the local
/// grant's delegation signer and the session signer bound to its local
/// network (`djinn::door::local_session::door_salts`, pinned against this by
/// Djinn's tests). Naming them exactly keeps every other `mere.graphshell`
/// delegation key sign-only.
pub fn door_salts(master: &[u8; 32]) -> [Vec<u8>; 2] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mere.graphshell/local-browser-network/v1");
    hasher.update(master);
    let network = notochord::NetworkId(*hasher.finalize().as_bytes());
    let scope = insigne::delegation::CapabilityScope {
        domain: "mere.graphshell".into(),
        resource: network.0.to_vec(),
        path_prefix: String::new(),
        actions: Default::default(),
    };
    [insigne::delegation::delegation_signing_salt(&scope), notochord::network_session_signing_salt(&network)]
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
    /// [`Self::allows`], with the open profile's master for a rule that
    /// names that profile's own keys; `None` for any other profile.
    pub fn allows_under(&self, salt: &[u8], master: Option<&[u8; 32]>) -> bool {
        match (self, master) {
            (Self::Named(name), Some(master)) if name == "djinn-door" => !salt.is_empty() && door_salts(master).iter().any(|door| door == salt),
            _ => self.allows(salt),
        }
    }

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
            Self::Named(name) => matches!(name.as_str(), "reticulum" | "tucket-station" | "sennet-station" | "djinn-door"),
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
