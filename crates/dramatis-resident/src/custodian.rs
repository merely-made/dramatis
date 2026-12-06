// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Djinn as a client of the custodian, a process under the owner's own
//! account (custody D11).
//!
//! On Linux and Windows the client side follows from the owner's account and
//! the root under `custody_wire::place`: the endpoint is derived, and the
//! custodian must be the caller's own account. On macOS the client file in
//! the owner's profile names the endpoint and the custodian's code
//! signature. The client checks that identity before its hello. Every answer
//! is typed. A lost or
//! refusing custodian is reported as such and never replaced by an
//! in-process key: identity stays pending.
//!
//! [`crate::custody_host::remote::RemoteHost`] is the client built on it;
//! every vault use in Djinn goes through that host (H2).

use std::path::{Path, PathBuf};

use custody_wire::ServerExpectation;
use serde::Deserialize;

/// Where to reach the custodian and who it must be.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledCustodian {
    /// A Unix socket path, or a Windows pipe name.
    pub endpoint: String,
    /// The custodian's OS identity.
    pub server: ServerExpectation,
}

static FIXTURE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// The file whose presence says this user has a custodian: the configuration
/// `djinn-custodian setup` wrote (macOS: the client file the installer wrote).
pub fn installed_path() -> PathBuf {
    let Some(root) = custody_wire::place::root() else {
        return PathBuf::new();
    };
    if cfg!(target_os = "macos") {
        custody_wire::place::client_file(&root)
    } else {
        custody_wire::place::config_file(&root)
    }
}

impl InstalledCustodian {
    /// The custodian this user has, if any. A harness build may name its own
    /// fixture client file instead (`--custodian`).
    pub fn load() -> Result<Option<Self>, String> {
        if let Some(fixture) = FIXTURE.get() {
            return Self::from_path(fixture).map(Some);
        }
        // A harness build reaches only the custodian it was handed, never
        // the device's own.
        if cfg!(feature = "passphrase-fd") {
            return Ok(None);
        }
        let path = installed_path();
        if !path.is_file() {
            return Ok(None);
        }
        #[cfg(target_os = "macos")]
        return Self::from_path(&path).map(Some);
        #[cfg(not(target_os = "macos"))]
        return Self::derive(&path).map(Some);
    }

    /// Linux and Windows: the endpoint and server follow from the owner's
    /// account and the root the configuration sits in; no file is read.
    #[cfg(all(any(unix, windows), not(target_os = "macos")))]
    pub fn derive(config: &Path) -> Result<Self, String> {
        let root = config.parent().ok_or("the configuration has no directory")?;
        Ok(Self {
            endpoint: custody_wire::place::derived_endpoint(root)?,
            server: custody_wire::place::own_account()?,
        })
    }

    /// Use a fixture client file in place of the installed one. Only builds
    /// with `passphrase-fd` (the harness) expose this.
    #[cfg(feature = "passphrase-fd")]
    pub fn use_fixture(path: PathBuf) {
        let _ = FIXTURE.set(path);
    }

    /// Read a client file (macOS, fixtures). A form an earlier build wrote is refused by name.
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        if value.get("agent").is_some() {
            return Err(custody_wire::place::old_form(path, "it names an SSH agent endpoint"));
        }
        serde_json::from_value(value).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// Whether a persona salt is a Graphshell guest-delegation scope key: the
/// H1 signing consumer.
pub fn is_graphshell_delegation(salt: &[u8]) -> bool {
    let prefix = insigne::delegation::delegation_signing_prefix(GRAPHSHELL_AUDIENCE);
    salt.len() > prefix.len() && salt.starts_with(&prefix)
}

/// The delegation domain the H1 signing consumer uses.
pub const GRAPHSHELL_AUDIENCE: &str = "mere.graphshell";
