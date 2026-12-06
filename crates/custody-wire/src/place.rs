// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Where the custodian's files live: under the owner's account, in the
//! owner's profile (custody D11). The custodian and its clients both read
//! these, so neither is told a path by the other.
//!
//! `DJINN_CUSTODIAN_HOME` names another root, for a test or a second
//! installation.

use std::path::{Path, PathBuf};

/// The environment variable that overrides [`root`].
pub const HOME_ENV: &str = "DJINN_CUSTODIAN_HOME";

/// The custodian's root in the owner's profile, if the profile is known.
#[must_use]
pub fn root() -> Option<PathBuf> {
    let set = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    if let Some(home) = set(HOME_ENV) {
        return Some(home);
    }
    #[cfg(windows)]
    return set("LOCALAPPDATA").map(|base| base.join("Merely").join("djinn-custodian"));
    #[cfg(target_os = "macos")]
    return set("HOME").map(|home| home.join("Library/Application Support/Merely/djinn-custodian"));
    #[cfg(all(unix, not(target_os = "macos")))]
    return set("XDG_STATE_HOME")
        .filter(|base| base.is_absolute())
        .or_else(|| set("HOME").map(|home| home.join(".local/state")))
        .map(|base| base.join("djinn-custodian"));
    #[allow(unreachable_code)]
    None
}

/// The custodian's configuration.
#[must_use]
pub fn config_file(root: &Path) -> PathBuf {
    root.join("custodian.json")
}

/// What a client reads to find the custodian on macOS, where the server is
/// told by its code signature. Linux and Windows derive it ([`derived_endpoint`]).
#[must_use]
pub fn client_file(root: &Path) -> PathBuf {
    root.join("client.json")
}

/// Linux and Windows: where the custodian under `root` listens. A Unix socket
/// at a fixed name under the root, or a pipe named from the owner's SID and
/// the root (two roots never share a pipe).
///
/// # Errors
/// The OS would not name the owner.
#[cfg(all(any(unix, windows), not(target_os = "macos")))]
pub fn derived_endpoint(root: &Path) -> Result<String, String> {
    #[cfg(unix)]
    return Ok(root.join("custody.sock").to_string_lossy().into_owned());
    #[cfg(windows)]
    {
        let sid = crate::peer::current_user_sid().map_err(|e| e.to_string())?;
        let hash = blake3::hash(root.to_string_lossy().as_bytes()).to_hex();
        Ok(format!(r"\\.\pipe\djinn-custodian-{sid}-{}", &hash[..16]))
    }
}

/// Linux and Windows: the server a client accepts is the caller's own account.
///
/// # Errors
/// The OS would not name the owner.
#[cfg(all(any(unix, windows), not(target_os = "macos")))]
pub fn own_account() -> Result<crate::ServerExpectation, String> {
    #[cfg(unix)]
    return Ok(crate::ServerExpectation { unix_uids: vec![crate::peer::effective_uid()], ..Default::default() });
    #[cfg(windows)]
    return Ok(crate::ServerExpectation {
        windows_sids: vec![crate::peer::current_user_sid().map_err(|e| e.to_string())?],
        ..Default::default()
    });
}

/// The vault's directory.
#[must_use]
pub fn vault_dir(root: &Path) -> PathBuf {
    root.join("state").join("vault")
}

/// The wallet and credential catalog's data root.
#[must_use]
pub fn data_root(root: &Path) -> PathBuf {
    root.join("state").join("data")
}

/// The custodian's executable: on macOS the signed bundle's, elsewhere under `bin`.
#[must_use]
pub fn binary(root: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        return root.join("djinn-custodian.app/Contents/MacOS/djinn-custodian");
    }
    root.join("bin").join(if cfg!(windows) { "djinn-custodian.exe" } else { "djinn-custodian" })
}

/// Where a custodian with no console writes what it would have printed.
#[must_use]
pub fn log_file(root: &Path) -> PathBuf {
    root.join("custodian.log")
}

/// The refusal for an installed file in a form this build no longer reads.
#[must_use]
pub fn old_form(file: &Path, form: &str) -> String {
    format!("{} is in an old form this build does not read ({form}); it is left as it is", file.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_file_sits_under_the_one_root() {
        let root = Path::new("root");
        for path in [config_file(root), client_file(root), vault_dir(root), data_root(root), binary(root), log_file(root)] {
            assert!(path.starts_with(root), "{}", path.display());
        }
        assert_ne!(vault_dir(root), data_root(root));
    }

    #[cfg(all(any(unix, windows), not(target_os = "macos")))]
    #[test]
    fn the_client_side_follows_from_the_account_and_the_root() {
        let (a, b) = (derived_endpoint(Path::new("one")).unwrap(), derived_endpoint(Path::new("two")).unwrap());
        assert_ne!(a, b, "two roots never share an endpoint");
        assert_eq!(a, derived_endpoint(Path::new("one")).unwrap());
        let server = own_account().unwrap();
        assert_eq!(server.unix_uids.len() + server.windows_sids.len(), 1);
        assert!(server.signed.is_empty());
        #[cfg(unix)]
        assert!(a.ends_with("one/custody.sock"), "{a}");
        #[cfg(windows)]
        assert!(a.starts_with(r"\\.\pipe\djinn-custodian-S-1-"), "{a}");
    }

    #[test]
    fn the_old_form_refusal_names_the_file_and_the_form() {
        let text = old_form(Path::new("c.json"), "it names an SSH agent endpoint");
        assert_eq!(text, "c.json is in an old form this build does not read (it names an SSH agent endpoint); it is left as it is");
    }
}
