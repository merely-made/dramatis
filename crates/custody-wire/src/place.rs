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

/// What a client reads to find the custodian.
#[must_use]
pub fn client_file(root: &Path) -> PathBuf {
    root.join("client.json")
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

    #[test]
    fn the_old_form_refusal_names_the_file_and_the_form() {
        let text = old_form(Path::new("c.json"), "it names an SSH agent endpoint");
        assert_eq!(text, "c.json is in an old form this build does not read (it names an SSH agent endpoint); it is left as it is");
    }
}
