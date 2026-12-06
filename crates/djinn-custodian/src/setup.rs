// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! `djinn-custodian setup`: the owner's configuration and client file, in
//! the owner's profile (custody D11). Run under the owner's account; it
//! needs no elevation and registers nothing with a service manager.
//!
//! An existing file is left as it is: the configuration is the owner's
//! policy, and setup is not the way to change it. macOS is not set up here:
//! its custodian is identified by code signature and holds a Keychain
//! envelope, which `install-macos.sh` writes from the signed bundle.

use std::path::{Path, PathBuf};

use custody_wire::place;
use serde_json::{Value, json};

/// Djinn's grants (custody isolation plan, H2 inventory), with their consent
/// placeholders.
const DJINN_GRANTS: &str = include_str!("../packaging/djinn-grants.json.in");

/// What setup wrote and what it left.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Written {
    pub created: Vec<PathBuf>,
    pub kept: Vec<PathBuf>,
}

/// The owner this process runs under, as the configuration names them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    Unix(u32),
    Windows(String),
}

impl Owner {
    /// The account this process runs under.
    ///
    /// # Errors
    /// The OS would not say.
    pub fn current() -> Result<Self, String> {
        #[cfg(windows)]
        return custody_wire::peer::current_user_sid().map(Self::Windows).map_err(|e| e.to_string());
        #[cfg(unix)]
        return Ok(Self::Unix(custody_wire::peer::effective_uid()));
        #[allow(unreachable_code)]
        Err("this OS has no owner identity the custodian knows".into())
    }
}

fn grants() -> Result<Value, String> {
    let text = DJINN_GRANTS.replace("@CONSENT@", "per-generation").replace("@SIGN_CONSENT@", "per-operation");
    serde_json::from_str(&text).map_err(|e| format!("the packaged grants: {e}"))
}

/// The custody endpoint for `owner` under `root`.
#[must_use]
pub fn endpoint(root: &Path, owner: &Owner) -> String {
    match owner {
        Owner::Windows(sid) => format!(r"\\.\pipe\djinn-custodian-{sid}"),
        Owner::Unix(_) => root.join("custody.sock").to_string_lossy().into_owned(),
    }
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The configuration setup writes: the vault and data root under `root`,
/// the owner, the consent mode (on Unix `polkit` when the action file is
/// installed, else `deny`), and Djinn as "some process under the owner's account" whose
/// every grant waits for the owner's consent.
///
/// # Errors
/// The packaged grants do not parse.
pub fn configuration(root: &Path, owner: &Owner, polkit: bool) -> Result<Value, String> {
    let vault = json!({"directory": text(&place::vault_dir(root)), "data_root": text(&place::data_root(root))});
    let (consent, matcher, account) = match owner {
        Owner::Windows(sid) => ("prompt", json!({"windows-sid": sid}), json!({"windows_sid": sid})),
        Owner::Unix(uid) => (if polkit { "polkit" } else { "deny" }, json!({"unix-uid": uid}), json!({"unix_uid": uid})),
    };
    Ok(json!({
        "vault": vault,
        "owner": account,
        "consent": consent,
        "principals": [{"name": "djinn", "match": matcher, "grants": grants()?}],
    }))
}

/// What a client reads: the endpoint, and that the custodian is a process
/// under the owner's own account.
#[must_use]
pub fn client(root: &Path, owner: &Owner) -> Value {
    let server = match owner {
        Owner::Windows(sid) => json!({"windows_sids": [sid]}),
        Owner::Unix(uid) => json!({"unix_uids": [uid]}),
    };
    json!({"endpoint": endpoint(root, owner), "server": server})
}

/// Where polkit reads the custody action from (the README's install step).
#[must_use]
pub fn polkit_action_file() -> PathBuf {
    Path::new("/usr/share/polkit-1/actions").join(format!("{}.policy", crate::consent::POLKIT_ACTION))
}

/// The one-line step that installs the action file, for the owner to run once.
pub const POLKIT_INSTALL: &str = "sudo install -m 644 crates/djinn-custodian/packaging/linux/com.merely.djinn.custody.policy.in /usr/share/polkit-1/actions/com.merely.djinn.custody.petition.policy";

/// Create the root's directories and write each file that is not there.
///
/// # Errors
/// A directory or file could not be written, or the owner is not known.
pub fn run(root: &Path) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        return Err("macOS is installed with install-macos.sh: its custodian is identified by code signature".into());
    }
    let owner = Owner::current()?;
    let written = write(root, &owner)?;
    for path in &written.created {
        println!("wrote {}", path.display());
    }
    for path in &written.kept {
        println!("kept {}", path.display());
    }
    if matches!(owner, Owner::Unix(_)) && !polkit_action_file().exists() {
        println!("consent is \"deny\": the polkit action is not installed. Run once, then delete {} and run setup again:
  {POLKIT_INSTALL}", place::config_file(root).display());
    }
    Ok(())
}

/// [`run`] for a named owner.
///
/// # Errors
/// As [`run`].
pub fn write(root: &Path, owner: &Owner) -> Result<Written, String> {
    for dir in [place::vault_dir(root), place::data_root(root)] {
        private_dir(root, &dir)?;
    }
    let mut written = Written::default();
    for (path, value) in [
        (place::config_file(root), configuration(root, owner, polkit_action_file().exists())?),
        (place::client_file(root), client(root, owner)),
    ] {
        if path.exists() {
            written.kept.push(path);
            continue;
        }
        let bytes = serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?;
        std::fs::write(&path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
        written.created.push(path);
    }
    Ok(written)
}

/// A directory only the owner's account reads, and the root above it (the
/// socket sits there). On Windows the profile's own permissions already say so.
fn private_dir(root: &Path, dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        for path in dir.ancestors().take_while(|path| path.starts_with(root)) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Config;

    fn owners() -> [Owner; 2] {
        [Owner::Windows("S-1-5-21-1-2-3-1001".into()), Owner::Unix(1000)]
    }

    #[test]
    fn the_written_configuration_is_one_the_custodian_reads() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for owner in owners() {
            let bytes = serde_json::to_vec(&configuration(root, &owner, true).unwrap()).unwrap();
            let config = Config::parse(&bytes).unwrap_or_else(|e| panic!("{owner:?}: {e}"));
            assert_eq!(config.vault.directory, place::vault_dir(root));
            assert_eq!(config.vault.data_root.as_deref(), Some(place::data_root(root).as_path()));
            assert!(!config.development);
        }
    }

    #[test]
    fn unix_consent_follows_whether_the_polkit_action_is_installed() {
        let root = Path::new("root");
        let owner = Owner::Unix(1000);
        assert_eq!(configuration(root, &owner, true).unwrap()["consent"], "polkit");
        assert_eq!(configuration(root, &owner, false).unwrap()["consent"], "deny");
        let windows = Owner::Windows("S-1-5-21-1-2-3-1001".into());
        assert_eq!(configuration(root, &windows, false).unwrap()["consent"], "prompt");
    }

    #[test]
    fn the_polkit_file_declares_the_action_the_custodian_checks() {
        let file = include_str!("../packaging/linux/com.merely.djinn.custody.policy.in");
        assert!(file.contains(&format!("<action id=\"{}\">", crate::consent::POLKIT_ACTION)));
        assert!(file.contains("auth_self") && !file.contains('@'));
        assert!(POLKIT_INSTALL.contains(crate::consent::POLKIT_ACTION));
    }

    #[cfg(unix)]
    #[test]
    fn the_root_and_its_state_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        write(&root, &Owner::Unix(1000)).unwrap();
        for path in [root.clone(), root.join("state"), place::vault_dir(&root)] {
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o700, "{}", path.display());
        }
    }

    #[test]
    fn the_client_file_expects_the_owners_own_account_and_no_other() {
        let root = Path::new("root");
        let windows = client(root, &Owner::Windows("S-1-5-21-1-2-3-1001".into()));
        assert_eq!(windows["server"], json!({"windows_sids": ["S-1-5-21-1-2-3-1001"]}));
        let unix = client(root, &Owner::Unix(1000));
        assert_eq!(unix["server"], json!({"unix_uids": [1000]}));
        let parsed = crate::client_file::ClientFile::from_value(Path::new("client.json"), windows).unwrap();
        assert_eq!(parsed.endpoint, r"\\.\pipe\djinn-custodian-S-1-5-21-1-2-3-1001");
    }

    #[test]
    fn setup_writes_once_and_keeps_what_the_owner_has() {
        let dir = tempfile::tempdir().unwrap();
        let owner = Owner::Unix(1000);
        let first = write(dir.path(), &owner).unwrap();
        assert_eq!(first.created.len(), 2);
        std::fs::write(place::config_file(dir.path()), b"the owner's edit").unwrap();
        let second = write(dir.path(), &owner).unwrap();
        assert_eq!((second.created.len(), second.kept.len()), (0, 2));
        assert_eq!(std::fs::read(place::config_file(dir.path())).unwrap(), b"the owner's edit");
        assert!(place::vault_dir(dir.path()).is_dir() && place::data_root(dir.path()).is_dir());
    }
}
