use std::io::Write;
use std::process::{Command, Stdio};

use castellan::custody::bootstrap::{self, PASSPHRASE_VAULT_FILE, Unlock};
use personae::ProfileId;

const PASSPHRASE: &str = "adopt test passphrase";

#[cfg(windows)]
fn owner() -> serde_json::Value {
    serde_json::json!({ "windows_sid": custody_wire::peer::current_user_sid().unwrap() })
}

#[cfg(unix)]
fn owner() -> serde_json::Value {
    serde_json::json!({ "unix_uid": custody_wire::peer::effective_uid() })
}

#[test]
fn a_passphrase_vault_is_adopted_on_every_platform() {
    let dir = tempfile::tempdir().unwrap();
    let (source, vault) = (
        dir.path().join("djinn-vault"),
        dir.path().join("state").join("vault"),
    );
    let master = {
        let opened = bootstrap::open_storage(&source, Unlock::passphrase(PASSPHRASE)).unwrap();
        let (profile, _) =
            bootstrap::load_or_create_profile(&*opened.storage, &ProfileId("work".into())).unwrap();
        profile.master.public_key().to_bytes()
    };
    let before = std::fs::read(source.join(PASSPHRASE_VAULT_FILE)).unwrap();
    let config = dir.path().join("custodian.json");
    let json = serde_json::json!({ "vault": { "directory": vault, "profile": "work" }, "owner": owner(), "development": true });
    std::fs::write(&config, serde_json::to_vec(&json).unwrap()).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_djinn-custodian"))
        .arg("adopt")
        .arg("--config")
        .arg(&config)
        .arg("--from")
        .arg(&source)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{PASSPHRASE}").unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(
        output.status.success(),
        "adopt: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(source.join(PASSPHRASE_VAULT_FILE)).unwrap(),
        before,
        "the source vault is left as it was"
    );
    let opened = bootstrap::open_storage(&vault, Unlock::passphrase(PASSPHRASE)).unwrap();
    let adopted = opened
        .storage
        .load_profile(&ProfileId("work".into()))
        .unwrap();
    assert_eq!(
        adopted.master.public_key().to_bytes(),
        master,
        "the copy opens to the same identity"
    );
}
