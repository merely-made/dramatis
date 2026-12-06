// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The custodian as its own process: the built binary, a real vault, a
//! socket and the custody-wire client, with no GUI. Confinement applies what
//! the host supports.

#![cfg(unix)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use custody_wire::contract::{Answer, Outcome, ServerMessage};
use custody_wire::frame::{read_message, write_message};
use custody_wire::secret::{Bytes, Secret};
use custody_wire::transport::UnixSocketConnector;
use custody_wire::{Client, ClientMessage, Operation, ServerExpectation};

const PASSPHRASE: &str = "process test passphrase";
const WAIT: Duration = Duration::from_secs(30);

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    config: PathBuf,
    socket: PathBuf,
}

fn uid() -> u32 {
    custody_wire::peer::effective_uid()
}

fn fixture(development: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let vault = root.join("state/vault");
    std::fs::create_dir_all(&vault).unwrap();
    let sockets = root.join("run");
    std::fs::create_dir(&sockets).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sockets, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.join("custodian.json");
    let consent = if development { "none" } else { "per-generation" };
    let json = serde_json::json!({
        "vault": {"directory": vault, "profile": "work"}, "owner": {"unix_uid": uid()},
        "consent": "deny", "development": development,
        "principals": [{"name": "djinn", "match": {"unix-uid": uid()}, "grants": [
            {"operation": "status"}, {"operation": "lock"}, {"operation": "unlock"},
            {"operation": "release", "profile": "current", "salts": [{"exact": "mesh-author"}], "consent": consent}
        ]}]
    });
    std::fs::write(&config, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    Fixture {
        _dir: dir,
        root,
        config,
        socket: sockets.join("custody.sock"),
    }
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_djinn-custodian")
}

fn run_with_stdin(args: &[&str], stdin: &str) -> std::process::Output {
    let mut child = Command::new(binary()).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

fn init(fixture: &Fixture) {
    let output = run_with_stdin(&["init", "--config", fixture.config.to_str().unwrap()], &format!("{PASSPHRASE}\n{PASSPHRASE}\n"));
    assert!(output.status.success(), "init: {}", String::from_utf8_lossy(&output.stderr));
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(fixture: &Fixture) -> Running {
    let child = Command::new(binary())
        .args(["--config", fixture.config.to_str().unwrap(), "--socket", fixture.socket.to_str().unwrap()])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let running = Running(child);
    let deadline = Instant::now() + WAIT;
    while std::os::unix::net::UnixStream::connect(&fixture.socket).is_err() {
        assert!(Instant::now() < deadline, "the custodian never listened");
        std::thread::sleep(Duration::from_millis(50));
    }
    running
}

fn client(fixture: &Fixture) -> Client {
    let expect = ServerExpectation {
        unix_uids: vec![uid()],
        ..ServerExpectation::default()
    };
    Client::open(&UnixSocketConnector::new(&fixture.socket), &expect).unwrap()
}

fn unlock(client: &Client) {
    let outcome = client.call(Operation::Unlock { passphrase: Secret::copy_from(PASSPHRASE.as_bytes()) }, WAIT);
    assert!(matches!(outcome, Outcome::Success { answer: Answer::Unlocked { .. } }), "{outcome:?}");
}

fn release() -> Operation {
    Operation::Release {
        profile: "work".into(),
        salts: vec![Bytes(b"mesh-author".to_vec())],
    }
}

#[test]
fn the_custodian_process_starts_locked_and_serves_the_contract() {
    let fixture = fixture(true);
    init(&fixture);
    let _custodian = start(&fixture);
    let client = client(&fixture);
    assert!(client.session().locked, "every start is locked");
    assert_eq!(client.call(release(), WAIT).code(), Some("locked"));
    unlock(&client);
    assert!(matches!(client.call(release(), WAIT), Outcome::Success { answer: Answer::Released { .. } }));
    assert!(matches!(client.call(Operation::Lock {}, WAIT), Outcome::Success { answer: Answer::Lock { .. } }));
    assert_eq!(client.call(release(), WAIT).code(), Some("locked"));
}

#[test]
fn custodian_loss_is_unknown_and_a_restart_forces_current_admission() {
    let fixture = fixture(true);
    init(&fixture);
    let mut custodian = start(&fixture);
    let before = client(&fixture);
    unlock(&before);
    let old_instance = before.session().instance.clone();
    custodian.0.kill().unwrap();
    custodian.0.wait().unwrap();
    let lost = before.call(release(), WAIT);
    assert_eq!(lost, Outcome::unknown("custodian-lost"), "a disconnect is never success");
    assert!(!before.observed().alive);

    let _restarted = start(&fixture);
    let after = client(&fixture);
    assert_ne!(after.session().instance, old_instance, "a fresh instance");
    assert!(after.session().locked, "the restart is locked; the old unlock is gone");
    let mut raw = std::os::unix::net::UnixStream::connect(&fixture.socket).unwrap();
    write_message(&mut raw, &ClientMessage::Hello { version: custody_wire::VERSION, nonce: "replay".into() }).unwrap();
    let Some(ServerMessage::Opened(session)) = read_message::<_, ServerMessage>(&mut raw).unwrap() else {
        panic!("not opened")
    };
    write_message(&mut raw, &ClientMessage::Request { id: 1, instance: old_instance, generation: session.generation, operation: release() }).unwrap();
    let Some(ServerMessage::Outcome { outcome, .. }) = read_message::<_, ServerMessage>(&mut raw).unwrap() else {
        panic!("no outcome")
    };
    assert_eq!(outcome.code(), Some("stale-instance"));
}

#[test]
fn adopt_copies_djinns_vault_and_proves_the_same_identity_without_touching_the_source() {
    let fixture = fixture(true);
    let source = fixture.root.join("djinn-vault");
    let master = {
        use castellan::custody::bootstrap::{self, Unlock};
        let opened = bootstrap::open_storage(&source, Unlock::passphrase(PASSPHRASE)).unwrap();
        let (profile, _) = bootstrap::load_or_create_profile(&*opened.storage, &personae::ProfileId("work".into())).unwrap();
        profile.master.public_key().to_bytes()
    };
    let snapshot = |dir: &Path| -> Vec<(String, Vec<u8>)> {
        let mut entries: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| {
            let e = e.unwrap();
            (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap_or_default())
        }).collect();
        entries.sort();
        entries
    };
    let before = snapshot(&source);
    let output = run_with_stdin(&["adopt", "--config", fixture.config.to_str().unwrap(), "--from", source.to_str().unwrap()], &format!("{PASSPHRASE}\n"));
    assert!(output.status.success(), "adopt: {}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(snapshot(&source), before, "the source vault is byte-identical, no marker written");
    let _custodian = start(&fixture);
    let client = client(&fixture);
    unlock(&client);
    let Outcome::Success { answer: Answer::Status { status } } = client.call(Operation::Status {}, WAIT) else {
        panic!("no status")
    };
    assert_eq!(status.master_public_key, Some(master), "the same identity, now held by the custodian");
}

/// Where the custodian keeps the wallet: beside the fixture's vault (D24).
fn wallet_place(fixture: &Fixture) -> PathBuf {
    personae::wallet_dir(&fixture.root.join("state/vault"))
}

/// The fixture's configuration with a data root and the snapshot grant.
fn wallet_config(fixture: &Fixture) -> PathBuf {
    let mut json: serde_json::Value = serde_json::from_slice(&std::fs::read(&fixture.config).unwrap()).unwrap();
    let data_root = fixture.root.join("state/data");
    json["vault"]["data_root"] = serde_json::json!(data_root);
    json["principals"][0]["grants"].as_array_mut().unwrap().push(serde_json::json!({"operation": "snapshot"}));
    std::fs::write(&fixture.config, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    data_root
}

/// Djinn's data root holding the raw legacy wallet main's `ensure_wallet_state`
/// wrote with no sealed store (`tests/fixtures/raw_legacy_wallet`, generated
/// once from origin/main's code): a raw 32-byte seed, and a file of Djinn's own.
fn djinn_raw_data(fixture: &Fixture) -> PathBuf {
    let source = fixture.root.join("djinn-data");
    copy_tree(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/raw_legacy_wallet"), &source);
    std::fs::create_dir_all(source.join("settings")).unwrap();
    std::fs::write(source.join("settings/owner.json"), b"{}").unwrap();
    source
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else if entry.file_name() != ".gitattributes" {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// The fixture's one persona.
const RAW_PERSONA: &str = "00000000-0000-0000-0000-00000d5a0001";

/// Djinn's data root with a wallet sealed under a passphrase padlock (custody
/// D9): a store that crosses processes, for tests that need a wallet but not a
/// raw legacy one. The custodian child reads only its public records.
fn djinn_sealed_data(fixture: &Fixture) -> (PathBuf, personae::PersonaId) {
    let source = fixture.root.join("djinn-data");
    let chain_root = personae::carry::PersonaChainRoot(personae::Ed25519Keypair::from_seed([0x6d; 32]).public_key().to_bytes());
    let persona = chain_root.persona_id();
    castellan::custody::wallet::create_wallet_padlock_with_passphrase(&source, "fixture passphrase").unwrap();
    castellan::custody::wallet::ensure_wallet_state(&source, chain_root, "fixture").unwrap();
    castellan::custody::wallet::relock_wallet_after_manual_unlock(&source);
    std::fs::create_dir_all(source.join("settings")).unwrap();
    std::fs::write(source.join("settings/owner.json"), b"{}").unwrap();
    (source, persona)
}

fn wallet_files(root: &Path) -> Vec<String> {
    let output = Command::new(binary()).args(["wallet-files", "--data-root", root.to_str().unwrap()]).output().unwrap();
    assert!(output.status.success(), "wallet-files: {}", String::from_utf8_lossy(&output.stderr));
    output.stdout.split(|byte| *byte == 0).filter(|name| !name.is_empty()).map(|name| String::from_utf8(name.to_vec()).unwrap()).collect()
}

#[test]
fn adopt_moves_the_wallet_and_leaves_nothing_of_it_where_djinn_reads() {
    let fixture = fixture(true);
    let data_root = wallet_config(&fixture);
    let source = djinn_raw_data(&fixture);
    let listed = wallet_files(&source);
    assert!(listed.contains(&"identity/master.seed".to_string()), "{listed:?}");
    assert!(!listed.iter().any(|name| name.starts_with("settings")), "Djinn's own files are not the wallet's");
    let seed = std::fs::read(source.join("identity/master.seed")).unwrap();
    assert_eq!(seed.len(), 32, "the fixture's seed is raw");

    // No OS store here: the adopted seed is sealed under a new passphrase padlock.
    let config = fixture.config.to_str().unwrap();
    let args = ["adopt", "--config", config, "--data-from", source.to_str().unwrap(), "--passphrase", "stdin"];
    let output = run_with_stdin(&args, "padlock phrase\npadlock phrase\n");
    assert!(output.status.success(), "adopt: {}", String::from_utf8_lossy(&output.stderr));
    let wallet = wallet_place(&fixture);
    let sealed = std::fs::read(wallet.join("identity/master.seed")).unwrap();
    assert!(String::from_utf8_lossy(&sealed).contains("ciphertext"), "the custodian's seed is a sealed record");
    assert!(!sealed.windows(32).any(|window| window == seed), "and the seed's bytes are not in it");
    assert!(wallet.join(format!("personas/{RAW_PERSONA}/private-epoch-bridge.json")).is_file());
    assert!(!data_root.join("identity").exists(), "no wallet in the data root");
    let slots = run_with_stdin(&["wallet-root", "--config", config, "--action", "slots"], "");
    assert!(slots.status.success(), "slots: {}", String::from_utf8_lossy(&slots.stderr));
    assert!(String::from_utf8_lossy(&slots.stdout).contains("pass/1"), "the padlock has its passphrase slot");
    assert!(wallet_files(&source).is_empty(), "the owner-side listing finds no wallet file left");
    assert!(!source.join("identity").exists());
    assert!(source.join("settings/owner.json").is_file());

    let again = run_with_stdin(&["adopt", "--config", config, "--data-from", source.to_str().unwrap()], "");
    assert!(!again.status.success() && String::from_utf8_lossy(&again.stderr).contains("no wallet"), "nothing is adopted twice");
    let neither = run_with_stdin(&["adopt", "--config", config], "");
    assert!(String::from_utf8_lossy(&neither.stderr).contains("--data-from"));
}

/// Every file under `root`, with its bytes, for byte-for-byte comparison.
fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = wallet_files(root).into_iter().map(|name| (name.clone(), std::fs::read(root.join(&name)).unwrap())).collect();
    files.sort();
    files
}

#[test]
fn adopting_a_raw_wallet_without_a_store_or_passphrase_is_refused_and_changes_nothing() {
    let fixture = fixture(true);
    let data_root = wallet_config(&fixture);
    let source = djinn_raw_data(&fixture);
    let before = tree(&source);
    let config = fixture.config.to_str().unwrap();
    let output = run_with_stdin(&["adopt", "--config", config, "--data-from", source.to_str().unwrap()], "");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--passphrase stdin"), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(tree(&source), before, "the source is untouched byte for byte");
    assert!(!data_root.exists() || wallet_files(&data_root).is_empty(), "the custodian holds no wallet file");
    let wallet = wallet_place(&fixture);
    assert!(!wallet.exists() || wallet_files(&wallet).is_empty());
}

#[test]
fn a_mismatched_passphrase_confirmation_refuses_before_anything_moves() {
    let fixture = fixture(true);
    let data_root = wallet_config(&fixture);
    let source = djinn_raw_data(&fixture);
    let before = tree(&source);
    let config = fixture.config.to_str().unwrap();
    let args = ["adopt", "--config", config, "--data-from", source.to_str().unwrap(), "--passphrase", "stdin"];
    let output = run_with_stdin(&args, "one phrase\nanother phrase\n");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("did not match"));
    assert_eq!(tree(&source), before);
    assert!(!data_root.exists() || wallet_files(&data_root).is_empty());
    let wallet = wallet_place(&fixture);
    assert!(!wallet.exists() || wallet_files(&wallet).is_empty());
}

#[test]
fn an_adopted_wallet_is_disclosed_over_the_wire_while_the_custodian_is_locked() {
    let fixture = fixture(true);
    wallet_config(&fixture);
    init(&fixture);
    let (source, persona) = djinn_sealed_data(&fixture);
    let output = run_with_stdin(&["adopt", "--config", fixture.config.to_str().unwrap(), "--data-from", source.to_str().unwrap()], "");
    assert!(output.status.success(), "adopt: {}", String::from_utf8_lossy(&output.stderr));

    let _custodian = start(&fixture);
    let client = client(&fixture);
    assert!(client.session().locked);
    let Outcome::Success { answer: Answer::WalletPublic { personas, roster } } = client.call(Operation::WalletPublic {}, WAIT) else {
        panic!("not disclosed")
    };
    assert_eq!(personas, vec![persona.as_uuid().to_string()]);
    let direct = sporran::wallet_store::load_device_roster(&wallet_place(&fixture)).unwrap().map(|roster| serde_json::to_value(roster).unwrap());
    assert!(direct.is_some());
    assert_eq!(roster, direct);
    let text = serde_json::to_string(&roster).unwrap();
    let seed = std::fs::read(wallet_place(&fixture).join("identity/master.seed")).unwrap();
    assert!(!text.contains(&seed.iter().map(|b| format!("{b:02x}")).collect::<String>()), "no seed in the disclosure");
}

/// The custodian with no flags: configuration found under the owner's
/// profile root, the endpoint bound where the client derives it.
#[cfg(not(target_os = "macos"))]
#[test]
fn the_custodian_binds_the_endpoint_derived_from_the_root() {
    let fixture = fixture(true);
    init(&fixture);
    let socket = PathBuf::from(custody_wire::place::derived_endpoint(&fixture.root).unwrap());
    let client_file = custody_wire::place::client_file(&fixture.root);
    assert!(!client_file.exists());
    let child = Command::new(binary())
        .env_clear()
        .env(custody_wire::place::HOME_ENV, &fixture.root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _running = Running(child);
    let deadline = Instant::now() + WAIT;
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "the custodian never listened");
        std::thread::sleep(Duration::from_millis(50));
    }
    let client = Client::open(&UnixSocketConnector::new(&socket), &custody_wire::place::own_account().unwrap()).unwrap();
    assert!(client.observed().locked, "every start is locked");
}

#[test]
fn setup_writes_the_owners_files_once_and_leaves_them() {
    if cfg!(target_os = "macos") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let setup = || Command::new(binary()).arg("setup").env_clear().env(custody_wire::place::HOME_ENV, dir.path()).output().unwrap();
    let first = setup();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let config = custody_wire::place::config_file(dir.path());
    assert!(config.is_file() && !custody_wire::place::client_file(dir.path()).exists(), "setup writes no client file");
    std::fs::write(&config, b"the owner's edit").unwrap();
    let second = setup();
    assert!(second.status.success());
    assert_eq!(std::fs::read(&config).unwrap(), b"the owner's edit");
    assert!(String::from_utf8_lossy(&second.stdout).contains("kept"));
}

#[test]
fn a_service_era_configuration_is_refused_by_name_and_left_as_it_is() {
    let fixture = fixture(true);
    let mut json: serde_json::Value = serde_json::from_slice(&std::fs::read(&fixture.config).unwrap()).unwrap();
    json["consent"] = "channel".into();
    let old = serde_json::to_vec(&json).unwrap();
    std::fs::write(&fixture.config, &old).unwrap();
    let output = Command::new(binary()).args(["--config", fixture.config.to_str().unwrap()]).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("is in an old form this build does not read"));
    assert_eq!(std::fs::read(&fixture.config).unwrap(), old);
}
