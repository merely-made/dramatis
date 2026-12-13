// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The custodian as a real process on Linux in protected mode (no
//! `development`), against a temporary root and vault. Ignored by default:
//! it needs Landlock ABI 6, the system bus and `ssh-keygen`, and at a
//! desktop session it raises a real polkit dialog.
//!
//! `cargo test -p djinn-custodian --test protected -- --ignored --nocapture`
//!
//! Failures name answer variants and refusal codes only; key and seed bytes
//! are never printed.

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use custody_wire::contract::{Answer, Outcome, Purpose};
use custody_wire::secret::{Bytes, Secret};
use custody_wire::transport::UnixSocketConnector;
use custody_wire::{Client, Operation, ServerExpectation, Source};
use insigne::delegation::{CapabilityScope, DelegationCertificate, DelegationParent, delegation_signing_salt};

const PASSPHRASE: &str = "protected run passphrase";
const WAIT: Duration = Duration::from_secs(30);
/// The salt Djinn signs carriage leases under (persona document D30).
const LEASE_SALT: &[u8] = b"mere.graphshell/carriage-lease-key/v1";

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_djinn-custodian")
}

/// The answer's variant name or the refusal code; nothing else.
fn shape(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Success { answer } => {
            let text = format!("{answer:?}");
            let name: String = text.chars().take_while(|c| c.is_alphanumeric()).collect();
            format!("success:{name}")
        },
        other => format!("code:{}", other.code().unwrap_or("?")),
    }
}

/// The serving custodian; killed however the test ends.
struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[test]
#[expect(clippy::too_many_lines, reason = "one ordered walk through a custodian's life")]
#[ignore = "needs Landlock ABI 6, the system bus and ssh-keygen; raises a polkit dialog at a desktop"]
fn protected_mode_on_this_host() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let vault = root.join("state/vault");
    std::fs::create_dir_all(&vault).unwrap();
    let sockets = root.join("run");
    std::fs::create_dir(&sockets).unwrap();
    std::fs::set_permissions(&sockets, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = sockets.join("custody.sock");
    let config = root.join("custodian.json");
    let uid = custody_wire::peer::effective_uid();
    let json = serde_json::json!({"vault": {"directory": vault, "profile": "work"}, "owner": {"unix_uid": uid}});
    std::fs::write(&config, serde_json::to_vec_pretty(&json).unwrap()).unwrap();

    let mut init = Command::new(binary())
        .args(["init", "--config", config.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    init.stdin.take().unwrap().write_all(format!("{PASSPHRASE}\n{PASSPHRASE}\n").as_bytes()).unwrap();
    let done = init.wait_with_output().unwrap();
    assert!(done.status.success(), "init: {}", String::from_utf8_lossy(&done.stderr));

    // Serve with no `development` in the configuration: protected mode.
    let log_path = root.join("custodian.stderr");
    let mut serving = Serving(
        Command::new(binary())
            .args(["--config", config.to_str().unwrap(), "--socket", socket.to_str().unwrap()])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log_path).unwrap())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + WAIT;
    let mut up = false;
    while Instant::now() < deadline && !up {
        up = std::os::unix::net::UnixStream::connect(&socket).is_ok();
        if !up {
            if let Ok(Some(status)) = serving.0.try_wait() {
                panic!("the custodian exited at start with {status}:\n{}", log(&log_path));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    assert!(up, "the custodian did not listen:\n{}", log(&log_path));
    let started = log(&log_path);
    assert!(started.contains("no_new_privs, not dumpable, no core files"), "{started}");
    assert!(started.contains("landlock FullyEnforced"), "{started}");

    let expect = ServerExpectation { unix_uids: vec![uid], ..ServerExpectation::default() };
    let client = Client::open(&UnixSocketConnector::new(&socket), &expect).unwrap();
    assert!(client.session().locked, "a custodian starts locked");

    let release = || Operation::Release {
        profile: "work".into(),
        salts: vec![Bytes(b"woodshed.practice-session.seal.v1".to_vec())],
    };
    assert_eq!(shape(&client.call(release(), WAIT)), "code:locked");
    let unlock = Operation::Unlock { passphrase: Secret::copy_from(PASSPHRASE.as_bytes()) };
    assert_eq!(shape(&client.call(unlock, WAIT)), "success:Unlocked");

    let master = match client.call(Operation::Status {}, WAIT) {
        Outcome::Success { answer: Answer::Status { status } } => {
            assert!(!status.locked);
            assert_eq!(status.profile.as_deref(), Some("work"));
            // This isolated Linux process has neither an OS wallet store nor
            // an opened wallet padlock. A profile unlock cannot create one.
            let reason = status.wallet_carry.as_deref().expect("why the wallet is pending");
            assert!(reason.contains("no open sealed store"), "{reason}");
            assert!(!reason.contains(PASSPHRASE));
            assert!(!reason.contains(root.to_str().unwrap()));
            status.master_public_key.expect("an unlocked custodian knows its master key")
        },
        other => panic!("status: {}", shape(&other)),
    };

    // Per-generation grants ride the unlock alone.
    assert_eq!(shape(&client.call(release(), WAIT)), "success:Secrets");
    let lease = Operation::SignDerived {
        source: Source::Persona,
        profile: None,
        salt: Bytes(LEASE_SALT.to_vec()),
        message: Bytes(b"protected run".to_vec()),
    };
    assert_eq!(shape(&client.call(lease, WAIT)), "success:Signature");
    assert_eq!(shape(&client.call(Operation::Snapshot {}, WAIT)), "success:Snapshot");

    let face = Operation::VaultCommand { profile: "work".into(), command: "face".into(), args: vec!["--json".into()] };
    match client.call(face, WAIT) {
        Outcome::Success { answer: Answer::VaultOutput { text } } => {
            let face: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
            assert_eq!(face["principals"], serde_json::json!(["work"]));
        },
        other => panic!("face --json: {}", shape(&other)),
    }

    // An operator key made here; only its public half is read.
    let key = root.join("opkey");
    let made = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()]).status();
    assert!(made.is_ok_and(|status| status.success()), "ssh-keygen made no key");
    let public_key = std::fs::read_to_string(root.join("opkey.pub")).unwrap().trim().to_string();
    let mint = |principal: &str| Operation::MintSshCertificate {
        profile: None,
        public_key: public_key.clone(),
        principals: vec![principal.into()],
        valid_for_secs: 3600,
    };
    assert_eq!(shape(&client.call(mint("not-in-the-face"), WAIT)), "code:certificate-principals");
    match client.call(mint("work"), WAIT) {
        Outcome::Success { answer: Answer::SshCertificate { certificate } } => {
            let cert = root.join("opkey-cert.pub");
            std::fs::write(&cert, format!("{}\n", certificate.trim_end())).unwrap();
            let shown = Command::new("ssh-keygen").args(["-L", "-f", cert.to_str().unwrap()]).output().unwrap();
            let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
            assert!(shown.contains("user certificate"), "{shown}");
            assert!(shown.lines().any(|line| line.trim() == "work"), "{shown}");
        },
        other => panic!("mint: {}", shape(&other)),
    }

    // The per-operation grant asks the owner. With no agent (SSH, or polkit
    // not declaring the action) it refuses; at a desktop the owner decides.
    let statement = DelegationCertificate::new(
        DelegationParent::Root([7; 32]),
        master,
        [9; 32],
        CapabilityScope {
            domain: "mere.graphshell".into(),
            resource: b"guest-room".to_vec(),
            path_prefix: "/".into(),
            actions: BTreeSet::from(["visit".to_string()]),
        },
        1_000,
        1_000,
        Some(2_000),
        0,
        [3; 32],
    );
    let sign = Operation::Sign {
        profile: "work".into(),
        purpose: Purpose::Delegation { audience: "mere.graphshell".into() },
        salt: Bytes(delegation_signing_salt(&statement.scope)),
        message: Bytes(statement.signing_bytes()),
    };
    let began = Instant::now();
    let asked = shape(&client.call(sign, custody_wire::limits::CONSENT + Duration::from_secs(10)));
    println!("delegation sign: {asked} after {} ms", began.elapsed().as_millis());
    match asked.as_str() {
        "success:Signature" => {},
        "code:consent-denied" => {
            if djinn_custodian::policy::polkit_declared() {
                let all = log(&log_path);
                assert!(all.contains("polkit consent refused:"), "a polkit refusal says why:\n{all}");
            }
        },
        other => panic!("delegation sign: {other}"),
    }

    assert_eq!(shape(&client.call(Operation::Lock {}, WAIT)), "success:Lock");
    assert_eq!(shape(&client.call(release(), WAIT)), "code:locked");
}
