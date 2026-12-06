// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A start with no native box and no terminal waits with identity pending
//! (custody D20): `open_custody` returns the locked host inside
//! `limits::NONINTERACTIVE`, and an `Operation::Unlock` sent over
//! custody-wire by another process, which stands in for Djinn's own unlock
//! command, opens it. A local pipe or socket only.

#![cfg(all(any(unix, windows), not(feature = "passphrase-fd")))]

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use custody_wire::contract::{Answer as WireAnswer, Outcome};
use custody_wire::secret::Secret;
use custody_wire::{Client, Operation, limits};
use djinn_custodian::fixture::{self, Spec};
use dramatis_resident::custodian::InstalledCustodian;
use dramatis_resident::startup_vault::{self, Answer, Ask, Prompt};

const PASSPHRASE: &str = "fixture-passphrase";
const CLIENT_FILE: &str = "D14_UNLOCK_CLIENT_FILE";

/// Nothing to ask with: no native box, no terminal.
struct NothingToAskWith;

impl Prompt for NothingToAskWith {
    fn ask(&mut self, _: &Ask) -> Result<Answer, String> {
        Ok(Answer::Unavailable("no native passphrase box and no terminal".into()))
    }
}

fn client(file: &Path) -> Client {
    let installed = InstalledCustodian::from_path(file).unwrap();
    #[cfg(unix)]
    let connector = custody_wire::transport::UnixSocketConnector::new(&installed.endpoint);
    #[cfg(windows)]
    let connector = custody_wire::transport::NamedPipeConnector::new(&installed.endpoint);
    Client::open(&connector, &installed.server).unwrap()
}

/// The second process: it reads the passphrase on stdin and unlocks the
/// custodian named by the client file. It does nothing in an ordinary run.
#[test]
fn unlock_client_process() {
    let Some(file) = std::env::var_os(CLIENT_FILE) else {
        return;
    };
    let mut passphrase = String::new();
    std::io::stdin().read_to_string(&mut passphrase).unwrap();
    let outcome = client(Path::new(&file)).call(
        Operation::Unlock {
            passphrase: Secret::copy_from(passphrase.trim_end().as_bytes()),
        },
        limits::NONINTERACTIVE,
    );
    assert!(matches!(outcome, Outcome::Success { answer: WireAnswer::Unlocked { .. } }), "{outcome:?}");
}

#[test]
fn a_locked_start_returns_pending_and_an_unlock_from_another_process_opens_it() {
    let root = tempfile::tempdir().unwrap();
    let template = fixture::DJINN_GRANTS_TEMPLATE.replace("@CONSENT@", "none").replace("@SIGN_CONSENT@", "none");
    let profiles = [("owner", "Owner", [7u8; 32])];
    let served = fixture::start(
        &root.path().join("custodian"),
        Spec {
            passphrase: PASSPHRASE,
            profiles: &profiles,
            grants: serde_json::from_str(&template).unwrap(),
            consent: "deny",
            mechanism: None,
        },
    )
    .unwrap();

    // The client file where the resident looks for it: the owner's place.
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::copy(&served.client_file, custody_wire::place::client_file(&home)).unwrap();
    // SAFETY: this file's only other test returns before touching the
    // environment, and nothing else here reads it concurrently.
    unsafe { std::env::set_var(custody_wire::place::HOME_ENV, &home) };

    let mut events = Vec::new();
    let started = Instant::now();
    let custody = startup_vault::open_custody(
        &root.path().join("unused-vault"),
        None,
        false,
        &mut NothingToAskWith,
        &mut |event: &str, _: serde_json::Value| events.push(event.to_string()),
        &mut |_| {},
    )
    .expect("a locked start is not a failed start");
    assert!(started.elapsed() < limits::NONINTERACTIVE, "pending answers inside the non-interactive limit");
    assert!(custody.host.is_locked(), "identity is pending");
    assert!(events.contains(&"unlock-pending".to_string()), "{events:?}");

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["unlock_client_process", "--exact", "--nocapture", "--test-threads=1"])
        .env(CLIENT_FILE, &served.client_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(PASSPHRASE.as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    while custody.host.is_locked() {
        assert!(Instant::now() < deadline, "the host never saw the unlock");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(custody.host.current_profile_id().0, "owner");
}
