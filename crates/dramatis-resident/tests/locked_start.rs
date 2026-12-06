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
use castellan_client::custody::KeySource;
use dramatis::intents::SwitchProfileIntentV1;
use dramatis_resident::custodian::InstalledCustodian;
use personae::IdentityProvider;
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

/// Serve a locked custodian and point the resident's client file at it.
fn serve_locked(root: &Path, profiles: &[(&str, &str, [u8; 32])]) -> fixture::Fixture {
    let template = fixture::DJINN_GRANTS_TEMPLATE.replace("@CONSENT@", "none").replace("@SIGN_CONSENT@", "none");
    let served = fixture::start(
        &root.join("custodian"),
        Spec {
            passphrase: PASSPHRASE,
            profiles,
            grants: serde_json::from_str(&template).unwrap(),
            consent: "deny",
            mechanism: None,
        },
    )
    .unwrap();
    // The client file where the resident looks for it: the owner's place.
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::copy(&served.client_file, custody_wire::place::client_file(&home)).unwrap();
    // SAFETY: the tests in this file take ENV_LOCK, and nothing else here
    // reads the variable concurrently.
    unsafe { std::env::set_var(custody_wire::place::HOME_ENV, &home) };
    served
}

/// The second process unlocks the custodian with the passphrase.
fn unlock_from_another_process(client_file: &Path) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["unlock_client_process", "--exact", "--nocapture", "--test-threads=1"])
        .env(CLIENT_FILE, client_file)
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
}

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn a_locked_start_returns_pending_and_an_unlock_from_another_process_opens_it() {
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let served = serve_locked(root.path(), &[("owner", "Owner", [7u8; 32])]);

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

    unlock_from_another_process(&served.client_file);

    let deadline = Instant::now() + Duration::from_secs(15);
    while custody.host.is_locked() {
        assert!(Instant::now() < deadline, "the host never saw the unlock");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(custody.host.current_profile_id().0, "owner");
    assert_eq!(custody.host.snapshot().unwrap().vault.profile_mismatch, None);
}

#[test]
fn a_late_unlock_holding_another_profile_keeps_identity_pending_and_names_both() {
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let served = serve_locked(root.path(), &[("owner", "Owner", [7u8; 32]), ("other", "Other", [8u8; 32])]);
    let wanted = personae::ProfileId("other".into());
    let custody = startup_vault::open_custody(
        &root.path().join("unused-vault"),
        Some(&wanted),
        false,
        &mut NothingToAskWith,
        &mut |_: &str, _: serde_json::Value| {},
        &mut |_| {},
    )
    .expect("a locked start is not a failed start");
    assert!(custody.host.is_locked());

    unlock_from_another_process(&served.client_file);

    let deadline = Instant::now() + Duration::from_secs(15);
    while custody.host.is_locked() {
        assert!(Instant::now() < deadline, "the host never saw the unlock");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mismatch = loop {
        let view = custody.host.snapshot().unwrap().vault;
        if let Some(found) = view.profile_mismatch {
            assert_eq!(view.lock, dramatis::view::VaultLockView::Unlocked, "lock stays as the custodian reports it");
            break found;
        }
        assert!(Instant::now() < deadline, "no mismatch was reported");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!((mismatch.held.as_str(), mismatch.wanted.as_str()), ("owner", "other"));
    let status = custody.host.application_status(None).unwrap();
    assert!(status.persona_public_key.is_none(), "identity stays pending");
    assert_eq!(status.profile_mismatch.as_ref(), Some(&mismatch), "the status carries it for the surface");

    // Key calls refuse and name both profiles, though the custodian is unlocked.
    let refused = format!("{:?}", custody.host.derive_keypair(b"salt").err().expect("derive refuses"));
    assert!(refused.contains("identity is pending") && refused.contains("owner") && refused.contains("other"), "{refused}");
    let signed = custody.host.sign(KeySource::Persona, None, b"salt", b"message");
    assert!(format!("{signed:?}").contains("identity is pending"), "{signed:?}");
    assert!(custody.host.retained_keys(&[b"salt".to_vec()]).is_err());
    // Device revoke acts on the held profile, so its intent waits too.
    let revoked = custody.host.apply_intent(dramatis::intents::DEVICE_REVOKE_INTENT, b"");
    assert!(format!("{revoked:?}").contains("identity is pending"), "{revoked:?}");
}

#[test]
fn an_owners_own_switch_moves_the_wanted_profile() {
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let served = serve_locked(root.path(), &[("owner", "Owner", [7u8; 32]), ("other", "Other", [8u8; 32])]);
    let wanted = personae::ProfileId("owner".into());
    let custody = startup_vault::open_custody(
        &root.path().join("unused-vault"),
        Some(&wanted),
        false,
        &mut NothingToAskWith,
        &mut |_: &str, _: serde_json::Value| {},
        &mut |_| {},
    )
    .unwrap();
    unlock_from_another_process(&served.client_file);
    let deadline = Instant::now() + Duration::from_secs(15);
    while custody.host.is_locked() {
        assert!(Instant::now() < deadline, "the host never saw the unlock");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(custody.host.derive_keypair(b"mesh-author").is_ok(), "the wanted profile is held");

    custody.host.switch_profile(SwitchProfileIntentV1 { profile: "other".into() }).expect("the owner's switch");
    assert_eq!(custody.host.current_profile_id().0, "other");
    assert_eq!(custody.host.snapshot().unwrap().vault.profile_mismatch, None, "no false mismatch");
    assert!(custody.host.derive_keypair(b"mesh-author").is_ok(), "identity follows the switch");
}
