// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Read-only identification of this machine in the enrolled-device roster.

use std::fs;
use std::path::Path;

use castellan::custody::wallet::{
    ensure_local_device_identity, ensure_wallet_state, wallet_padlock_path,
};
use custody_wire::contract::{Answer, Operation};
use custody_wire::secret::Bytes;
use personae::carry::{CarryRef, DeviceId};
use serde_json::json;
use sporran::wallet_grant::upsert_local_remote_auth_record;
use sporran::wallet_store::{
    device_roster_path, load_device_roster, local_device_identity_path, save_device_roster,
};

use super::h2_tests::{answer, base, config, vault, wallet};
use super::{Harness, SessionId, code, djinn, outcome_for, prompt_in};

fn harness(dir: &tempfile::TempDir, snapshot: bool) -> (Harness, SessionId) {
    let grants = if snapshot {
        json!([{"operation": "snapshot"}])
    } else {
        json!([])
    };
    let mut h = Harness::new(config(dir, "deny", base(grants)));
    let session = h.open(djinn());
    (h, session)
}

fn ask(h: &mut Harness, session: SessionId) -> Option<String> {
    let (id, effects) = h.request(session, Operation::RosterDeviceId {});
    assert!(prompt_in(&effects).is_none());
    let Answer::RosterDeviceId { device_id } =
        answer(outcome_for(&effects, session, id).expect("immediate roster id answer"))
    else {
        panic!("expected a roster id answer")
    };
    device_id
}

fn first_device(root: &Path) -> DeviceId {
    load_device_roster(root).unwrap().unwrap().devices[0].device_id
}

#[test]
fn the_locked_call_leaves_the_roster_and_local_identity_unchanged() {
    let dir = vault();
    let root = wallet(&dir);
    ensure_wallet_state(&root, super::any_root(), "copy").unwrap();
    ensure_local_device_identity(&root, "later").unwrap();
    let (local, roster) = (local_device_identity_path(&root), device_roster_path(&root));
    let (local_bytes, roster_bytes) = (fs::read(&local).unwrap(), fs::read(&roster).unwrap());

    let (mut h, session) = harness(&dir, true);
    assert_eq!(
        code(&h.outcome(session, Operation::RosterDeviceId {})),
        "locked"
    );
    assert_eq!(fs::read(local).unwrap(), local_bytes);
    assert_eq!(fs::read(roster).unwrap(), roster_bytes);
}

#[test]
fn an_unlocked_host_without_a_wallet_answers_none_without_writing_one() {
    let dir = vault();
    let root = wallet(&dir);
    let (mut h, session) = harness(&dir, true);
    h.unlock(session);
    // Opening the vault normally bootstraps its wallet. Move the fixture
    // wallet aside to model an open vault with an empty wallet path.
    fs::rename(&root, dir.path().join("wallet-before-query")).unwrap();

    assert_eq!(ask(&mut h, session), None);
    assert!(!root.exists());
}

#[test]
fn an_unenrolled_local_identity_is_not_itself_a_roster_id() {
    let dir = vault();
    let root = wallet(&dir);
    let (mut h, session) = harness(&dir, true);
    h.unlock(session);
    fs::rename(&root, dir.path().join("wallet-before-query")).unwrap();
    castellan::custody::os_kek::install_memory_os_kek(&root);
    ensure_local_device_identity(&root, "pending").unwrap();

    let local = local_device_identity_path(&root);
    let bytes = fs::read(&local).unwrap();
    assert_eq!(ask(&mut h, session), None);
    assert_eq!(fs::read(local).unwrap(), bytes);
    assert!(!device_roster_path(&root).exists());
    assert!(!sporran::wallet_store::identity_seed_path(&root).exists());
}

#[test]
fn a_snapshot_grant_reads_the_first_device_without_minting_or_prompting() {
    let dir = vault();
    let root = wallet(&dir);
    ensure_wallet_state(&root, super::any_root(), "copy").unwrap();
    let expected = first_device(&root).as_uuid().to_string();
    let (mut h, session) = harness(&dir, true);
    h.unlock(session);
    let roster = device_roster_path(&root);
    let before = fs::read(&roster).unwrap();

    assert!(!local_device_identity_path(&root).exists());
    assert_eq!(ask(&mut h, session), Some(expected));
    assert!(!local_device_identity_path(&root).exists());
    assert_eq!(fs::read(roster).unwrap(), before);

    let (mut denied, session) = harness(&dir, false);
    denied.unlock(session);
    assert_eq!(
        code(&denied.outcome(session, Operation::RosterDeviceId {})),
        "operation-denied"
    );
}

#[test]
fn a_later_device_key_does_not_replace_the_copy_record_until_listed() {
    let dir = vault();
    let root = wallet(&dir);
    let chain = super::any_root();
    let persona = chain.persona_id();
    ensure_wallet_state(&root, chain, "copy").unwrap();
    let first = first_device(&root).as_uuid().to_string();
    let grants = base(json!([
        {"operation": "snapshot"},
        {"operation": "sign", "profile": "current", "purpose": {
            "purpose": "device", "labels": [{"exact": "mesh"}]
        }, "consent": "none"}
    ]));
    let mut h = Harness::new(config(&dir, "deny", grants));
    let session = h.open(djinn());
    h.unlock(session);
    let operation = Operation::DeviceCarrierKey {
        persona: persona.as_uuid().to_string(),
        device_label: Some("later".into()),
        label: Bytes(b"mesh".to_vec()),
    };
    assert!(matches!(
        answer(h.outcome(session, operation)),
        Answer::Seed { .. }
    ));

    let local_path = local_device_identity_path(&root);
    let local_bytes = fs::read(&local_path).unwrap();
    let mut local = castellan::custody::wallet::load_local_device_identity(&root)
        .unwrap()
        .unwrap();
    let local_id = local.device_id.as_uuid().to_string();
    assert_ne!(first, local_id);
    assert_eq!(ask(&mut h, session), Some(first));

    let mut roster = load_device_roster(&root).unwrap().unwrap();
    upsert_local_remote_auth_record(&mut roster, &local, CarryRef::of(b"fixture grant"));
    zeroize::Zeroize::zeroize(&mut local.device_seed);
    save_device_roster(&root, &roster).unwrap();
    assert_eq!(ask(&mut h, session), Some(local_id));
    assert_eq!(fs::read(local_path).unwrap(), local_bytes);
}

#[test]
fn only_one_matching_copy_record_can_stand_in_for_the_local_identity() {
    let dir = vault();
    let root = wallet(&dir);
    ensure_wallet_state(&root, super::any_root(), "copy").unwrap();
    let (mut h, session) = harness(&dir, true);
    h.unlock(session);

    let mut roster = load_device_roster(&root).unwrap().unwrap();
    let mut duplicate = roster.devices[0].clone();
    duplicate.device_id = DeviceId::new();
    roster.devices.push(duplicate);
    save_device_roster(&root, &roster).unwrap();
    assert_eq!(ask(&mut h, session), None);

    roster.devices[0].mode = personae::carry::DeviceMode::RemoteAuth;
    save_device_roster(&root, &roster).unwrap();
    assert_eq!(
        ask(&mut h, session),
        Some(roster.devices[1].device_id.as_uuid().to_string())
    );
    assert!(!local_device_identity_path(&root).exists());
}

#[test]
fn a_sealed_record_without_an_unlock_root_does_not_create_one() {
    let dir = vault();
    let root = wallet(&dir);
    ensure_wallet_state(&root, super::any_root(), "copy").unwrap();
    let (mut h, session) = harness(&dir, true);
    h.unlock(session);
    let padlock = wallet_padlock_path(&root);
    fs::rename(&padlock, dir.path().join("padlock-before-query")).unwrap();

    assert_eq!(
        code(&h.outcome(session, Operation::RosterDeviceId {})),
        "locked"
    );
    assert!(!padlock.exists());
    assert!(!local_device_identity_path(&root).exists());
}

#[test]
fn roster_storage_failure_is_not_unenrolled() {
    let dir = vault();
    let root = wallet(&dir);
    let (mut h, session) = harness(&dir, true);
    h.unlock(session);
    fs::write(device_roster_path(&root), "corrupt").unwrap();
    assert_eq!(
        code(&h.outcome(session, Operation::RosterDeviceId {})),
        "vault-storage"
    );
}
