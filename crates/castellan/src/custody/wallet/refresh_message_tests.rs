// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A refresh after a rotation, between a first machine and one it enrolled
//! (persona document D47 to D50): taken once, in order, by its own device.

use std::io::ErrorKind;
use std::path::Path;

use uuid::Uuid;

use super::test_support::*;
use super::*;

const DOCUMENT: &str = "{\"the persona document\":true}";

fn device(n: u8) -> LocalDeviceIdentity {
    let id = DeviceId::from_uuid(Uuid::from_u128(0xd0_0000 + u128::from(n)));
    LocalDeviceIdentity::new(id, [n; 32], format!("device {n}"))
}

fn tag(n: u8) -> String {
    char::from(b'a' + n).to_string().repeat(16)
}

/// Enrol `local` from the first machine at `first`: the bundle, and the
/// second machine's end of the pairing.
fn enrol(
    first: &Path,
    local: &LocalDeviceIdentity,
    n: u8,
) -> (RemoteAuthPairingBundle, ConfirmedPairing) {
    let request = RemoteAuthPairingTicketRequest {
        issued_at_ms: 1_700_000_000 + u64::from(n),
        pair_by_ms: 4_102_444_800_000,
        expires_at_ms: Some(4_102_444_800_000),
        personas: vec![fixture_persona()],
        scopes: vec!["identity.act".into(), "private.read".into()],
        attenuations: vec!["no-subdelegation".into()],
    };
    let mut claims = claims_of(local, DeviceExposure::HiddenClient);
    claims.documents = vec![PairingDeviceDocument {
        persona_id: fixture_persona(),
        tag: tag(n),
        key: [n; 32],
    }];
    let (ours, theirs) = confirmed_pairing(&request, claims);
    let head = load_current_private_epoch(first, fixture_persona())
        .unwrap()
        .unwrap();
    let epochs = [PrivateEpochPlaintext {
        persona_id: fixture_persona(),
        epoch_id: head.epoch_id,
        epoch_secret: head.epoch_secret,
    }];
    issue_remote_auth_device_grant_for_pairing(first, &ours, &epochs, &masters()[..]).unwrap();
    (
        remote_auth_pairing_bundle(first, &ours, Vec::new()).unwrap(),
        theirs,
    )
}

fn refresh_for(first: &Path, device: &LocalDeviceIdentity) -> RemoteAuthRefresh {
    make_remote_auth_refresh(first, device.device_id, fixture_persona(), DOCUMENT.into()).unwrap()
}

fn refused(root: &Path, refresh: &RemoteAuthRefresh) -> ErrorKind {
    let before = tree(root);
    let kind = check_remote_auth_refresh(root, refresh)
        .err()
        .expect("refused")
        .kind();
    assert_eq!(tree(root), before, "a refused refresh writes nothing");
    kind
}

fn head(root: &Path) -> (KeyEpochId, Vec<u8>, u64) {
    let epoch = load_current_private_epoch(root, fixture_persona())
        .unwrap()
        .unwrap();
    let wallet = load_persona_wallet(root, fixture_persona())
        .unwrap()
        .unwrap();
    (epoch.epoch_id, epoch.epoch_secret, wallet.rotation)
}

#[test]
fn a_refresh_moves_an_enrolled_machine_to_the_new_epoch_once_and_in_order() {
    let first = temp_data_root("refresh-first");
    let second = temp_data_root("refresh-second");
    ensure_wallet_state(&first, fixture_root(), "Studio PC").unwrap();
    let (gone, stays, other) = (device(1), device(2), device(3));
    enrol(&first, &gone, 1);
    let (bundle, pairing) = enrol(&first, &stays, 2);
    enrol(&first, &other, 3);
    save_local_device_identity(&second, &stays).unwrap();
    install_remote_auth_pairing_bundle(&second, &bundle, &pairing).unwrap();
    assert_eq!(head(&second), head(&first));
    assert_eq!(head(&first).2, 0);

    // With no rotation since the pairing there is nothing newer to take.
    assert_eq!(
        refused(&second, &refresh_for(&first, &stays)),
        ErrorKind::AlreadyExists
    );

    // Revoking one device rotates, counts, and names its tag to unlist.
    assert!(
        revoked_document_tags(&first, fixture_persona())
            .unwrap()
            .is_empty()
    );
    revoke_remote_auth_device(&first, gone.device_id, &masters()[..]).unwrap();
    assert_eq!(
        revoked_document_tags(&first, fixture_persona()).unwrap(),
        vec![tag(1)]
    );
    assert_eq!(head(&first).2, 1);
    assert_ne!(head(&second).0, head(&first).0);
    let revoked =
        make_remote_auth_refresh(&first, gone.device_id, fixture_persona(), DOCUMENT.into());
    assert_eq!(revoked.unwrap_err().kind(), ErrorKind::PermissionDenied);

    // Another device's refresh and a changed one do not open here.
    let ours = refresh_for(&first, &stays);
    assert_eq!(
        refused(&second, &refresh_for(&first, &other)),
        ErrorKind::PermissionDenied
    );
    let mut changed = ours.clone();
    *changed.sealed.last_mut().unwrap() ^= 1;
    assert_eq!(refused(&second, &changed), ErrorKind::PermissionDenied);

    // Its own is checked without a write, then installed.
    let before = tree(&second);
    let opened = check_remote_auth_refresh(&second, &ours).unwrap();
    assert_eq!(tree(&second), before);
    assert_eq!(opened.persona(), fixture_persona());
    assert_eq!(opened.master(), fixture_root().0);
    assert_eq!(
        (opened.rotation(), opened.persona_document()),
        (1, DOCUMENT)
    );
    install_remote_auth_refresh(&second, opened).unwrap();
    assert_eq!(head(&second), head(&first));
    // The epoch it read under before is still held.
    let staged = load_persona_epoch_bridge(&second, fixture_persona())
        .unwrap()
        .unwrap();
    assert_eq!(staged.epochs.len(), 2);

    // Taken again, and after a later rotation, the earlier one is refused.
    assert_eq!(refused(&second, &ours), ErrorKind::AlreadyExists);
    revoke_remote_auth_device(&first, other.device_id, &masters()[..]).unwrap();
    let later = refresh_for(&first, &stays);
    let opened = check_remote_auth_refresh(&second, &later).unwrap();
    install_remote_auth_refresh(&second, opened).unwrap();
    assert_eq!(head(&second), head(&first));
    assert_eq!(head(&second).2, 2);
    assert_eq!(refused(&second, &ours), ErrorKind::AlreadyExists);
    assert_eq!(head(&second), head(&first));

    for root in [first, second] {
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn a_machine_that_kept_no_wrapping_key_takes_no_refresh() {
    let first = temp_data_root("refresh-unkept-first");
    let second = temp_data_root("refresh-unkept-second");
    ensure_wallet_state(&first, fixture_root(), "Studio PC").unwrap();
    let (gone, stays) = (device(4), device(5));
    enrol(&first, &gone, 4);
    let (bundle, pairing) = enrol(&first, &stays, 5);
    save_local_device_identity(&second, &stays).unwrap();
    // Installed as before P3d: the enrollment alone, the key not kept.
    let body = pairing.open_bundle(&bundle).unwrap();
    install_remote_auth_enrollment_bundle_with_wrapping_key(
        &second,
        &body.enrollment,
        pairing.wrapping_key(),
    )
    .unwrap();
    revoke_remote_auth_device(&first, gone.device_id, &masters()[..]).unwrap();
    assert_eq!(
        refused(&second, &refresh_for(&first, &stays)),
        ErrorKind::NotFound
    );

    for root in [first, second] {
        let _ = std::fs::remove_dir_all(root);
    }
}
