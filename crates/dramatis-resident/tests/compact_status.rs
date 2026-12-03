// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

#![cfg(any(unix, windows))]

use std::sync::Arc;

use castellan_client::custody::{CustodyAnswer, CustodyCall, ResidentStatus};
use djinn_custodian::fixture::{self, Spec};
use dramatis::view::VaultLockView;
use dramatis_resident::custodian::InstalledCustodian;
use dramatis_resident::custody_host::{ResidentCustody, remote::RemoteHost};
use dramatis_resident::keeper::Keeper;
use ostiary::app_admission::AppId;
use ostiary::declaration::{AppAuthority, AppDeclaration, AppGrant, CustodyOperation, CustodyUse};
use personae::{Ed25519Keypair, ProfileId};
use serde_json::json;

async fn status(keeper: &Arc<Keeper>, app: &AppId, authority: &AppAuthority) -> ResidentStatus {
    let answer = Arc::clone(keeper)
        .answer_custody(app.clone(), Some(authority.clone()), CustodyCall::Status)
        .await
        .expect("compact app status should work without a snapshot grant");
    let CustodyAnswer::Status(status) = answer else {
        panic!("expected custody status");
    };
    status
}

#[tokio::test]
async fn remote_keeper_reports_status_without_snapshot_grant() {
    let root = tempfile::tempdir().unwrap();
    let seed = [7; 32];
    let passphrase = "fixture-passphrase";
    let custodian = fixture::start(
        root.path(),
        Spec {
            passphrase,
            profiles: &[("owner", "Owner", seed)],
            grants: json!([{"operation": "status"}, {"operation": "unlock"}]),
            consent: "deny",
            mechanism: None,
            agent: false,
        },
    )
    .unwrap();
    let remote =
        RemoteHost::connect(InstalledCustodian::from_path(&custodian.client_file, false).unwrap())
            .unwrap();
    let wallet_root = custodian.data_root.clone();
    let keeper = Arc::new(Keeper::new(remote.clone()).with_wallet_root(Some(wallet_root.clone())));

    let app = AppId::new("isocosm");
    let custody = CustodyUse {
        operations: [CustodyOperation::Status].into(),
        ..Default::default()
    };
    let mut grant = AppGrant::new(app.clone());
    grant.custody.operations = custody.operations.clone();
    let authority = AppAuthority::new(
        AppDeclaration {
            custody,
            ..Default::default()
        },
        grant,
    );

    let initial = status(&keeper, &app, &authority).await;
    assert_eq!(initial.lock, VaultLockView::Locked);
    assert_eq!(initial.profile, None);
    assert_eq!(initial.persona_public_key, None);
    assert_eq!(initial.wallet_public_key, None);
    assert_eq!(initial.wallet_root.as_deref(), Some(wallet_root.as_path()));
    let initial_epoch = initial.custody_epoch.unwrap();
    assert!(initial_epoch.valid());

    remote
        .unlock_with_passphrase(passphrase.as_bytes())
        .unwrap();
    let snapshot_error = remote
        .snapshot()
        .expect_err("the fixture denies full snapshots");
    assert_eq!(snapshot_error.to_string(), "NotReleasable");

    let open = status(&keeper, &app, &authority).await;
    let owner = ProfileId("owner".into());
    assert_eq!(open.lock, VaultLockView::Unlocked);
    assert_eq!(open.profile.as_ref(), Some(&owner));
    assert_eq!(
        open.persona_public_key,
        Some(Ed25519Keypair::from_seed(seed).public_key().to_bytes())
    );
    assert_eq!(open.wallet_public_key, None);
    assert_eq!(open.wallet_root.as_deref(), Some(wallet_root.as_path()));
    let open_epoch = open.custody_epoch.unwrap();
    assert_eq!(open_epoch.instance, initial_epoch.instance);
    assert!(open_epoch.generation > initial_epoch.generation);

    // Size the public UI reply offline. The compact application reply stays
    // valid even when a long signing history cannot fit in a snapshot frame.
    use custody_wire::{Outcome, ServerMessage, contract::Answer, frame, limits};
    use personae::signing::{SigningPolicy, SigningRecord, SigningRecordResult, SigningRequest};
    let mut snapshot = custodian
        .service
        .core()
        .lock()
        .unwrap()
        .custody()
        .snapshot()
        .unwrap();
    let record = SigningRecord {
        request: SigningRequest::new("owner", "test-fingerprint", "ssh.sign", b"fixture", "ssh"),
        policy: SigningPolicy::Session,
        approval_source: None,
        result: SigningRecordResult::Denied,
        completed_at_ms: 1,
    };
    let record_bytes = serde_json::to_vec(&record).unwrap().len();
    snapshot.signing_history = vec![record; limits::MAX_FRAME_BYTES as usize / record_bytes + 1];
    let message = ServerMessage::Outcome {
        request: 1,
        generation: open_epoch.generation,
        outcome: Outcome::Success {
            answer: Answer::Snapshot {
                snapshot: Box::new(snapshot),
            },
        },
    };
    let mut bytes = Vec::new();
    assert!(matches!(
        frame::write_message(&mut bytes, &message),
        Err(frame::FrameError::TooLarge(_))
    ));
    assert!(bytes.is_empty());

    custodian.service.lock_now();
    let relocked = status(&keeper, &app, &authority).await;
    assert_eq!(relocked.lock, VaultLockView::Locked);
    assert_eq!(relocked.profile.as_ref(), Some(&owner));
    assert_eq!(relocked.persona_public_key, None);
    assert_eq!(relocked.wallet_public_key, None);
    assert_eq!(relocked.wallet_root.as_deref(), Some(wallet_root.as_path()));
    let relocked_epoch = relocked.custody_epoch.unwrap();
    assert_eq!(relocked_epoch.instance, open_epoch.instance);
    assert!(relocked_epoch.generation > open_epoch.generation);
}
