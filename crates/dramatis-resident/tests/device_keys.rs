// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! This device's keys through the resident to a served custodian (persona
//! document D3, D4, D6): admitted by label at the application layer and
//! again by the custodian's own device grant; refused while locked.

#![cfg(all(any(unix, windows), feature = "in-process-custody"))]

use std::sync::Arc;

use castellan_client::custody::{CustodyAnswer, CustodyCall, CustodyRefusal};
use djinn_custodian::fixture::{self, Spec};
use dramatis_resident::custodian::InstalledCustodian;
use dramatis_resident::custody_host::{ResidentCustody, remote::RemoteHost};
use dramatis_resident::keeper::Keeper;
use ostiary::app_admission::AppId;
use ostiary::declaration::{
    AppAuthority, AppDeclaration, AppGrant, CustodyOperation, CustodyUse, NamePattern,
};
use personae::{Ed25519PublicKey, Ed25519Signature, PersonaId};

const PASSPHRASE: &str = "fixture-passphrase";
const DEVICE: &[CustodyOperation] = &[
    CustodyOperation::DeviceCarrierKey,
    CustodyOperation::DeviceAuthorKey,
    CustodyOperation::DeviceAuthorSign,
];

const OWNER_SEED: [u8; 32] = [7; 32];

/// The owner profile's persona, computed from its master (D23).
fn owner_persona() -> PersonaId {
    PersonaId::for_master(&personae::Ed25519Keypair::from_seed(OWNER_SEED).public_key().to_bytes())
}

/// A served custodian holding `persona`, its grants the packaged template's
/// plus, with `device_grant`, a device grant for the label `mesh`.
fn custodian(
    root: &std::path::Path,
    persona: PersonaId,
    device_grant: bool,
    unlock: bool,
) -> (Arc<Keeper>, fixture::Fixture) {
    let template = fixture::DJINN_GRANTS_TEMPLATE
        .replace("@CONSENT@", "none")
        .replace("@SIGN_CONSENT@", "none");
    let mut grants: serde_json::Value = serde_json::from_str(&template).unwrap();
    if device_grant {
        grants.as_array_mut().unwrap().push(serde_json::json!({
            "operation": "sign", "profile": "current", "consent": "none",
            "purpose": {"purpose": "device", "labels": [{"exact": "mesh"}]}
        }));
    }
    let profiles = [("owner", "Owner", OWNER_SEED)];
    let spec = Spec {
        passphrase: PASSPHRASE,
        profiles: &profiles,
        grants,
        consent: "deny",
        mechanism: None,
        agent: false,
    };
    let served = fixture::start(root, spec).unwrap();
    // The owner's own wallet beside the vault (D21, D24).
    castellan::custody::os_kek::install_memory_os_kek(&served.wallet);
    let owner = personae::carry::PersonaChainRoot(
        personae::Ed25519Keypair::from_seed(OWNER_SEED).public_key().to_bytes(),
    );
    assert_eq!(owner.persona_id(), persona);
    castellan::custody::wallet::ensure_wallet_state(&served.wallet, owner, "fixture").unwrap();
    let remote =
        RemoteHost::connect(InstalledCustodian::from_path(&served.client_file, false).unwrap())
            .unwrap();
    if unlock {
        remote
            .unlock_with_passphrase(PASSPHRASE.as_bytes())
            .unwrap();
    }
    (Arc::new(Keeper::new(remote)), served)
}

/// An application declaring `declared` labels, granted `granted`.
fn authority(declared: &[&str], granted: &[&str]) -> AppAuthority {
    let labels = |names: &[&str]| {
        names
            .iter()
            .map(|n| NamePattern::exact(*n))
            .collect::<Vec<_>>()
    };
    let usage = CustodyUse {
        operations: DEVICE.iter().copied().collect(),
        device_labels: labels(declared),
        ..Default::default()
    };
    let mut grant = AppGrant::new(AppId::new("distillery"));
    grant.custody.operations = usage.operations.clone();
    grant.custody.device_labels = labels(granted);
    AppAuthority::new(
        AppDeclaration {
            custody: usage,
            ..Default::default()
        },
        grant,
    )
}

fn calls(persona: PersonaId, label: &[u8]) -> [CustodyCall; 3] {
    let (persona, device_label) = (*persona.as_uuid(), Some("this device".to_string()));
    [
        CustodyCall::DeviceCarrierKey {
            persona,
            device_label: device_label.clone(),
            label: label.to_vec(),
        },
        CustodyCall::DeviceAuthorKey {
            persona,
            device_label: device_label.clone(),
            label: label.to_vec(),
        },
        CustodyCall::DeviceAuthorSign {
            persona,
            device_label,
            label: label.to_vec(),
            message: b"op".to_vec(),
        },
    ]
}

async fn ask(
    keeper: &Arc<Keeper>,
    authority: &AppAuthority,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    Arc::clone(keeper)
        .answer_custody(AppId::new("distillery"), Some(authority.clone()), call)
        .await
}

#[tokio::test]
async fn a_granted_label_answers_all_three_and_the_signature_verifies() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, true);
    let granted = authority(&["mesh"], &["mesh"]);
    let [carrier, author, sign] = calls(persona, b"mesh");
    let Ok(CustodyAnswer::DeviceCarrierKey(released)) = ask(&keeper, &granted, carrier).await
    else {
        panic!("a carrier key")
    };
    let Ok(CustodyAnswer::DeviceAuthorKey { public_key }) = ask(&keeper, &granted, author).await
    else {
        panic!("an author key")
    };
    let Ok(CustodyAnswer::Signature {
        public_key: signer,
        signature,
    }) = ask(&keeper, &granted, sign).await
    else {
        panic!("a signature")
    };
    assert_eq!(signer, public_key);
    assert_ne!(
        released.public_key, public_key,
        "the carrier is not the author"
    );
    let signature: [u8; 64] = signature.try_into().unwrap();
    assert!(
        Ed25519PublicKey::from_bytes(&public_key)
            .unwrap()
            .verify(b"op", &Ed25519Signature::from_bytes(&signature))
    );
}

#[tokio::test]
async fn another_label_is_refused_undeclared_or_ungranted_before_custody() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, true);
    for call in calls(persona, b"other") {
        let refused = ask(&keeper, &authority(&["mesh"], &["mesh"]), call).await;
        assert!(
            matches!(refused, Err(CustodyRefusal::Undeclared { .. })),
            "{refused:?}"
        );
    }
    for call in calls(persona, b"other") {
        let refused = ask(&keeper, &authority(&["mesh", "other"], &["mesh"]), call).await;
        assert!(
            matches!(refused, Err(CustodyRefusal::NotGranted { .. })),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn a_custodian_without_a_device_grant_refuses_every_device_key() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, false, true);
    for call in calls(persona, b"mesh") {
        let refused = ask(&keeper, &authority(&["mesh"], &["mesh"]), call).await;
        assert!(
            matches!(refused, Err(CustodyRefusal::NotReleasable)),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn a_locked_custodian_refuses_every_device_key() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, false);
    for call in calls(persona, b"mesh") {
        let refused = ask(&keeper, &authority(&["mesh"], &["mesh"]), call).await;
        assert!(
            matches!(refused, Err(CustodyRefusal::Locked)),
            "{refused:?}"
        );
    }
}
