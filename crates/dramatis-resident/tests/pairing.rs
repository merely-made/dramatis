// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolling a second machine through two residents, each to its own served
//! custodian (persona document plan, E6; D40, D43): the application's
//! declaration admits each step, each custodian's own prompt names the
//! code, and the bytes the test carries enrol the second machine. Then a
//! revocation on the first reaches the machine that stays as a refresh the
//! test carries (D47 to D50).

#![cfg(all(any(unix, windows), feature = "in-process-custody"))]

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use castellan::custody::wallet::load_local_device_identity;
use castellan_client::custody::{
    CustodyAnswer, CustodyCall, CustodyRefusal, PairingCall, PairingMade, PersonaDocuments,
    RefreshInstalled,
};
use djinn_custodian::consent::{Mechanism, message};
use djinn_custodian::core::Prompt;
use djinn_custodian::fixture::{self, Spec};
use dramatis_resident::custodian::InstalledCustodian;
use dramatis_resident::custody_host::{ResidentCustody, remote::RemoteHost};
use dramatis_resident::keeper::Keeper;
use insigne::document::device::DeviceDocument;
use insigne::document::persona::PersonaDocument;
use ostiary::app_admission::AppId;
use ostiary::declaration::{AppAuthority, AppDeclaration, AppGrant, CustodyOperation, CustodyUse};
use personae::{Ed25519Keypair, PersonaId, ProfileId};

const PASSPHRASE: &str = "fixture-passphrase";
const FIRST: &[CustodyOperation] = &[
    CustodyOperation::PairingOpen,
    CustodyOperation::PairingAccept,
    CustodyOperation::PairingConfirm,
    CustodyOperation::PairingCancel,
];
const SECOND: &[CustodyOperation] = &[
    CustodyOperation::PairingAnswer,
    CustodyOperation::PairingReveal,
    CustodyOperation::PairingConfirm,
    CustodyOperation::PairingInstall,
    CustodyOperation::PairingCancel,
    CustodyOperation::Documents,
];

/// A custodian's consent mechanism that approves and keeps what it showed.
#[derive(Default)]
struct Shown(Mutex<Vec<String>>);

impl Mechanism for Shown {
    fn present(&self, prompt: &Prompt) -> bool {
        self.0.lock().unwrap().push(message(&prompt.petition));
        true
    }
}

/// A resident and the served custodian it reaches, unlocked, whose one
/// profile holds the master of `seed`.
fn machine(root: &std::path::Path, seed: [u8; 32]) -> (Arc<Keeper>, Arc<Shown>, fixture::Fixture) {
    let shown = Arc::new(Shown::default());
    let profiles = [("owner", "Owner", seed)];
    let spec = Spec {
        passphrase: PASSPHRASE,
        profiles: &profiles,
        grants: djinn_custodian::policy::djinn_grants("none", "none"),
        consent: "prompt",
        mechanism: Some(Arc::clone(&shown) as Arc<dyn Mechanism>),
    };
    let served = fixture::start(root, spec).unwrap();
    castellan::custody::os_kek::install_memory_os_kek(&served.wallet);
    let remote =
        RemoteHost::connect(InstalledCustodian::from_path(&served.client_file).unwrap()).unwrap();
    remote
        .unlock_with_passphrase(PASSPHRASE.as_bytes())
        .unwrap();
    (Arc::new(Keeper::new(remote)), shown, served)
}

/// An application that declared `operations` and was granted them all.
fn authority(operations: &[CustodyOperation]) -> AppAuthority {
    let usage = CustodyUse {
        operations: operations.iter().copied().collect(),
        ..Default::default()
    };
    let mut grant = AppGrant::new(AppId::new("djinn"));
    grant.custody.operations = usage.operations.clone();
    let declaration = AppDeclaration {
        custody: usage,
        ..Default::default()
    };
    AppAuthority::new(declaration, grant)
}

async fn ask(
    keeper: &Arc<Keeper>,
    authority: &AppAuthority,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    Arc::clone(keeper)
        .answer_custody(AppId::new("djinn"), Some(authority.clone()), call)
        .await
}

async fn step(keeper: &Arc<Keeper>, authority: &AppAuthority, step: PairingCall) -> PairingMade {
    match ask(keeper, authority, CustodyCall::Pairing(step)).await {
        Ok(CustodyAnswer::Pairing(made)) => made,
        other => panic!("not a pairing step's answer: {other:?}"),
    }
}

fn open() -> PairingCall {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = u64::try_from(now.as_millis()).unwrap();
    PairingCall::Open {
        pair_by_ms: now + 10 * 60 * 1000,
        expires_at_ms: now + 7 * 24 * 60 * 60 * 1000,
        scopes: vec!["identity.act".into(), "private.read".into()],
        attenuations: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_residents_carry_an_enrolment_between_their_custodians() {
    let (first_root, second_root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (first, first_shown, _first_served) = machine(first_root.path(), [7; 32]);
    let (second, second_shown, _second_served) = machine(second_root.path(), [8; 32]);
    let (issuing, enrolling) = (authority(FIRST), authority(SECOND));
    let persona =
        PersonaId::for_master(&Ed25519Keypair::from_seed([7; 32]).public_key().to_bytes());

    // A step the application did not declare is refused before custody.
    let undeclared = ask(&second, &enrolling, CustodyCall::Pairing(open())).await;
    assert!(
        matches!(undeclared, Err(CustodyRefusal::Undeclared { .. })),
        "{undeclared:?}"
    );

    let ticket = step(&first, &issuing, open()).await.message.unwrap();
    let answer = PairingCall::Answer {
        ticket,
        device_label: Some("second machine".into()),
        exposed: false,
    };
    let response = step(&second, &enrolling, answer).await.message.unwrap();
    let accepted = step(&first, &issuing, PairingCall::Accept { response }).await;
    let reveal = accepted.message.unwrap();
    let revealed = step(&second, &enrolling, PairingCall::Reveal { reveal }).await;
    assert_eq!(accepted.code, revealed.code);
    let code = accepted.code.expect("a code to compare");

    // A custodian's refusal reaches the application by name.
    let wrong = PairingCall::Confirm {
        code: "0000-0000-0000".into(),
    };
    let refused = ask(&first, &issuing, CustodyCall::Pairing(wrong)).await;
    assert!(
        matches!(&refused, Err(CustodyRefusal::Refused { reason }) if reason.ends_with("pairing-code")),
        "{refused:?}"
    );
    assert!(
        first_shown.0.lock().unwrap().is_empty(),
        "nobody was asked about it"
    );

    let confirm = || PairingCall::Confirm { code: code.clone() };
    let bundle = step(&first, &issuing, confirm()).await.message.unwrap();
    assert_eq!(
        step(&second, &enrolling, confirm()).await,
        PairingMade::default()
    );
    // Each custodian asked its own owner once, naming the code (D43).
    for shown in [&first_shown, &second_shown] {
        let shown = shown.0.lock().unwrap();
        let [asked] = shown.as_slice() else {
            panic!("asked {} times", shown.len())
        };
        assert!(
            asked.contains("pairing-confirm") && asked.contains(&format!("code {code}")),
            "{asked}"
        );
    }

    let install = PairingCall::Install {
        bundle,
        profile: ProfileId("studio".into()),
        display_name: "Studio".into(),
    };
    assert_eq!(
        step(&second, &enrolling, install).await,
        PairingMade::default()
    );

    // The second machine holds the persona's document, which lists it, and
    // its own device document under it.
    let documents = CustodyCall::Documents {
        persona: Some(*persona.as_uuid()),
    };
    let Ok(CustodyAnswer::Documents(PersonaDocuments {
        persona: Some(text),
        devices,
        tag: Some(tag),
    })) = ask(&second, &enrolling, documents).await
    else {
        panic!("the second machine holds no documents for the persona")
    };
    let listed = PersonaDocument::parse_signed(&text)
        .unwrap()
        .into_document();
    assert!(listed.device_key(&tag).is_some());
    let [own] = devices.as_slice() else {
        panic!("one device document, its own")
    };
    assert_eq!(
        DeviceDocument::parse_signed(&listed, own)
            .unwrap()
            .document()
            .tag(),
        tag
    );
    // The enrolled profile is there, beside the machine's own.
    assert!(
        second
            .host()
            .has_profile(&ProfileId("studio".into()))
            .unwrap()
    );
}

/// Enrol the machine behind `other` from `first`.
async fn enrol(
    first: &Arc<Keeper>,
    issuing: &AppAuthority,
    other: &Arc<Keeper>,
    enrolling: &AppAuthority,
) {
    let ticket = step(first, issuing, open()).await.message.unwrap();
    let answer = PairingCall::Answer {
        ticket,
        device_label: Some("enrolled machine".into()),
        exposed: false,
    };
    let response = step(other, enrolling, answer).await.message.unwrap();
    let accepted = step(first, issuing, PairingCall::Accept { response }).await;
    let reveal = accepted.message.unwrap();
    step(other, enrolling, PairingCall::Reveal { reveal }).await;
    let code = accepted.code.expect("a code to compare");
    let confirm = || PairingCall::Confirm { code: code.clone() };
    let bundle = step(first, issuing, confirm()).await.message.unwrap();
    step(other, enrolling, confirm()).await;
    let install = PairingCall::Install {
        bundle,
        profile: ProfileId("studio".into()),
        display_name: "Studio".into(),
    };
    step(other, enrolling, install).await;
}

/// The persona document a machine holds, and its own tag under it when it
/// has one.
async fn held(
    keeper: &Arc<Keeper>,
    authority: &AppAuthority,
    persona: PersonaId,
) -> (String, Option<String>) {
    let documents = CustodyCall::Documents {
        persona: Some(*persona.as_uuid()),
    };
    match ask(keeper, authority, documents).await {
        Ok(CustodyAnswer::Documents(PersonaDocuments {
            persona: Some(text),
            tag,
            ..
        })) => (text, tag),
        other => panic!("no documents for the persona: {other:?}"),
    }
}

fn lists(text: &str, tag: &str) -> bool {
    let listed = PersonaDocument::parse_signed(text).unwrap().into_document();
    listed.device_key(tag).is_some()
}

fn refused_as(answer: &Result<CustodyAnswer, CustodyRefusal>, code: &str) -> bool {
    matches!(answer, Err(CustodyRefusal::Refused { reason }) if reason.ends_with(code))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_reaches_the_machine_that_stays_as_a_carried_refresh() {
    let roots = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let (first, _, _first_served) = machine(roots[0].path(), [7; 32]);
    let (second, _, second_served) = machine(roots[1].path(), [8; 32]);
    let (third, _, third_served) = machine(roots[2].path(), [9; 32]);
    let revoking = [
        CustodyOperation::Documents,
        CustodyOperation::RevokeDevice,
        CustodyOperation::MakeRefresh,
    ];
    let issuing = authority(&[FIRST, &revoking].concat());
    let enrolled = authority(&[SECOND, &[CustodyOperation::InstallRefresh]].concat());
    let persona =
        PersonaId::for_master(&Ed25519Keypair::from_seed([7; 32]).public_key().to_bytes());
    enrol(&first, &issuing, &second, &enrolled).await;
    enrol(&first, &issuing, &third, &enrolled).await;
    let device = |served: &fixture::Fixture| {
        let local = load_local_device_identity(&served.wallet).unwrap();
        *local.unwrap().device_id.as_uuid()
    };
    let (stays, gone) = (device(&second_served), device(&third_served));
    let second_tag = held(&second, &enrolled, persona).await.1.unwrap();
    let third_tag = held(&third, &enrolled, persona).await.1.unwrap();
    let (before, _) = held(&first, &issuing, persona).await;
    assert!(lists(&before, &second_tag) && lists(&before, &third_tag));

    // A call the application did not declare is refused before custody.
    let make = |device_id| CustodyCall::MakeRefresh { device_id };
    let undeclared = ask(&second, &enrolled, make(stays)).await;
    assert!(
        matches!(undeclared, Err(CustodyRefusal::Undeclared { .. })),
        "{undeclared:?}"
    );

    // Revoking the third drops it from the first machine's document.
    let revoke = CustodyCall::RevokeDevice { device_id: gone };
    let revoked = ask(&first, &issuing, revoke).await;
    assert!(
        matches!(revoked, Ok(CustodyAnswer::Revoked(_))),
        "{revoked:?}"
    );
    let (after, _) = held(&first, &issuing, persona).await;
    assert!(lists(&after, &second_tag) && !lists(&after, &third_tag));
    let for_gone = ask(&first, &issuing, make(gone)).await;
    assert!(refused_as(&for_gone, "device-revoked"), "{for_gone:?}");

    // The first makes the refresh; the test carries it; the second takes
    // it once, and the third cannot open it.
    let Ok(CustodyAnswer::Refresh { message }) = ask(&first, &issuing, make(stays)).await else {
        panic!("no refresh for the machine that stays")
    };
    let take = || CustodyCall::InstallRefresh {
        message: message.clone(),
    };
    let elsewhere = ask(&third, &enrolled, take()).await;
    assert!(
        refused_as(&elsewhere, "refresh-not-for-this-device"),
        "{elsewhere:?}"
    );
    let Ok(CustodyAnswer::Refreshed(installed)) = ask(&second, &enrolled, take()).await else {
        panic!("the refresh was not installed")
    };
    let expected = RefreshInstalled {
        persona: *persona.as_uuid(),
        rotation: 1,
        stored: true,
        listed: Some(true),
    };
    assert_eq!(installed, expected);
    assert_eq!(held(&second, &enrolled, persona).await.0, after);
    let again = ask(&second, &enrolled, take()).await;
    assert!(refused_as(&again, "refresh-not-newer"), "{again:?}");
}
