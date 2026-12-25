#![cfg(all(any(unix, windows), feature = "in-process-custody"))]

use std::sync::Arc;

use castellan_client::custody::{
    CustodyAnswer, CustodyCall, CustodyRefusal, DeviceEntry, DeviceService, PersonaDocuments,
    TakenDocument,
};
use djinn_custodian::fixture::{self, Spec};
use dramatis_resident::custodian::InstalledCustodian;
use dramatis_resident::custody_host::{ResidentCustody, remote::RemoteHost};
use dramatis_resident::keeper::Keeper;
use ostiary::app_admission::AppId;
use ostiary::declaration::{
    AppAuthority, AppDeclaration, AppGrant, CustodyOperation, CustodyUse, NamePattern,
};
use insigne::document::Role;
use insigne::document::device::{DeviceDocument, Service};
use insigne::document::persona::PersonaDocument;
use personae::{Ed25519PublicKey, Ed25519Signature, PersonaId};

const PASSPHRASE: &str = "fixture-passphrase";
const DEVICE: &[CustodyOperation] = &[
    CustodyOperation::DeviceCarrierKey,
    CustodyOperation::DeviceAgreementKey,
    CustodyOperation::DeviceAuthorKey,
    CustodyOperation::DeviceAuthorSign,
    CustodyOperation::Documents,
    CustodyOperation::RosterDeviceId,
    CustodyOperation::PublishDeviceEntries,
];

const OWNER_SEED: [u8; 32] = [7; 32];

fn owner_persona() -> PersonaId {
    PersonaId::for_master(&personae::Ed25519Keypair::from_seed(OWNER_SEED).public_key().to_bytes())
}

fn custodian(
    root: &std::path::Path,
    persona: PersonaId,
    device_grant: bool,
    unlock: bool,
) -> (Arc<Keeper>, fixture::Fixture) {
    let mut grants = djinn_custodian::policy::djinn_grants("none", "none");
    if !device_grant {
        grants.as_array_mut().unwrap().retain(|grant| grant["purpose"]["purpose"] != "device");
    }
    let profiles = [("owner", "Owner", OWNER_SEED)];
    let spec = Spec {
        passphrase: PASSPHRASE,
        profiles: &profiles,
        grants,
        consent: "deny",
        mechanism: None,
    };
    let served = fixture::start(root, spec).unwrap();
    castellan::custody::os_kek::install_memory_os_kek(&served.wallet);
    let owner = personae::carry::PersonaChainRoot(
        personae::Ed25519Keypair::from_seed(OWNER_SEED).public_key().to_bytes(),
    );
    assert_eq!(owner.persona_id(), persona);
    castellan::custody::wallet::ensure_wallet_state(&served.wallet, owner, "fixture").unwrap();
    let remote =
        RemoteHost::connect(InstalledCustodian::from_path(&served.client_file).unwrap())
            .unwrap();
    if unlock {
        remote
            .unlock_with_passphrase(PASSPHRASE.as_bytes())
            .unwrap();
    }
    (Arc::new(Keeper::new(remote)), served)
}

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

fn calls(persona: PersonaId, label: &[u8]) -> [CustodyCall; 4] {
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
            device_label: device_label.clone(),
            label: label.to_vec(),
            message: b"op".to_vec(),
        },
        CustodyCall::DeviceAgreementKey {
            persona,
            device_label,
            label: label.to_vec(),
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
    let [carrier, author, sign, agree] = calls(persona, b"mesh");
    let Ok(CustodyAnswer::DeviceAgreementKey(agreement)) = ask(&keeper, &granted, agree).await
    else {
        panic!("a key-agreement key")
    };
    assert_eq!(
        personae::DeviceAgreement::from_secret(agreement.seed).public_key(),
        agreement.public_key
    );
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
    assert_ne!(agreement.public_key, released.public_key);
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

#[test]
fn the_resident_asks_for_its_own_permission_over_the_shared_data() {
    use notochord::permits::Access;
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, served) = custodian(root.path(), persona, true, true);
    let (host, device) = (keeper.host(), Some("this device"));
    let permit = |access| host.shared_data_permit(&served.wallet, persona, device, b"mesh", access);
    let own = host.device_author_key(&served.wallet, persona, device, b"mesh").unwrap();
    for access in [Access::Read, Access::Write] {
        let given = permit(access).unwrap();
        assert_eq!((given.access(), given.holder()), (access, own));
    }
    host.lock_vault().unwrap();
    assert!(matches!(permit(Access::Read), Err(CustodyRefusal::Locked)));
}

fn entry(label: &str) -> DeviceEntry {
    DeviceEntry {
        label: label.into(),
        author: true,
        carrier: true,
        agree: true,
        services: vec![DeviceService {
            carrier: "iroh".into(),
            kind: "IrohEndpoint".into(),
            endpoint: "node-id".into(),
        }],
    }
}

fn publish(persona: PersonaId, labels: &[&str]) -> CustodyCall {
    CustodyCall::PublishDeviceEntries {
        persona: *persona.as_uuid(),
        device_label: Some("this device".into()),
        entries: labels.iter().map(|label| entry(label)).collect(),
    }
}

async fn documents(
    keeper: &Arc<Keeper>,
    authority: &AppAuthority,
    call: CustodyCall,
) -> PersonaDocuments {
    match ask(keeper, authority, call).await {
        Ok(CustodyAnswer::Documents(documents)) => documents,
        other => panic!("the documents: {other:?}"),
    }
}

#[tokio::test]
async fn an_app_publishes_its_labels_and_reads_both_documents_back() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, true);
    let granted = authority(&["mesh"], &["mesh"]);
    let held = documents(&keeper, &granted, publish(persona, &["mesh"])).await;
    let listed = PersonaDocument::parse_signed(held.persona.as_deref().unwrap()).unwrap();
    let master = personae::Ed25519Keypair::from_seed(OWNER_SEED).public_key();
    assert_eq!(listed.document().controller(), &master.to_bytes());
    let tag = held.tag.clone().unwrap();
    assert!(listed.document().device_key(&tag).is_some());
    let [device] = held.devices.as_slice() else {
        panic!("one device document")
    };
    let own = DeviceDocument::parse_signed(listed.document(), device).unwrap();
    let [carrier, author, _, agree] = calls(persona, b"mesh");
    let Ok(CustodyAnswer::DeviceAgreementKey(agreement)) = ask(&keeper, &granted, agree).await
    else {
        panic!("a key-agreement key")
    };
    let Ok(CustodyAnswer::DeviceCarrierKey(released)) = ask(&keeper, &granted, carrier).await
    else {
        panic!("a carrier key")
    };
    let Ok(CustodyAnswer::DeviceAuthorKey { public_key }) = ask(&keeper, &granted, author).await
    else {
        panic!("an author key")
    };
    let own = own.document();
    assert_eq!(own.keys(Role::Author).get("mesh"), Some(&public_key));
    assert_eq!(own.keys(Role::Carrier).get("mesh"), Some(&released.public_key));
    assert_eq!(own.keys(Role::Agree).get("mesh"), Some(&agreement.public_key));
    assert_eq!(
        own.services().get(&("iroh".into(), "mesh".into())),
        Some(&Service::new("IrohEndpoint", "node-id"))
    );
    for persona in [None, Some(*persona.as_uuid())] {
        let read = documents(&keeper, &granted, CustodyCall::Documents { persona }).await;
        assert_eq!(read, held);
    }
}

#[tokio::test]
async fn one_label_outside_the_declaration_or_grant_refuses_the_whole_publish() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, true);
    let call = || publish(persona, &["mesh", "other"]);
    let refused = ask(&keeper, &authority(&["mesh"], &["mesh"]), call()).await;
    assert!(
        matches!(refused, Err(CustodyRefusal::Undeclared { .. })),
        "{refused:?}"
    );
    let refused = ask(&keeper, &authority(&["mesh", "other"], &["mesh"]), call()).await;
    assert!(
        matches!(refused, Err(CustodyRefusal::NotGranted { .. })),
        "{refused:?}"
    );
    let granted = authority(&["mesh"], &["mesh"]);
    let read = CustodyCall::Documents { persona: None };
    assert!(documents(&keeper, &granted, read).await.devices.is_empty());
}

#[tokio::test]
async fn a_locked_custodian_reads_the_documents_and_refuses_to_publish() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, false);
    let granted = authority(&["mesh"], &["mesh"]);
    let read = CustodyCall::Documents {
        persona: Some(*persona.as_uuid()),
    };
    assert_eq!(
        documents(&keeper, &granted, read).await,
        PersonaDocuments::default(),
        "nothing published yet, and no refusal for being locked"
    );
    let refused = ask(&keeper, &granted, publish(persona, &["mesh"])).await;
    assert!(
        matches!(refused, Err(CustodyRefusal::Locked)),
        "{refused:?}"
    );
}

fn taking(declared: bool) -> AppAuthority {
    let take = declared.then_some(CustodyOperation::TakePersonaDocument);
    let usage = CustodyUse {
        operations: DEVICE.iter().copied().chain(take).collect(),
        ..Default::default()
    };
    let mut grant = AppGrant::new(AppId::new("distillery"));
    grant.custody.operations = usage.operations.clone();
    let declaration = AppDeclaration {
        custody: usage,
        ..Default::default()
    };
    AppAuthority::new(declaration, grant)
}

#[tokio::test]
async fn an_app_hands_custody_a_newer_persona_document_and_the_later_one_stands() {
    const THIRD: &str = "cccccccccccccccc";
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, true);
    let labelled = authority(&["mesh"], &["mesh"]);
    let held = documents(&keeper, &labelled, publish(persona, &["mesh"])).await;
    let listing = PersonaDocument::parse_signed(held.persona.as_deref().unwrap()).unwrap();
    let listing = listing.into_document().with_device(THIRD, [7; 32]).unwrap();
    let master = personae::Ed25519Keypair::from_seed(OWNER_SEED);
    let signed = |created: &str| {
        let sign = |hash: &[u8; 64]| Ok::<_, std::convert::Infallible>(master.sign(hash).to_bytes());
        serde_json::Value::Object(listing.sign(created, sign).unwrap()).to_string()
    };
    let (earlier, later) = (signed("2000-01-01T00:00:00Z"), signed("2099-01-01T00:00:00Z"));
    let take = |document: &str| CustodyCall::TakePersonaDocument {
        document: document.into(),
    };
    let read = || CustodyCall::Documents { persona: None };
    let granted = taking(true);

    let refused = ask(&keeper, &taking(false), take(&later)).await;
    assert!(
        matches!(refused, Err(CustodyRefusal::Undeclared { .. })),
        "{refused:?}"
    );
    let kept = ask(&keeper, &granted, take(&earlier)).await;
    let unchanged = TakenDocument {
        stored: false,
        listed: Some(true),
    };
    assert!(
        matches!(kept, Ok(CustodyAnswer::DocumentTaken(taken)) if taken == unchanged),
        "{kept:?}"
    );
    let altered = later.replace(THIRD, "dddddddddddddddd");
    let refused = ask(&keeper, &granted, take(&altered)).await;
    assert!(
        matches!(&refused, Err(CustodyRefusal::Refused { reason }) if reason.ends_with("document-invalid")),
        "{refused:?}"
    );
    assert_eq!(documents(&keeper, &granted, read()).await, held);

    let stored = ask(&keeper, &granted, take(&later)).await;
    let replaced = TakenDocument {
        stored: true,
        listed: Some(true),
    };
    assert!(
        matches!(stored, Ok(CustodyAnswer::DocumentTaken(taken)) if taken == replaced),
        "{stored:?}"
    );
    let now = documents(&keeper, &granted, read()).await;
    assert_eq!(now.persona.as_deref(), Some(later.as_str()));
    assert_eq!(now.devices, held.devices);
}

#[tokio::test]
async fn a_locked_custodian_is_still_handed_a_document_and_answers_by_what_it_holds() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, false);
    let master = personae::Ed25519Keypair::from_seed(OWNER_SEED);
    let listing = PersonaDocument::new(master.public_key().to_bytes());
    let sign = |hash: &[u8; 64]| Ok::<_, std::convert::Infallible>(master.sign(hash).to_bytes());
    let signed = listing.sign("2099-01-01T00:00:00Z", sign).unwrap();
    let document = serde_json::Value::Object(signed).to_string();
    let call = CustodyCall::TakePersonaDocument { document };
    let refused = ask(&keeper, &taking(true), call).await;
    assert!(
        matches!(&refused, Err(CustodyRefusal::Refused { reason }) if reason.ends_with("persona-not-held")),
        "{refused:?}"
    );
}

#[test]
fn the_resident_device_keys_answer_as_personae_asks() {
    use dramatis_resident::custody_host::ResidentDeviceKeys;
    use personae::{DeviceKeyProvider, IdentityError};
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, served) = custodian(root.path(), persona, true, true);
    let keys = ResidentDeviceKeys::new(keeper.host().clone(), served.wallet.clone(), Some("this device".into()));
    let carrier = keys.device_carrier(persona, b"mesh").unwrap().public_key().to_bytes();
    assert_eq!(keys.carrier_keypair(persona, b"mesh").unwrap().public_key().to_bytes(), carrier);
    assert_ne!(keys.carrier_keypair(persona, b"other").unwrap().public_key().to_bytes(), carrier);
    let author = keys.author_public_key(persona, b"mesh").unwrap();
    assert!(author.verify(b"op", &keys.author_sign(persona, b"mesh", b"op").unwrap()));
    let agree = keys.agreement_key(persona, b"mesh").unwrap().public_key();
    assert!(author.to_bytes() != carrier && agree != carrier && agree != author.to_bytes());

    let (locked, _served) = custodian(&root.path().join("locked"), persona, true, false);
    let keys = ResidentDeviceKeys::new(locked.host().clone(), served.wallet.clone(), None);
    assert!(matches!(keys.carrier_keypair(persona, b"mesh"), Err(IdentityError::Locked)));
    assert!(matches!(keys.author_sign(persona, b"mesh", b"op"), Err(IdentityError::Locked)));
}

#[tokio::test]
async fn the_remote_roster_id_refuses_lock_and_answers_the_enrolled_id_without_minting() {
    use sporran::wallet_store::{load_device_roster, local_device_identity_path};

    let root = tempfile::tempdir().unwrap();
    let (keeper, served) = custodian(root.path(), owner_persona(), true, false);
    let local_path = local_device_identity_path(&served.wallet);
    let authority = authority(&[], &[]);
    assert!(!local_path.exists());

    assert_eq!(
        ask(&keeper, &authority, CustodyCall::RosterDeviceId).await,
        Err(CustodyRefusal::Locked)
    );
    assert_eq!(keeper.roster_device_id(&served.wallet), Err(CustodyRefusal::Locked));
    assert!(!local_path.exists());

    keeper.unlock_with_passphrase(PASSPHRASE.as_bytes()).unwrap();
    let roster = load_device_roster(&served.wallet).unwrap().unwrap();
    let device_id = Some(*roster.devices[0].device_id.as_uuid());
    assert_eq!(
        ask(&keeper, &authority, CustodyCall::RosterDeviceId).await,
        Ok(CustodyAnswer::RosterDeviceId { device_id })
    );
    assert!(!local_path.exists());
}

#[tokio::test]
async fn an_unenrolled_remote_host_answers_none_without_minting() {
    use sporran::wallet_store::{DeviceRoster, local_device_identity_path, save_device_roster};

    let root = tempfile::tempdir().unwrap();
    let (keeper, served) = custodian(root.path(), owner_persona(), true, true);
    save_device_roster(&served.wallet, &DeviceRoster::new()).unwrap();
    let local_path = local_device_identity_path(&served.wallet);
    assert!(!local_path.exists());
    let authority = authority(&[], &[]);
    assert_eq!(
        ask(&keeper, &authority, CustodyCall::RosterDeviceId).await,
        Ok(CustodyAnswer::RosterDeviceId { device_id: None })
    );
    assert!(!local_path.exists());
}

fn unlinked(granted: bool) -> AppAuthority {
    let base = authority(&[], &[]);
    let operations = [
        CustodyOperation::UnassociatedKey,
        CustodyOperation::UnassociatedSign,
    ];
    let mut declaration = AppDeclaration::default();
    declaration.custody.operations = operations.into();
    let mut grant = base.grant().clone();
    grant.custody.operations = match granted {
        true => operations.into(),
        false => Default::default(),
    };
    AppAuthority::new(declaration, grant)
}

#[tokio::test]
async fn an_unassociated_key_signs_only_for_the_app_that_made_it() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, _served) = custodian(root.path(), persona, true, true);
    let refused = ask(&keeper, &unlinked(false), CustodyCall::UnassociatedKey).await;
    assert!(
        matches!(refused, Err(CustodyRefusal::NotGranted { .. })),
        "{refused:?}"
    );
    let Ok(CustodyAnswer::UnassociatedKey { public_key }) =
        ask(&keeper, &unlinked(true), CustodyCall::UnassociatedKey).await
    else {
        panic!("a key")
    };
    let sign = || CustodyCall::UnassociatedSign {
        public_key,
        message: b"clip".to_vec(),
    };
    let Ok(CustodyAnswer::Signature { signature, .. }) =
        ask(&keeper, &unlinked(true), sign()).await
    else {
        panic!("a signature")
    };
    let signature: [u8; 64] = signature.try_into().unwrap();
    assert!(
        Ed25519PublicKey::from_bytes(&public_key)
            .unwrap()
            .verify(b"clip", &Ed25519Signature::from_bytes(&signature))
    );
    let other = Arc::clone(&keeper)
        .answer_custody(AppId::new("other"), Some(unlinked(true)), sign())
        .await;
    assert!(matches!(other, Err(CustodyRefusal::Refused { .. })), "{other:?}");
}
