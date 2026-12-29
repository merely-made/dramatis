use super::*;

fn admit(authority: &AppAuthority, call: &CustodyCall) -> Result<(), CustodyRefusal> {
    call.admitted_by(authority)
}

#[test]
fn a_call_and_its_answer_round_trip_as_json() {
    let call = CustodyCall::Release {
        source: KeySource::Persona,
        salts: vec![b"mesh-author".to_vec()],
    };
    let text = serde_json::to_string(&call).unwrap();
    assert_eq!(serde_json::from_str::<CustodyCall>(&text).unwrap(), call);

    let status = CustodyAnswer::Status(ResidentStatus {
        custody_epoch: None,
        lock: VaultLockView::Locked,
        protection: VaultProtectionView::Ephemeral,
        profile: Some(ProfileId("default".into())),
        persona_public_key: None,
        root_public_key: None,
        wallet_public_key: Some([3; 32]),
        wallet_root: None,
        wallet_carry: None,
        profile_mismatch: None,
    });
    let text = serde_json::to_string(&status).unwrap();
    assert_eq!(
        serde_json::from_str::<CustodyAnswer>(&text).unwrap(),
        status
    );
}

#[test]
fn a_released_secret_never_prints() {
    let secret = ReleasedSecret {
        salt: b"seal".to_vec(),
        secret: [0x5a; 32],
    };
    assert!(!format!("{secret:?}").contains("90"));
}

#[test]
fn an_epoch_release_round_trips_and_never_prints_its_key() {
    let call = CustodyCall::ReleaseEpochKeys {
        persona: Uuid::from_u128(7),
        device_label: Some("study".into()),
        keys: vec![EpochKeyRequest::secret("ctx", true)],
    };
    let text = serde_json::to_string(&call).unwrap();
    assert_eq!(serde_json::from_str::<CustodyCall>(&text).unwrap(), call);
    let answer = CustodyAnswer::EpochKeys {
        keys: vec![ReleasedEpochKey {
            request: EpochKeyRequest::public("ctx", false).at_generation(uuid::Uuid::nil()),
            generation: uuid::Uuid::nil(),
            key: [0x5a; 32],
        }],
    };
    let text = serde_json::to_string(&answer).unwrap();
    assert_eq!(
        serde_json::from_str::<CustodyAnswer>(&text).unwrap(),
        answer
    );
    assert!(!format!("{answer:?}").contains("90"));
}

#[test]
fn an_unmarked_key_needs_the_approved_owner_and_declared_context() {
    use ostiary::app_admission::AppId;
    use ostiary::declaration::{AppDeclaration, AppGrant, EpochUse, NamePattern};
    const CONTEXT: &str = "mere.knot.persona-vault.root.v1";
    let authority = |name: &str, allowed: bool| {
        let mut declaration = AppDeclaration::default();
        declaration.custody.operations = [CustodyOperation::ReleaseEpochKeys].into();
        declaration.custody.epoch = vec![EpochUse::secret(CONTEXT, false)];
        let mut grant = AppGrant::new(AppId::new(name));
        grant.custody.operations = [CustodyOperation::ReleaseEpochKeys].into();
        if allowed {
            grant.custody.epoch = vec![NamePattern::prefix("mere.knot.")];
        }
        AppAuthority::new(declaration, grant)
    };
    let call = |key| CustodyCall::ReleaseEpochKeys {
        persona: Uuid::from_u128(8), device_label: None, keys: vec![key],
    };
    let mut key = EpochKeyRequest::secret(CONTEXT, false);
    key.unmarked = Some(KeyMatch::Item {
        kind: UnmarkedKind::KnotSync,
        binding: b"item".as_slice().into(),
        sealed: b"ciphertext".as_slice().into(),
    });
    let knot = authority("knot-editor", true);
    assert!(admit(&knot, &call(key.clone())).is_ok());
    assert!(admit(&authority("another", true), &call(key.clone())).is_err());
    assert!(admit(&authority("knot-editor", false), &call(key.clone())).is_err());
    assert!(admit(&knot, &call(key.clone().at_generation(Uuid::from_u128(3)))).is_err());
    let receipt = key.receipt().unwrap();
    assert!(admit(&knot, &call(receipt.clone())).is_err());
    key.unmarked = Some(KeyMatch::Item {
        kind: UnmarkedKind::KnotLocal,
        binding: b"item".as_slice().into(),
        sealed: b"ciphertext".as_slice().into(),
    });
    assert_ne!(key.receipt().unwrap(), receipt);
}

#[test]
fn a_declared_app_is_refused_what_it_did_not_declare_or_was_not_granted() {
    use ostiary::app_admission::AppId;
    use ostiary::declaration::{AppDeclaration, AppGrant, CustodyUse, EpochUse, NamePattern};
    let declaration = AppDeclaration {
        custody: CustodyUse {
            operations: [CustodyOperation::Status, CustodyOperation::ReleaseEpochKeys].into(),
            epoch: vec![EpochUse::secret("app.vault", false)],
            ..CustodyUse::default()
        },
        ..AppDeclaration::default()
    };
    let mut grant = AppGrant::new(AppId::new("app"));
    grant.custody.operations = [
        CustodyOperation::Status,
        CustodyOperation::ReleaseEpochKeys,
        CustodyOperation::LockVault,
    ]
    .into();
    grant.custody.epoch = vec![NamePattern::prefix("app.")];
    let authority = AppAuthority::new(declaration, grant);
    let release = |context: &str| CustodyCall::ReleaseEpochKeys {
        persona: Uuid::from_u128(7),
        device_label: None,
        keys: vec![EpochKeyRequest::secret(context, false)],
    };
    assert!(admit(&authority, &CustodyCall::Status).is_ok());
    assert!(
        admit(
            &authority,
            &CustodyCall::AsProfile {
                profile: ProfileId("p".into()),
                inner: Box::new(CustodyCall::Status),
            }
        )
        .is_ok()
    );
    assert!(admit(&authority, &release("app.vault")).is_ok());
    assert!(matches!(
        admit(&authority, &CustodyCall::LockVault),
        Err(CustodyRefusal::Undeclared { .. })
    ));
    assert!(matches!(
        admit(&authority, &release("app.other")),
        Err(CustodyRefusal::Undeclared { .. })
    ));
    let mut salted = AppDeclaration::default();
    salted.custody.operations = [CustodyOperation::Release, CustodyOperation::Sign].into();
    let prefix = |text: &str| {
        ostiary::declaration::SaltUse::persona(ostiary::declaration::SaltPattern::Prefix(
            text.into(),
        ))
    };
    salted.custody.secrets = vec![prefix("app.place.")];
    salted.custody.acts = vec![prefix("app.act.")];
    let mut salt_grant = AppGrant::new(AppId::new("app"));
    salt_grant.custody.operations = salted.custody.operations.clone();
    salt_grant.custody.secrets = salted.custody.secrets.clone();
    salt_grant.custody.acts = salted.custody.acts.clone();
    let salted = AppAuthority::new(salted, salt_grant);
    let release = |salt: &[u8]| CustodyCall::Release {
        source: KeySource::Persona,
        salts: vec![b"app.place.a".to_vec(), salt.to_vec()],
    };
    assert!(admit(&salted, &release(b"app.place.b")).is_ok());
    assert!(
        matches!(
            admit(&salted, &release(b"other")),
            Err(CustodyRefusal::Undeclared { .. })
        ),
        "every salt in a release is checked"
    );
    let sign = |source, salt: &[u8]| CustodyCall::Sign {
        source,
        salt: salt.to_vec(),
        message: vec![],
    };
    assert!(admit(&salted, &sign(KeySource::Persona, b"app.act.a")).is_ok());
    for refused in [
        sign(KeySource::Persona, b"app.place.a"),
        sign(KeySource::Wallet, b"app.act.a"),
        release(b"app.act.a"),
    ] {
        assert!(matches!(
            admit(&salted, &refused),
            Err(CustodyRefusal::Undeclared { .. })
        ));
    }
    let refusal = admit(&authority, &CustodyCall::Roster).unwrap_err();
    assert_eq!(
        refusal,
        CustodyRefusal::Undeclared {
            what: "the custody operation roster".into()
        }
    );
    let text = serde_json::to_string(&refusal).unwrap();
    assert_eq!(
        serde_json::from_str::<CustodyRefusal>(&text).unwrap(),
        refusal
    );
}

#[test]
fn the_delegation_scope_prefix_is_insignes() {
    for domain in ["moot", "mere.knot", "mere.graphshell", ""] {
        assert_eq!(
            ostiary::declaration::delegation_scope_prefix(domain),
            insigne::delegation::delegation_signing_prefix(domain)
        );
    }
}

#[test]
fn the_document_calls_round_trip_and_a_publish_needs_every_label() {
    use ostiary::app_admission::AppId;
    use ostiary::declaration::{AppDeclaration, AppGrant, CustodyUse, NamePattern};
    let entry = |label: &str| DeviceEntry {
        label: label.into(),
        author: true,
        carrier: false,
        agree: true,
        services: vec![DeviceService {
            carrier: "iroh".into(),
            kind: "IrohEndpoint".into(),
            endpoint: "node-id".into(),
        }],
    };
    let publish = |labels: &[&str]| CustodyCall::PublishDeviceEntries {
        persona: Uuid::from_u128(7),
        device_label: Some("study".into()),
        entries: labels.iter().map(|label| entry(label)).collect(),
    };
    let read = CustodyCall::Documents { persona: None };
    for call in [publish(&["mesh"]), read.clone()] {
        let text = serde_json::to_string(&call).unwrap();
        assert_eq!(serde_json::from_str::<CustodyCall>(&text).unwrap(), call);
    }
    let answer = CustodyAnswer::Documents(PersonaDocuments {
        persona: Some("{}".into()),
        devices: vec!["{}".into()],
        tag: Some("abcdefghijk23456".into()),
    });
    let text = serde_json::to_string(&answer).unwrap();
    assert_eq!(
        serde_json::from_str::<CustodyAnswer>(&text).unwrap(),
        answer
    );

    let operations = [
        CustodyOperation::Documents,
        CustodyOperation::PublishDeviceEntries,
    ];
    let usage = CustodyUse {
        operations: operations.into(),
        device_labels: vec![NamePattern::exact("mesh"), NamePattern::exact("lan")],
        ..CustodyUse::default()
    };
    let mut grant = AppGrant::new(AppId::new("app"));
    grant.custody.operations = operations.into();
    grant.custody.device_labels = vec![NamePattern::exact("mesh")];
    let declaration = AppDeclaration {
        custody: usage,
        ..AppDeclaration::default()
    };
    let authority = AppAuthority::new(declaration, grant);
    assert!(admit(&authority, &read).is_ok());
    assert!(admit(&authority, &publish(&["mesh"])).is_ok());
    assert!(matches!(
        admit(&authority, &publish(&["mesh", "lan"])),
        Err(CustodyRefusal::NotGranted { .. })
    ));
    assert!(matches!(
        admit(&authority, &publish(&["mesh", "other"])),
        Err(CustodyRefusal::Undeclared { .. })
    ));
}

#[test]
fn taking_a_persona_document_round_trips_and_names_its_operation() {
    let call = CustodyCall::TakePersonaDocument {
        document: "{}".into(),
    };
    let text = serde_json::to_string(&call).unwrap();
    assert_eq!(serde_json::from_str::<CustodyCall>(&text).unwrap(), call);
    assert_eq!(call.operation(), CustodyOperation::TakePersonaDocument);
    assert!(!call.answers_as_profile());
    for listed in [None, Some(false), Some(true)] {
        let answer = CustodyAnswer::DocumentTaken(TakenDocument {
            stored: listed.is_some(),
            listed,
        });
        let text = serde_json::to_string(&answer).unwrap();
        assert_eq!(
            serde_json::from_str::<CustodyAnswer>(&text).unwrap(),
            answer
        );
    }
}

#[test]
fn the_refresh_calls_round_trip_and_name_their_operations() {
    let make = CustodyCall::MakeRefresh {
        device_id: Uuid::from_u128(9),
    };
    let install = CustodyCall::InstallRefresh {
        message: vec![1, 2, 3],
    };
    assert_eq!(make.operation(), CustodyOperation::MakeRefresh);
    assert_eq!(install.operation(), CustodyOperation::InstallRefresh);
    for call in [make, install] {
        assert!(!call.answers_as_profile());
        let text = serde_json::to_string(&call).unwrap();
        assert_eq!(serde_json::from_str::<CustodyCall>(&text).unwrap(), call);
    }
    let made = CustodyAnswer::Refresh {
        message: vec![4, 5, 6],
    };
    let installed = CustodyAnswer::Refreshed(RefreshInstalled {
        persona: Uuid::from_u128(7),
        rotation: 2,
        stored: true,
        listed: Some(true),
    });
    for answer in [made, installed] {
        let text = serde_json::to_string(&answer).unwrap();
        assert_eq!(
            serde_json::from_str::<CustodyAnswer>(&text).unwrap(),
            answer
        );
    }
}

#[test]
fn roster_device_id_is_not_profile_scoped_and_requires_its_own_authority() {
    use ostiary::app_admission::AppId;
    use ostiary::declaration::{AppDeclaration, AppGrant};

    let call = CustodyCall::RosterDeviceId;
    assert_eq!(call.operation(), CustodyOperation::RosterDeviceId);
    assert!(!call.answers_as_profile());
    assert_eq!(serde_json::to_string(&call).unwrap(), r#"{"call":"roster_device_id"}"#);

    let mut declaration = AppDeclaration::default();
    let mut grant = AppGrant::new(AppId::new("app"));
    assert!(matches!(
        call.admitted_by(&AppAuthority::new(declaration.clone(), grant.clone())),
        Err(CustodyRefusal::Undeclared { .. })
    ));
    declaration.custody.operations.insert(call.operation());
    assert!(matches!(
        call.admitted_by(&AppAuthority::new(declaration.clone(), grant.clone())),
        Err(CustodyRefusal::NotGranted { .. })
    ));
    grant.custody.operations.insert(call.operation());
    assert_eq!(call.admitted_by(&AppAuthority::new(declaration, grant)), Ok(()));
}
