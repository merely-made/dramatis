// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! An application's device keys through the client: a test host answers the
//! custody route as the resident does (the application's declaration and
//! grant first, then this device's keys, or Locked).

use super::epoch_tests::actorless_fixture;
use super::*;
use crate::custody::{CustodyRefusal, DeviceEntry, PersonaDocuments, ReleasedDeviceKey};
use ostiary::declaration::{AppAuthority, AppGrant, CustodyOperation, CustodyUse, NamePattern};
use ostiary::frame::{read_cbor_message_async, write_cbor_message_async};
use ostiary::wire::{AppHostMessage, AppMessage, BrowserChallenge};
use personae::carry::{DeviceId, LocalDeviceIdentity};
use personae::{
    CarrierKeypair, DeviceAgreement, DeviceAuthor, DeviceKeyProvider, DeviceKeypair, KeyTier,
    PersonaId,
};

/// An application declaring `declared` device labels, granted `granted`.
fn authority(declared: &[&str], granted: &[&str]) -> AppAuthority {
    let labels = |names: &[&str]| names.iter().map(|n| NamePattern::exact(*n)).collect();
    let usage = CustodyUse {
        operations: [
            CustodyOperation::DeviceCarrierKey,
            CustodyOperation::DeviceAgreementKey,
            CustodyOperation::DeviceAuthorKey,
            CustodyOperation::DeviceAuthorSign,
            CustodyOperation::Documents,
            CustodyOperation::PublishDeviceEntries,
        ]
        .into(),
        device_labels: labels(declared),
        ..CustodyUse::default()
    };
    let mut grant = AppGrant::new(AppId::new("app"));
    grant.custody.operations = usage.operations.clone();
    grant.custody.device_labels = labels(granted);
    AppAuthority::new(
        AppDeclaration {
            custody: usage,
            ..AppDeclaration::default()
        },
        grant,
    )
}

/// The fixture's persona root (`actorless_fixture`).
fn root() -> personae::InMemoryProvider {
    personae::InMemoryProvider::from_seed([7; 32])
}

/// What the resident and custodian would answer for `call`.
fn respond(
    authority: &AppAuthority,
    device: &LocalDeviceIdentity,
    locked: bool,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    call.admitted_by(authority)?;
    if locked {
        return Err(CustodyRefusal::Locked);
    }
    let made =
        |persona, label: &[u8]| DeviceAuthor::new(device, PersonaId::from_uuid(persona), label);
    match call {
        CustodyCall::DeviceCarrierKey { persona, label, .. } => {
            let key =
                DeviceKeypair::carrier(device, PersonaId::from_uuid(persona), &label).unwrap();
            Ok(CustodyAnswer::DeviceCarrierKey(ReleasedDeviceKey {
                public_key: key.public_key().to_bytes(),
                seed: key.to_seed(),
            }))
        },
        CustodyCall::DeviceAgreementKey { persona, label, .. } => {
            let key = DeviceAgreement::new(device, PersonaId::from_uuid(persona), &label).unwrap();
            Ok(CustodyAnswer::DeviceAgreementKey(ReleasedDeviceKey {
                public_key: key.public_key(),
                seed: *key.secret(),
            }))
        },
        CustodyCall::DeviceAuthorKey { persona, label, .. } => Ok(CustodyAnswer::DeviceAuthorKey {
            public_key: made(persona, &label).unwrap().public_key().to_bytes(),
        }),
        CustodyCall::DeviceAuthorSign {
            persona,
            label,
            message,
            ..
        } => {
            let author = made(persona, &label).unwrap();
            Ok(CustodyAnswer::Signature {
                public_key: author.public_key().to_bytes(),
                signature: author.sign(&message).to_bytes().to_vec(),
            })
        },
        // Under the fixture's root, as the custodian would (D92).
        CustodyCall::Attest { salt, .. } => Ok(CustodyAnswer::Attestation(
            root().attest_derived_key(&salt).unwrap(),
        )),
        CustodyCall::Sign { salt, message, .. } => {
            let (public_key, signature) = root().sign_derived(&salt, &message).unwrap();
            Ok(CustodyAnswer::Signature {
                public_key,
                signature: signature.to_vec(),
            })
        },
        // Stand-ins for the signed texts: enough to see what was asked.
        CustodyCall::Documents { persona } => Ok(CustodyAnswer::Documents(PersonaDocuments {
            persona: Some(format!("persona {}", persona.unwrap_or_default())),
            devices: Vec::new(),
            tag: None,
        })),
        CustodyCall::PublishDeviceEntries {
            persona,
            device_label,
            entries,
        } => Ok(CustodyAnswer::Documents(PersonaDocuments {
            persona: Some(format!("persona {persona}")),
            devices: entries
                .iter()
                .map(|entry| format!("{} {} {}", entry.label, entry.author, entry.carrier))
                .collect(),
            tag: device_label,
        })),
        _ => Err(CustodyRefusal::NotServed),
    }
}

/// Serve the custody route on `server` until the client goes.
async fn host(
    mut server: tokio::io::DuplexStream,
    authority: AppAuthority,
    device: LocalDeviceIdentity,
    locked: bool,
) {
    let hello: ostiary::app_admission::AppHello =
        read_cbor_message_async(&mut server).await.unwrap().unwrap();
    let challenge = AppHostMessage::<(), (), ()>::Challenge {
        challenge: BrowserChallenge::fresh().unwrap(),
    };
    write_cbor_message_async(&mut server, &challenge)
        .await
        .unwrap();
    let _: AppMessage<(), ()> = read_cbor_message_async(&mut server).await.unwrap().unwrap();
    let connected = AppHostMessage::<(), (), ()>::Connected {
        app: hello.app,
        session: "device".into(),
    };
    write_cbor_message_async(&mut server, &connected)
        .await
        .unwrap();
    while let Ok(Some(AppMessage::Call { id, call })) =
        read_cbor_message_async::<_, AppMessage<(), CustodyCall>>(&mut server).await
    {
        let answer = AppHostMessage::<(), (), _>::Answer {
            id,
            answer: respond(&authority, &device, locked, call),
        };
        write_cbor_message_async(&mut server, &answer)
            .await
            .unwrap();
    }
}

/// A provider whose jobs run against the test host.
fn provider(authority: AppAuthority, device: LocalDeviceIdentity, locked: bool) -> CustodyIdentity {
    let (identity, jobs) = actorless_fixture();
    let (client, server) = tokio::io::duplex(64 * 1024);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(host(server, authority, device, locked));
    });
    std::thread::spawn(move || {
        let mut client = BlockingCustodyClient::over_stream(client, AppId::new("app"));
        while let Ok(job) = jobs.recv() {
            job.run(Some(&mut client));
        }
    });
    identity
}

fn device() -> LocalDeviceIdentity {
    LocalDeviceIdentity::new(DeviceId::new(), [3; 32], "this device".into())
}

#[test]
fn a_granted_label_yields_a_device_carrier_and_a_verifying_author_signature() {
    let (persona, device) = (PersonaId::new(), device());
    let identity = provider(authority(&["mesh"], &["mesh"]), device.clone(), false);
    let keys = identity.device_keys(Some("this device".into()));
    let carrier = keys.device_carrier(persona, b"mesh").unwrap();
    assert_eq!(carrier.tier(), KeyTier::Device);
    let expected = DeviceKeypair::carrier(&device, persona, b"mesh").unwrap();
    assert_eq!(
        carrier.public_key().to_bytes(),
        expected.public_key().to_bytes()
    );
    let agreement = keys.agreement_key(persona, b"mesh").unwrap();
    let expected = DeviceAgreement::new(&device, persona, b"mesh").unwrap();
    assert_eq!(agreement.public_key(), expected.public_key());
    assert_eq!(*agreement.secret(), *expected.secret());
    let author = keys.author_public_key(persona, b"mesh").unwrap();
    assert_ne!(author.to_bytes(), carrier.public_key().to_bytes());
    let signature = keys.author_sign(persona, b"mesh", b"op").unwrap();
    assert!(author.verify(b"op", &signature));
}

#[test]
fn an_undeclared_label_is_refused_for_each_operation() {
    let persona = *PersonaId::new().as_uuid();
    let identity = provider(authority(&["mesh"], &["mesh"]), device(), false);
    let label = || b"other".to_vec();
    let refused = |result: Result<(), CustodyClientError>| {
        matches!(
            result,
            Err(CustodyClientError::Refused(
                CustodyRefusal::Undeclared { .. }
            ))
        )
    };
    assert!(refused(identity.ask(move |c| {
        c.device_carrier_key(persona, None, label()).map(drop)
    })));
    assert!(refused(identity.ask(move |c| {
        c.device_agreement_key(persona, None, label()).map(drop)
    })));
    assert!(refused(identity.ask(move |c| {
        c.device_author_key(persona, None, label()).map(drop)
    })));
    assert!(refused(identity.ask(move |c| {
        c.device_author_sign(persona, None, label(), vec![1])
            .map(drop)
    })));
}

#[test]
fn a_declared_but_ungranted_label_is_refused_for_each_operation() {
    let persona = *PersonaId::new().as_uuid();
    let identity = provider(authority(&["mesh", "other"], &["mesh"]), device(), false);
    let label = || b"other".to_vec();
    let refused = |result: Result<(), CustodyClientError>| {
        matches!(
            result,
            Err(CustodyClientError::Refused(
                CustodyRefusal::NotGranted { .. }
            ))
        )
    };
    assert!(refused(identity.ask(move |c| {
        c.device_carrier_key(persona, None, label()).map(drop)
    })));
    assert!(refused(identity.ask(move |c| {
        c.device_agreement_key(persona, None, label()).map(drop)
    })));
    assert!(refused(identity.ask(move |c| {
        c.device_author_key(persona, None, label()).map(drop)
    })));
    assert!(refused(identity.ask(move |c| {
        c.device_author_sign(persona, None, label(), vec![1])
            .map(drop)
    })));
}

#[test]
fn a_locked_custodian_reads_as_locked_for_every_device_key() {
    let persona = PersonaId::new();
    let identity = provider(authority(&["mesh"], &["mesh"]), device(), true);
    let keys = identity.device_keys(None);
    assert!(matches!(
        keys.device_carrier(persona, b"mesh"),
        Err(IdentityError::Locked)
    ));
    assert!(matches!(
        keys.agreement_key(persona, b"mesh").map(drop),
        Err(IdentityError::Locked)
    ));
    assert!(matches!(
        keys.author_public_key(persona, b"mesh"),
        Err(IdentityError::Locked)
    ));
    assert!(matches!(
        keys.author_sign(persona, b"mesh", b"op"),
        Err(IdentityError::Locked)
    ));
}

fn entry(label: &str) -> DeviceEntry {
    DeviceEntry {
        label: label.into(),
        author: true,
        carrier: true,
        agree: false,
        services: Vec::new(),
    }
}

#[test]
fn documents_are_asked_and_entries_published_through_the_same_connection() {
    let persona = PersonaId::new();
    let identity = provider(authority(&["mesh"], &["mesh"]), device(), false);
    let held = identity.documents(Some(*persona.as_uuid())).unwrap();
    assert_eq!(held.persona, Some(format!("persona {}", persona.as_uuid())));
    let published = identity
        .publish_device_entries(
            *persona.as_uuid(),
            Some("this device".into()),
            vec![entry("mesh")],
        )
        .unwrap();
    assert_eq!(published.devices, ["mesh true true"]);
    assert_eq!(published.tag.as_deref(), Some("this device"));

    // A label the declaration does not cover never reaches custody.
    let refused =
        identity.publish_device_entries(*persona.as_uuid(), None, vec![entry("vault")]);
    assert!(
        matches!(&refused, Err(CustodyClientError::Refused(_))),
        "{refused:?}"
    );

    // Locked, publishing is refused as every device key is.
    let locked = provider(authority(&["mesh"], &["mesh"]), device(), true);
    let pending = locked.publish_device_entries(*persona.as_uuid(), None, vec![entry("mesh")]);
    assert!(pending.is_err_and(|error| error.is_pending()));
}

/// A salt the application acts with is signed inside custody: the key
/// comes back as its public half alone and the signature verifies (D92).
#[test]
fn a_derived_salt_signs_inside_custody_and_releases_nothing() {
    use ostiary::declaration::{SaltPattern, SaltUse};
    let acts = vec![SaltUse::persona(SaltPattern::Exact("app.author".into()))];
    let mut authority = authority(&["mesh"], &["mesh"]);
    let operations = [CustodyOperation::Sign, CustodyOperation::Attest];
    let (mut declaration, mut grant) = (
        authority.declaration().clone(),
        authority.grant().clone(),
    );
    declaration.custody.operations.extend(operations);
    declaration.custody.acts.clone_from(&acts);
    grant.custody.operations.extend(operations);
    grant.custody.acts = acts;
    authority = AppAuthority::new(declaration, grant);
    let identity = provider(authority, device(), false);
    let expected = root().derive_keypair(b"app.author").unwrap().public_key();
    assert_eq!(identity.derived_public_key(b"app.author").unwrap(), expected);
    let (public, signature) = identity.sign_derived(b"app.author", b"op").unwrap();
    assert_eq!(public, expected.to_bytes());
    assert!(expected.verify(b"op", &personae::Ed25519Signature::from_bytes(&signature)));
    assert!(identity.derive_keypair(b"app.author").is_err(), "no keypair leaves custody");
}
