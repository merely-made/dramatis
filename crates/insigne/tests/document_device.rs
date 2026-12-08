// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The device document, verified through the persona document: round trips,
//! the device-swap and dropped-device cases, and each refusal by its own
//! error, the untouched document as the control.

#![cfg(feature = "document")]

mod persona_common;

use insigne::document::device::{DeviceDocument, Service};
use insigne::document::persona::PersonaDocument;
use insigne::document::{Dated, DocumentError, PersonaError, Role, did_key, uuid_urn};
use persona_common::{
    TAG_A, TAG_B, array, device, device_signing_key, edited, key, persona, public, sign_device,
    sign_object_as, sign_object_under, sign_object_under_at,
};
use serde_json::{Map, Value, json};

fn read(text: &str) -> Result<DeviceDocument, PersonaError> {
    DeviceDocument::parse_signed(&persona(), text).map(Dated::into_document)
}

/// Device A's object, edited, signed by device A under its own method.
fn signed_edit(edit: impl FnOnce(&mut Map<String, Value>)) -> String {
    let document = device(&persona(), TAG_A);
    let url = document.method_url();
    sign_object_under(
        &url,
        &device_signing_key(TAG_A),
        edited(document.to_object(), edit),
    )
}

fn a_id() -> String {
    device(&persona(), TAG_A).id()
}

#[test]
fn each_device_round_trips_through_the_verified_persona_document() {
    let verified = PersonaDocument::parse_signed(&persona_common::sign_persona(&persona()))
        .expect("persona document")
        .into_document();
    for tag in [TAG_A, TAG_B] {
        let document = device(&verified, tag);
        let text = sign_device(&document);
        let back = DeviceDocument::parse_signed(&verified, &text).expect("reads");
        assert_eq!(back.created(), persona_common::CREATED);
        let back = back.into_document();
        assert_eq!(back, document);
        assert_eq!(back.keys(Role::Author).len(), 1);
        assert_eq!(back.keys(Role::Carrier).len(), 1);
        assert_eq!(back.keys(Role::Agree).len(), 1);
        assert_eq!(back.services().len(), 1);

        let object: Value = serde_json::from_str(&text).unwrap();
        let id = document.id();
        assert_eq!(id, uuid_urn(&format!("{}#{tag}", verified.id())));
        assert_eq!(object["controller"], json!(verified.id()));
        assert_eq!(
            object["proof"]["verificationMethod"],
            json!(verified.method_url(tag))
        );
        assert_eq!(
            object["assertionMethod"],
            json!([format!("{id}#{tag}.author.mesh")])
        );
        assert_eq!(
            object["authentication"],
            json!([format!("{id}#{tag}.carrier.mesh")])
        );
        assert_eq!(
            object["keyAgreement"],
            json!([format!("{id}#{tag}.agree.mesh")])
        );
        assert_eq!(
            object["service"][0]["id"],
            json!(format!("{id}#{tag}.iroh.mesh"))
        );
        for method in object["verificationMethod"].as_array().unwrap() {
            assert_eq!(method["controller"], json!(id));
        }
        let agree = object["verificationMethod"][2]["publicKeyMultibase"]
            .as_str()
            .unwrap();
        assert!(agree.starts_with("z6LS"), "X25519 Multikey: {agree}");
    }
    // The hand-edit path used below, unedited, is the control.
    assert_eq!(read(&signed_edit(|_| {})), Ok(device(&persona(), TAG_A)));
}

#[test]
fn a_document_signed_by_device_a_does_not_verify_as_device_b() {
    let b = device(&persona(), TAG_B);
    let text = sign_object_under(&b.method_url(), &device_signing_key(TAG_A), b.to_object());
    assert_eq!(
        read(&text),
        Err(PersonaError::Proof(DocumentError::BadSignature))
    );
}

#[test]
fn a_device_dropped_from_a_newer_persona_document_no_longer_verifies() {
    let text = sign_device(&device(&persona(), TAG_B));
    assert!(read(&text).is_ok(), "control: B verifies against the first");
    let newer = PersonaDocument::new(public(1))
        .with_device(TAG_A, public(2))
        .unwrap();
    let url = persona().method_url(TAG_B);
    assert_eq!(
        DeviceDocument::parse_signed(&newer, &text),
        Err(PersonaError::UnlistedSigner(url))
    );
    let a = sign_device(&device(&persona(), TAG_A));
    assert!(DeviceDocument::parse_signed(&newer, &a).is_ok());
}

#[test]
fn a_controller_that_is_not_the_persona_documents_id_is_refused() {
    let text = signed_edit(|object| {
        object.insert("controller".into(), did_key::did_key(&public(1)).into());
    });
    assert_eq!(read(&text), Err(PersonaError::WrongController));
}

#[test]
fn a_proof_under_a_method_the_persona_document_does_not_list_is_refused() {
    let document = device(&persona(), TAG_A);
    let unlisted = format!("{}#cccccccccccccccc", persona().id());
    let text = sign_object_under(&unlisted, &key(2), document.to_object());
    assert_eq!(read(&text), Err(PersonaError::UnlistedSigner(unlisted)));
    let did = did_key::verification_method(&public(2));
    let text = sign_object_as(&key(2), document.to_object());
    assert_eq!(read(&text), Err(PersonaError::UnlistedSigner(did)));
    assert_eq!(
        DeviceDocument::new(&persona(), "cccccccccccccccc"),
        Err(PersonaError::UnlistedTag("cccccccccccccccc".into()))
    );
}

#[test]
fn a_signature_not_by_the_tags_key_is_refused() {
    let document = device(&persona(), TAG_A);
    let text = sign_object_under(&document.method_url(), &key(9), document.to_object());
    assert_eq!(
        read(&text),
        Err(PersonaError::Proof(DocumentError::BadSignature))
    );
}

#[test]
fn an_id_that_is_not_the_uuid_of_the_method_url_is_refused() {
    let text = signed_edit(|object| {
        object.insert("id".into(), persona().id().into());
    });
    assert_eq!(read(&text), Err(PersonaError::WrongId));
}

#[test]
fn a_fragment_with_another_devices_tag_is_refused() {
    let id = a_id();
    let foreign = format!("{id}#{TAG_B}.author.mesh");
    let text = signed_edit(|object| {
        array(object, "verificationMethod")[0]["id"] = foreign.clone().into();
        array(object, "assertionMethod")[0] = foreign.clone().into();
    });
    assert_eq!(read(&text), Err(PersonaError::ForeignTag(foreign)));
    let service = format!("{id}#{TAG_B}.iroh.mesh");
    let text = signed_edit(|object| {
        array(object, "service")[0]["id"] = service.clone().into();
    });
    assert_eq!(read(&text), Err(PersonaError::ForeignTag(service)));
}

#[test]
fn labels_and_carrier_names_outside_their_grammar_are_refused() {
    let empty = DeviceDocument::new(&persona(), TAG_A).unwrap();
    for bad in ["Mesh", "a.b", "a/b", "", "a_b"] {
        assert_eq!(
            empty.clone().with_key(Role::Author, bad, public(10)),
            Err(PersonaError::BadLabel(bad.into()))
        );
        assert_eq!(
            empty
                .clone()
                .with_service(bad, "mesh", Service::new("t", "e")),
            Err(PersonaError::BadCarrierName(bad.into()))
        );
    }
    let id = a_id();
    let text = signed_edit(|object| {
        let bad = format!("{id}#{TAG_A}.author.Mesh");
        array(object, "verificationMethod")[0]["id"] = bad.clone().into();
        array(object, "assertionMethod")[0] = bad.into();
    });
    assert_eq!(read(&text), Err(PersonaError::BadLabel("Mesh".into())));
    let text = signed_edit(|object| {
        array(object, "service")[0]["id"] = format!("{id}#{TAG_A}.Iroh.mesh").into();
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::BadCarrierName("Iroh".into()))
    );
}

#[test]
fn a_key_under_both_assertion_and_authentication_is_refused() {
    let built = DeviceDocument::new(&persona(), TAG_A)
        .and_then(|document| document.with_key(Role::Author, "mesh", public(10)))
        .and_then(|document| document.with_key(Role::Carrier, "mesh", public(10)));
    assert_eq!(built, Err(PersonaError::AuthorIsCarrier));
    // Methods are written author, carrier, agree: give the carrier the
    // author's key.
    let text = signed_edit(|object| {
        let methods = array(object, "verificationMethod");
        methods[1]["publicKeyMultibase"] = methods[0]["publicKeyMultibase"].clone();
    });
    assert_eq!(read(&text), Err(PersonaError::AuthorIsCarrier));
}

#[test]
fn a_duplicate_fragment_is_refused() {
    let built = device(&persona(), TAG_A).with_key(Role::Author, "mesh", public(30));
    let fragment = format!("{TAG_A}.author.mesh");
    assert_eq!(
        built,
        Err(PersonaError::DuplicateFragment(fragment.clone()))
    );
    let text = signed_edit(|object| {
        let methods = array(object, "verificationMethod");
        let copy = methods[0].clone();
        methods.push(copy);
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::DuplicateFragment(fragment.clone()))
    );
    // A service whose carrier name is a role word, on a method's fragment.
    let id = a_id();
    let text = signed_edit(|object| {
        array(object, "service")[0]["id"] = format!("{id}#{fragment}").into();
    });
    assert_eq!(read(&text), Err(PersonaError::DuplicateFragment(fragment)));
}

#[test]
fn relationships_name_present_methods_by_their_role() {
    let id = a_id();
    let dangling = format!("{id}#{TAG_A}.author.other");
    let text = signed_edit(|object| {
        array(object, "assertionMethod").push(dangling.clone().into());
    });
    assert_eq!(read(&text), Err(PersonaError::DanglingReference(dangling)));
    let carrier = format!("{id}#{TAG_A}.carrier.mesh");
    let text = signed_edit(|object| {
        array(object, "assertionMethod").push(carrier.clone().into());
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::WrongRelationship(carrier.clone()))
    );
    let text = signed_edit(|object| {
        object.remove("authentication");
    });
    assert_eq!(read(&text), Err(PersonaError::NotReferenced(carrier)));
    let text = signed_edit(|object| {
        array(object, "keyAgreement")[0] = json!({ "id": "x" });
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::NotAReference("keyAgreement"))
    );
}

#[test]
fn a_wrong_context_is_refused() {
    let text = signed_edit(|object| {
        object.insert("@context".into(), json!(["https://www.w3.org/ns/cid/v1"]));
    });
    assert_eq!(read(&text), Err(PersonaError::WrongContext));
}

#[test]
fn unknown_members_are_refused() {
    let text = signed_edit(|object| {
        object.insert("capabilityInvocation".into(), json!([]));
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::UnknownMember("capabilityInvocation".into()))
    );
    let text = signed_edit(|object| {
        array(object, "verificationMethod")[0]["revoked"] = "2026-12-05T00:00:00Z".into();
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::UnknownMethodMember("revoked".into()))
    );
    let text = signed_edit(|object| {
        array(object, "service")[0]["accept"] = json!(["x"]);
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::UnknownServiceMember("accept".into()))
    );
}

#[test]
fn an_agreement_key_must_be_x25519() {
    let id = a_id();
    let text = signed_edit(|object| {
        let methods = array(object, "verificationMethod");
        methods[2]["publicKeyMultibase"] = methods[0]["publicKeyMultibase"].clone();
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::BadMultikey(format!(
            "{id}#{TAG_A}.agree.mesh"
        )))
    );
}

#[test]
fn a_device_document_signed_under_a_purpose_key_is_refused() {
    let listed = persona()
        .with_purpose_key("ssh-ca", public(31))
        .expect("purpose key");
    let document = device(&listed, TAG_A);
    let url = listed.method_url("ssh-ca");
    let text = sign_object_under(&url, &key(31), document.to_object());
    assert_eq!(
        DeviceDocument::parse_signed(&listed, &text),
        Err(PersonaError::UnlistedSigner(url))
    );
    // Control: the same object under the device's own key reads.
    let own = sign_object_under(
        &document.method_url(),
        &device_signing_key(TAG_A),
        document.to_object(),
    );
    assert!(DeviceDocument::parse_signed(&listed, &own).is_ok());
}

#[test]
fn a_device_document_must_say_when_it_was_made() {
    let document = device(&persona(), TAG_A);
    let sign = |created: Option<&str>| {
        sign_object_under_at(
            &document.method_url(),
            &device_signing_key(TAG_A),
            document.to_object(),
            created,
        )
    };
    assert_eq!(read(&sign(None)), Err(PersonaError::MissingCreated));
    let offset = "2026-12-04T01:00:00+01:00";
    assert_eq!(
        read(&sign(Some(offset))),
        Err(PersonaError::CreatedNotUtcSeconds(offset.into()))
    );
    assert!(matches!(
        document.sign(offset, |_| Ok::<_, std::convert::Infallible>([0; 64])),
        Err(insigne::document::SignError::Document(
            DocumentError::InvalidCreated
        ))
    ));
}
