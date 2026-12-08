// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The persona document: a round trip, its id, and each refusal by its own
//! error, the untouched document as the control.

#![cfg(feature = "document")]

mod persona_common;

use insigne::document::persona::PersonaDocument;
use insigne::document::{Dated, DocumentError, PersonaError, SignError, did_key, uuid_urn};
use persona_common::{
    CREATED, TAG_A, TAG_B, array, edited, key, master, persona, public, sign_object_as,
    sign_object_as_at, sign_persona, sign_persona_at,
};
use serde_json::{Map, Value, json};

fn read(text: &str) -> Result<PersonaDocument, PersonaError> {
    PersonaDocument::parse_signed(text).map(Dated::into_document)
}

/// The untouched object, edited, signed by the master.
fn signed_edit(edit: impl FnOnce(&mut Map<String, Value>)) -> String {
    sign_object_as(&master(), edited(persona().to_object(), edit))
}

#[test]
fn two_devices_round_trip() {
    let document = persona();
    let text = sign_persona(&document);
    let back = read(&text).expect("reads");
    assert_eq!(back, document);
    assert_eq!(back.devices().len(), 2);
    assert_eq!(back.device_key(TAG_A), Some(&public(2)));
    let object: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(object["controller"], json!(did_key::did_key(&public(1))));
    let id = document.id();
    assert_eq!(
        object["verificationMethod"][0]["id"],
        json!(format!("{id}#{TAG_A}"))
    );
    assert_eq!(object["verificationMethod"][0]["controller"], json!(id));
    assert_eq!(
        object["assertionMethod"],
        json!([format!("{id}#{TAG_A}"), format!("{id}#{TAG_B}")])
    );
    // The hand-edit path used below, unedited, is the control.
    assert_eq!(read(&signed_edit(|_| {})), Ok(document));
}

// did:key's own worked example (did:key Method v0.9).
const SPEC_DID_KEY: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const SPEC_KEY_HEX: &str = "2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6";

#[test]
fn the_id_is_version_5_under_the_url_namespace() {
    // Computed independently with Python's `uuid.uuid5` under
    // 6ba7b811-9dad-11d1-80b4-00c04fd430c8.
    let expected = "urn:uuid:509bf747-ace8-576b-abc9-2508e82582dd";
    assert_eq!(uuid_urn(SPEC_DID_KEY), expected);
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&SPEC_KEY_HEX[index * 2..index * 2 + 2], 16).unwrap();
    }
    assert_eq!(PersonaDocument::new(key).id(), expected);
    // The instrument: RFC 9562 Appendix A.4's version 5 example (DNS
    // namespace; the RFC gives none for the URL namespace).
    let dns = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_DNS, b"www.example.com");
    assert_eq!(dns.to_string(), "2ed6657d-e927-568b-95e1-2665a8aea6a2");
    assert_eq!(
        uuid::Uuid::NAMESPACE_URL.to_string(),
        "6ba7b811-9dad-11d1-80b4-00c04fd430c8"
    );
}

#[test]
fn a_proof_by_another_key_is_refused() {
    let text = sign_object_as(&key(9), persona().to_object());
    assert_eq!(read(&text), Err(PersonaError::SignerNotController));
}

#[test]
fn an_id_that_is_not_the_controllers_uuid_is_refused() {
    let text = signed_edit(|object| {
        object.insert("id".into(), uuid_urn("did:key:other").into());
    });
    assert_eq!(read(&text), Err(PersonaError::WrongId));
}

#[test]
fn a_tag_outside_its_grammar_is_refused() {
    for bad in [
        "AAAAAAAAAAAAAAAA",
        "aaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaa1",
        "aaaaaaaa.aaaaaaa",
    ] {
        assert_eq!(
            PersonaDocument::new(public(1)).with_device(bad, public(2)),
            Err(PersonaError::BadTag(bad.into()))
        );
    }
    let id = persona().id();
    let text = signed_edit(|object| {
        let bad = format!("{id}#aaaaaaaaaaaaaaa1");
        array(object, "verificationMethod")[0]["id"] = bad.clone().into();
        array(object, "assertionMethod")[0] = bad.into();
    });
    // Read, a fragment that is no tag is a purpose key (D35), never a
    // device: nothing it signs is taken for a device's document.
    let back = read(&text).expect("reads as a purpose key");
    assert_eq!(back.device_key("aaaaaaaaaaaaaaa1"), None);
    assert_eq!(back.purpose_key("aaaaaaaaaaaaaaa1"), Some(&public(2)));
    assert_eq!(back.resolve(&format!("{id}#aaaaaaaaaaaaaaa1")), None);
    let text = signed_edit(|object| {
        let bad = format!("{id}#AAAAAAAAAAAAAAAA");
        array(object, "verificationMethod")[0]["id"] = bad.clone().into();
        array(object, "assertionMethod")[0] = bad.into();
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::BadPurposeName("AAAAAAAAAAAAAAAA".into()))
    );
}

#[test]
fn a_duplicate_tag_is_refused() {
    let built = persona().with_device(TAG_A, public(7));
    assert_eq!(built, Err(PersonaError::DuplicateTag(TAG_A.into())));
    let text = signed_edit(|object| {
        let methods = array(object, "verificationMethod");
        let mut copy = methods[0].clone();
        copy["publicKeyMultibase"] = methods[1]["publicKeyMultibase"].clone();
        methods[1] = copy;
    });
    assert_eq!(read(&text), Err(PersonaError::DuplicateTag(TAG_A.into())));
}

#[test]
fn one_key_under_two_tags_is_refused() {
    let built = PersonaDocument::new(public(1))
        .with_device(TAG_A, public(2))
        .and_then(|document| document.with_device(TAG_B, public(2)));
    assert_eq!(built, Err(PersonaError::KeyOnTwoTags));
    let text = signed_edit(|object| {
        let methods = array(object, "verificationMethod");
        methods[1]["publicKeyMultibase"] = methods[0]["publicKeyMultibase"].clone();
    });
    assert_eq!(read(&text), Err(PersonaError::KeyOnTwoTags));
}

#[test]
fn a_wrong_context_is_refused() {
    let contexts = [
        json!([
            "https://w3id.org/security/data-integrity/v2",
            "https://www.w3.org/ns/cid/v1"
        ]),
        json!("https://www.w3.org/ns/cid/v1"),
        json!(["https://www.w3.org/ns/cid/v1"]),
        json!([
            "https://www.w3.org/ns/cid/v1",
            "https://w3id.org/security/data-integrity/v2",
            "https://example.org/v1"
        ]),
    ];
    for context in contexts {
        let text = signed_edit(|object| {
            object.insert("@context".into(), context.clone());
        });
        assert_eq!(read(&text), Err(PersonaError::WrongContext), "{context}");
    }
    let text = signed_edit(|object| {
        object.remove("@context");
    });
    assert_eq!(read(&text), Err(PersonaError::WrongContext));
}

#[test]
fn unknown_members_are_refused() {
    for member in ["service", "authentication", "alsoKnownAs"] {
        let text = signed_edit(|object| {
            object.insert(member.into(), json!([]));
        });
        assert_eq!(read(&text), Err(PersonaError::UnknownMember(member.into())));
    }
    let text = signed_edit(|object| {
        array(object, "verificationMethod")[0]["expires"] = "2027-01-01T00:00:00Z".into();
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::UnknownMethodMember("expires".into()))
    );
}

#[test]
fn a_method_controlled_by_another_document_is_refused() {
    let id = persona().id();
    let text = signed_edit(|object| {
        array(object, "verificationMethod")[0]["controller"] = did_key::did_key(&public(1)).into();
    });
    assert_eq!(
        read(&text),
        Err(PersonaError::WrongMethodController(format!("{id}#{TAG_A}")))
    );
}

#[test]
fn every_device_is_named_once_under_assertion_method() {
    let id = persona().id();
    let unnamed = signed_edit(|object| {
        array(object, "assertionMethod").pop();
    });
    assert_eq!(
        read(&unnamed),
        Err(PersonaError::NotReferenced(format!("{id}#{TAG_B}")))
    );
    let twice = signed_edit(|object| {
        let entry = format!("{id}#{TAG_A}");
        array(object, "assertionMethod").push(entry.into());
    });
    assert_eq!(
        read(&twice),
        Err(PersonaError::ReferencedTwice(format!("{id}#{TAG_A}")))
    );
    let dangling = format!("{id}#cccccccccccccccc");
    let text = signed_edit(|object| {
        array(object, "assertionMethod").push(dangling.clone().into());
    });
    assert_eq!(read(&text), Err(PersonaError::DanglingReference(dangling)));
}

fn with_purposes() -> PersonaDocument {
    persona()
        .with_purpose_key("carriage-lease", public(30))
        .and_then(|document| document.with_purpose_key("ssh-ca", public(31)))
        .expect("purpose keys")
}

#[test]
fn purpose_keys_round_trip_beside_the_devices() {
    let document = with_purposes();
    let text = sign_persona(&document);
    let back = read(&text).expect("reads");
    assert_eq!(back, document);
    assert_eq!(back.devices().len(), 2);
    assert_eq!(back.purpose_keys().len(), 2);
    assert_eq!(back.purpose_key("ssh-ca"), Some(&public(31)));
    assert_eq!(back.purpose_key("carriage-lease"), Some(&public(30)));
    let object: Value = serde_json::from_str(&text).unwrap();
    let id = document.id();
    assert_eq!(
        object["assertionMethod"],
        json!([
            format!("{id}#{TAG_A}"),
            format!("{id}#{TAG_B}"),
            format!("{id}#carriage-lease"),
            format!("{id}#ssh-ca"),
        ])
    );
    assert_eq!(object["verificationMethod"][3]["controller"], json!(id));
    // A purpose key is never offered to a device document's check.
    assert_eq!(back.resolve(&back.method_url("ssh-ca")), None);
    assert_eq!(back.resolve(&back.method_url(TAG_A)), Some(public(2)));
}

#[test]
fn a_purpose_name_of_a_tags_form_and_a_key_listed_twice_are_refused() {
    let tag_like = "cccccccccccccccc";
    assert_eq!(
        persona().with_purpose_key(tag_like, public(30)),
        Err(PersonaError::BadPurposeName(tag_like.into()))
    );
    assert_eq!(
        with_purposes().with_purpose_key("ssh-ca", public(32)),
        Err(PersonaError::DuplicatePurpose("ssh-ca".into()))
    );
    // A device's key, another purpose's key, and a device after the purpose.
    for built in [
        persona().with_purpose_key("ssh-ca", public(2)),
        with_purposes().with_purpose_key("other", public(31)),
        with_purposes().with_device(tag_like, public(30)),
    ] {
        assert_eq!(built, Err(PersonaError::KeyListedTwice));
    }
    let text = sign_object_as(
        &master(),
        edited(with_purposes().to_object(), |object| {
            let methods = array(object, "verificationMethod");
            methods[3]["publicKeyMultibase"] = methods[0]["publicKeyMultibase"].clone();
        }),
    );
    assert_eq!(read(&text), Err(PersonaError::KeyListedTwice));
}

#[test]
fn created_is_required_in_utc_whole_seconds() {
    let sign =
        |created: &str| persona().sign(created, |_| Ok::<_, std::convert::Infallible>([0; 64]));
    for bad in ["2026-12-04T01:00:00+01:00", "2026-12-04T00:00:00.5Z", ""] {
        assert!(matches!(
            sign(bad),
            Err(SignError::Document(DocumentError::InvalidCreated))
        ));
    }
    let object = || persona().to_object();
    assert_eq!(
        read(&sign_object_as_at(&master(), object(), None)),
        Err(PersonaError::MissingCreated)
    );
    let offset = "2026-12-04T01:00:00+01:00";
    assert_eq!(
        read(&sign_object_as_at(&master(), object(), Some(offset))),
        Err(PersonaError::CreatedNotUtcSeconds(offset.into()))
    );
    // Control: the same hand path with the one form reads.
    assert!(read(&sign_object_as_at(&master(), object(), Some(CREATED))).is_ok());
}

#[test]
fn the_later_document_replaces_the_earlier() {
    let parse = |document: &PersonaDocument, created: &str| {
        PersonaDocument::parse_signed(&sign_persona_at(document, created)).expect("reads")
    };
    let first = parse(&persona(), "2026-12-04T00:00:00Z");
    let second = parse(&with_purposes(), "2026-12-04T00:00:01Z");
    assert_eq!(first.created(), "2026-12-04T00:00:00Z");
    assert_eq!(second.replaces(&first), Ok(true));
    assert_eq!(first.replaces(&second), Ok(false));
    assert_eq!(first.replaces(&first.clone()), Ok(false));
    let tie = parse(&with_purposes(), "2026-12-04T00:00:00Z");
    assert_eq!(
        tie.replaces(&first),
        Err(PersonaError::SameTimeDifferentContent)
    );
}
