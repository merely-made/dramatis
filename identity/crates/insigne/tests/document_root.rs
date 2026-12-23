#![cfg(feature = "document")]

mod persona_common;

use std::convert::Infallible;

use ed25519_dalek::Signer;
use insigne::document::PersonaError;
use insigne::document::directory::{Directory, Taken, Unlisted};
use insigne::document::persona::PersonaDocument;
use insigne::document::root::{RootRecord, SignedRoot};
use insigne::persona_uuid;
use persona_common::{
    CREATED, TAG_A, TAG_B, array, device, edited, key, public, sign_device, sign_object_as,
    sign_object_under_at, sign_persona, text,
};
use serde_json::json;

const LATER: &str = "2026-12-05T00:00:00Z";
const FAR_LATER: &str = "2036-01-01T00:00:00Z";
const WORDS: u8 = 50;
const ROOT: u8 = 1;
const NEXT: u8 = 51;

fn record(root: u8) -> RootRecord {
    RootRecord::new(public(WORDS), public(root)).unwrap()
}

fn sign_record(record: &RootRecord, by: u8, created: &str) -> String {
    let signed = record.sign(created, |data| Ok::<_, Infallible>(key(by).sign(data).to_bytes()));
    text(signed.unwrap())
}

fn held(root: u8, created: &str) -> SignedRoot {
    SignedRoot::parse(&sign_record(&record(root), WORDS, created)).unwrap()
}

fn listing(root: u8) -> PersonaDocument {
    listing_at(root, CREATED)
}

fn listing_at(root: u8, recorded: &str) -> PersonaDocument {
    PersonaDocument::under(&held(root, recorded))
        .with_device(TAG_A, public(2))
        .and_then(|document| document.with_device(TAG_B, public(3)))
        .unwrap()
}

fn sign_listing(document: &PersonaDocument, root: u8, created: &str) -> String {
    let signed = document.sign(created, |data| Ok::<_, Infallible>(key(root).sign(data).to_bytes()));
    text(signed.unwrap())
}

fn directory() -> Directory {
    let mut directory = Directory::new();
    let text = sign_listing(&listing(ROOT), ROOT, CREATED);
    assert_eq!(directory.take_persona(&text), Ok(Taken::Stored));
    for tag in [TAG_A, TAG_B] {
        let text = sign_device(&device(&listing(ROOT), tag));
        assert_eq!(directory.take_device(&text), Ok(Taken::Stored));
    }
    directory
}

#[test]
fn the_persona_keeps_its_name_whatever_root_acts() {
    let id = persona_uuid(&public(WORDS)).urn().to_string();
    for root in [ROOT, NEXT] {
        let document = listing(root);
        assert_eq!(document.id(), id);
        assert_eq!(document.controller(), &public(WORDS));
        assert_eq!(document.signing_key(), &public(root));
        let text = sign_listing(&document, root, CREATED);
        let read = PersonaDocument::parse_signed(&text).unwrap();
        assert_eq!(read.document(), &document);
    }
    assert_eq!(record(ROOT).id(), record(NEXT).id());
    assert_ne!(record(ROOT).id(), id);
    let read = RootRecord::parse_signed(&sign_record(&record(ROOT), WORDS, CREATED)).unwrap();
    assert_eq!(read.document(), &record(ROOT));
}

#[test]
fn a_replaced_root_is_shut_out_whatever_time_it_writes() {
    let mut directory = directory();
    let persona = persona_uuid(&public(WORDS));
    let stolen = sign_listing(&listing(ROOT), ROOT, FAR_LATER);
    assert_eq!(directory.take_persona(&stolen), Ok(Taken::Stored));

    let replacement = held(NEXT, LATER);
    let only_b = PersonaDocument::under(&replacement)
        .with_device(TAG_B, public(3))
        .unwrap();
    let text = sign_listing(&only_b, NEXT, LATER);
    assert_eq!(directory.take_persona(&text), Ok(Taken::Stored));
    assert_eq!(directory.author(&public(10)).err(), Some(Unlisted::Absent));
    let kept = sign_device(&device(&listing(ROOT), TAG_B));
    assert_eq!(directory.take_device(&kept), Ok(Taken::Kept));
    let listed = directory.author(&public(20)).unwrap();
    assert_eq!(listed.persona(), persona);
    assert_eq!((listed.master(), listed.root()), (&public(WORDS), &public(NEXT)));
    let dropped = sign_device(&device(&listing(ROOT), TAG_A));
    assert!(directory.take_device(&dropped).is_err());

    assert_eq!(directory.take_persona(&stolen), Err(PersonaError::RootReplaced));
    assert_eq!(directory.root(&persona), Some(&replacement));
}

#[test]
fn a_root_cannot_name_its_successor() {
    let forged = sign_object_as(&key(ROOT), record(NEXT).to_object());
    assert_eq!(SignedRoot::parse(&forged), Err(PersonaError::SignerNotController));
    let mut object = listing(NEXT).to_object();
    object.insert("rootRecord".into(), serde_json::from_str(&forged).unwrap());
    let url = record(NEXT).method_url();
    let text = sign_object_under_at(&url, &key(NEXT), object, Some(LATER));
    let mut directory = directory();
    assert_eq!(directory.take_persona(&text), Err(PersonaError::SignerNotController));
    assert!(directory.author(&public(10)).is_ok());
}

#[test]
fn a_persona_under_a_root_needs_its_record_and_takes_no_plain_document() {
    let mut object = listing(ROOT).to_object();
    object.remove("rootRecord");
    let url = record(ROOT).method_url();
    let bare = sign_object_under_at(&url, &key(ROOT), object, Some(CREATED));
    assert!(PersonaDocument::parse_signed(&bare).is_err());
    let mut object = listing(ROOT).to_object();
    object.insert("rootRecord".into(), json!("elsewhere"));
    let text = sign_object_under_at(&url, &key(ROOT), object, Some(CREATED));
    assert!(PersonaDocument::parse_signed(&text).is_err());
    let mut object = listing(ROOT).to_object();
    object.insert("rootRecord".into(), held(NEXT, LATER).object().clone().into());
    let text = sign_object_under_at(&url, &key(ROOT), object, Some(CREATED));
    assert!(PersonaDocument::parse_signed(&text).is_err());

    let plain = PersonaDocument::new(public(WORDS));
    let text = sign_object_as(&key(WORDS), plain.to_object());
    assert_eq!(
        directory().take_persona(&text),
        Err(PersonaError::UnderARoot)
    );
    let mut directory = Directory::new();
    assert_eq!(directory.take_persona(&text), Ok(Taken::Stored));
    let rooted = sign_listing(&listing(ROOT), ROOT, CREATED);
    assert_eq!(directory.take_persona(&rooted), Ok(Taken::Stored));
}

#[test]
fn a_record_that_repeats_the_root_changes_nothing_else() {
    let mut directory = directory();
    let again = sign_listing(&listing_at(ROOT, LATER), ROOT, LATER);
    assert_eq!(directory.take_persona(&again), Ok(Taken::Stored));
    assert!(directory.author(&public(10)).is_ok());
    let tie = sign_listing(&listing_at(NEXT, LATER), NEXT, FAR_LATER);
    assert_eq!(
        directory.take_persona(&tie),
        Err(PersonaError::SameTimeDifferentContent)
    );
    assert!(directory.forget(&persona_uuid(&public(WORDS))));
    assert_eq!(directory.root(&persona_uuid(&public(WORDS))), None);
}

#[test]
fn a_misshapen_record_is_refused() {
    assert_eq!(
        RootRecord::new(public(WORDS), public(WORDS)),
        Err(PersonaError::RootIsPersona)
    );
    let read = |object| RootRecord::parse_signed(&sign_object_as(&key(WORDS), object));
    let object = || record(ROOT).to_object();
    let id = record(ROOT).id();

    let extra = edited(object(), |object| {
        object.insert("alsoKnownAs".into(), json!([]));
    });
    assert!(matches!(read(extra), Err(PersonaError::UnknownMember(_))));
    let two = edited(object(), |object| {
        let methods = array(object, "verificationMethod");
        let again = methods[0].clone();
        methods.push(again);
    });
    assert_eq!(read(two), Err(PersonaError::NotOneRoot));
    let unnamed = edited(object(), |object| {
        object.remove("assertionMethod");
    });
    assert_eq!(read(unnamed), Err(PersonaError::NotOneRoot));
    let renamed = edited(object(), |object| {
        let text = serde_json::Value::Object(object.clone())
            .to_string()
            .replace(&id, "urn:uuid:509bf747-ace8-576b-abc9-2508e82582dd");
        *object = serde_json::from_str(&text).unwrap();
    });
    assert_eq!(read(renamed), Err(PersonaError::WrongId));
}

#[test]
fn a_plain_persona_is_untouched() {
    let mut directory = directory();
    let text = sign_persona(&persona_common::persona());
    assert_eq!(directory.take_persona(&text), Ok(Taken::Stored));
    let plain = directory.persona(&persona_uuid(&public(1))).unwrap();
    assert_eq!(plain.document().signing_key(), &public(1));
    let forged = sign_object_under_at(
        &record(ROOT).method_url(),
        &key(9),
        listing(ROOT).to_object(),
        Some(LATER),
    );
    assert!(directory.take_persona(&forged).is_err());
}
