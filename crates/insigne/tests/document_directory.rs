#![cfg(feature = "document")]

mod persona_common;

use insigne::document::device::{DeviceDocument, Service};
use insigne::document::directory::{Directory, Taken, Unlisted};
use insigne::document::persona::PersonaDocument;
use insigne::document::{PersonaError, Role};
use insigne::persona_uuid;
use persona_common::{
    CREATED, TAG_A, TAG_B, device, device_signing_key, key, persona, public, sign_device,
    sign_object_as, sign_object_under_at, sign_persona, sign_persona_at,
};

const LATER: &str = "2026-12-05T00:00:00Z";
const EARLIER: &str = "2026-12-03T00:00:00Z";
const TAG_C: &str = "cccccccccccccccc";

fn first() -> uuid::Uuid {
    persona_uuid(&public(1))
}

fn directory() -> Directory {
    let mut directory = Directory::new();
    assert_eq!(
        directory.take_persona(&sign_persona(&persona())),
        Ok(Taken::Stored)
    );
    for tag in [TAG_A, TAG_B] {
        let text = sign_device(&device(&persona(), tag));
        assert_eq!(directory.take_device(&text), Ok(Taken::Stored));
    }
    directory
}

fn sign_device_at(document: &DeviceDocument, created: &str) -> String {
    let key = device_signing_key(document.tag());
    sign_object_under_at(
        &document.method_url(),
        &key,
        document.to_object(),
        Some(created),
    )
}

fn second(author: [u8; 32], carrier: [u8; 32]) -> (uuid::Uuid, String, String) {
    let listing = PersonaDocument::new(public(40))
        .with_device(TAG_C, public(41))
        .unwrap();
    let document = DeviceDocument::new(&listing, TAG_C)
        .and_then(|document| document.with_key(Role::Author, "mesh", author))
        .and_then(|document| document.with_key(Role::Carrier, "mesh", carrier))
        .unwrap();
    let device = sign_object_under_at(
        &document.method_url(),
        &key(41),
        document.to_object(),
        Some(CREATED),
    );
    (
        persona_uuid(&public(40)),
        sign_object_as(&key(40), listing.to_object()),
        device,
    )
}

#[test]
fn an_author_resolves_to_its_device_and_a_carrier_is_admitted() {
    let directory = directory();
    for (tag, seed) in [(TAG_A, 10), (TAG_B, 20)] {
        let listed = directory.author(&public(seed)).expect("the author");
        assert_eq!(listed.persona(), first());
        assert_eq!(listed.master(), &public(1));
        assert_eq!((listed.tag(), listed.label()), (tag, "mesh"));
        assert_eq!(listed.key(Role::Carrier), Some(&public(seed + 1)));
        assert_eq!(listed.key(Role::Agree), Some(&[seed + 2; 32]));
        let address = Service::new("IrohCarrier", format!("iroh:{tag}"));
        assert_eq!(
            listed.services().collect::<Vec<_>>(),
            vec![("iroh", &address)]
        );

        let admitted = directory.carrier(&public(seed + 1)).expect("the carrier");
        assert_eq!((admitted.persona(), admitted.tag()), (first(), tag));
        assert_eq!(admitted.key(Role::Author), Some(&public(seed)));
        let named = directory.author_of(&first(), &public(seed)).unwrap();
        assert_eq!(named.tag(), tag);
    }
    assert_eq!(directory.carrier(&public(99)).err(), Some(Unlisted::Absent));
    assert_eq!(directory.carrier(&public(10)).err(), Some(Unlisted::Absent));
    assert_eq!(directory.author(&public(11)).err(), Some(Unlisted::Absent));
    assert_eq!(
        directory.persona_text(&first()),
        Some(sign_persona(&persona()).as_str())
    );
    assert_eq!(directory.device_texts(&first()).count(), 2);
    assert_eq!(directory.personas().collect::<Vec<_>>(), vec![first()]);
}

#[test]
fn a_newer_persona_document_without_a_device_ends_its_answers() {
    let mut directory = directory();
    let only_a = PersonaDocument::new(public(1))
        .with_device(TAG_A, public(2))
        .unwrap();

    let earlier = sign_persona_at(&only_a, EARLIER);
    assert_eq!(directory.take_persona(&earlier), Ok(Taken::Kept));
    assert!(directory.author(&public(20)).is_ok());
    assert_eq!(
        directory.take_persona(&sign_persona(&only_a)),
        Err(PersonaError::SameTimeDifferentContent)
    );
    assert!(directory.carrier(&public(21)).is_ok());

    let later = sign_persona_at(&only_a, LATER);
    assert_eq!(directory.take_persona(&later), Ok(Taken::Stored));
    assert_eq!(directory.author(&public(20)).err(), Some(Unlisted::Absent));
    assert_eq!(directory.carrier(&public(21)).err(), Some(Unlisted::Absent));
    assert_eq!(directory.devices(&first()).count(), 1);
    assert_eq!(directory.author(&public(10)).unwrap().tag(), TAG_A);
    assert_eq!(directory.carrier(&public(11)).unwrap().tag(), TAG_A);
    let dropped = sign_device(&device(&persona(), TAG_B));
    assert!(matches!(
        directory.take_device(&dropped),
        Err(PersonaError::UnlistedSigner(_))
    ));
    assert_eq!(
        directory.take_persona(&sign_persona(&persona())),
        Ok(Taken::Kept)
    );
    assert_eq!(directory.author(&public(20)).err(), Some(Unlisted::Absent));
}

#[test]
fn a_device_listed_under_another_key_leaves_with_its_document() {
    let mut directory = directory();
    let rekeyed = PersonaDocument::new(public(1))
        .with_device(TAG_A, public(2))
        .and_then(|document| document.with_device(TAG_B, public(4)))
        .unwrap();
    let later = sign_persona_at(&rekeyed, LATER);
    assert_eq!(directory.take_persona(&later), Ok(Taken::Stored));
    assert_eq!(directory.author(&public(20)).err(), Some(Unlisted::Absent));
    assert!(directory.author(&public(10)).is_ok());
    let old = sign_device(&device(&persona(), TAG_B));
    assert!(directory.take_device(&old).is_err());
}

#[test]
fn a_device_document_needs_its_persona_document_and_the_later_one_stands() {
    let mut directory = Directory::new();
    let a = device(&persona(), TAG_A);
    assert_eq!(
        directory.take_device(&sign_device(&a)),
        Err(PersonaError::PersonaNotHeld(persona().id()))
    );
    directory.take_persona(&sign_persona(&persona())).unwrap();
    let forged = sign_object_under_at(&a.method_url(), &key(3), a.to_object(), Some(CREATED));
    assert!(directory.take_device(&forged).is_err());
    assert_eq!(directory.author(&public(10)).err(), Some(Unlisted::Absent));

    assert_eq!(directory.take_device(&sign_device(&a)), Ok(Taken::Stored));
    assert_eq!(directory.take_device(&sign_device(&a)), Ok(Taken::Kept));
    let carrier_only = DeviceDocument::new(&persona(), TAG_A)
        .and_then(|document| document.with_key(Role::Carrier, "mesh", public(11)))
        .unwrap();
    let earlier = sign_device_at(&carrier_only, EARLIER);
    assert_eq!(directory.take_device(&earlier), Ok(Taken::Kept));
    assert!(directory.author(&public(10)).is_ok());
    let later = sign_device_at(&carrier_only, LATER);
    assert_eq!(directory.take_device(&later), Ok(Taken::Stored));
    assert_eq!(directory.author(&public(10)).err(), Some(Unlisted::Absent));
    let admitted = directory.carrier(&public(11)).unwrap();
    assert_eq!(admitted.key(Role::Author), None);
    assert_eq!(admitted.services().count(), 0);
}

#[test]
fn a_key_two_personas_list_answers_nobody_by_key_alone() {
    let mut directory = directory();
    let (other, listing, claim) = second(public(10), public(11));
    directory.take_persona(&listing).unwrap();
    assert_eq!(directory.author(&public(10)).unwrap().persona(), first());
    assert_eq!(directory.take_device(&claim), Ok(Taken::Stored));

    assert_eq!(
        directory.author(&public(10)).err(),
        Some(Unlisted::Contested)
    );
    assert_eq!(
        directory.carrier(&public(11)).err(),
        Some(Unlisted::Contested)
    );
    assert_eq!(
        directory.author_of(&first(), &public(10)).unwrap().tag(),
        TAG_A
    );
    assert_eq!(
        directory.carrier_of(&first(), &public(11)).unwrap().tag(),
        TAG_A
    );
    let claimed = directory.author_of(&other, &public(10)).unwrap();
    assert_eq!((claimed.tag(), claimed.master()), (TAG_C, &public(40)));
    assert_eq!(
        directory.author_of(&other, &public(20)).err(),
        Some(Unlisted::Absent)
    );
    assert_eq!(directory.author(&public(20)).unwrap().tag(), TAG_B);

    assert!(directory.forget(&other));
    assert!(!directory.forget(&other));
    assert_eq!(directory.author(&public(10)).unwrap().tag(), TAG_A);
}

#[test]
fn a_key_two_devices_of_one_persona_list_answers_nobody() {
    let mut directory = directory();
    let both = device(&persona(), TAG_B)
        .with_key(Role::Author, "other", public(10))
        .unwrap();
    let later = sign_device_at(&both, LATER);
    assert_eq!(directory.take_device(&later), Ok(Taken::Stored));
    assert_eq!(
        directory.author(&public(10)).err(),
        Some(Unlisted::Contested)
    );
    assert_eq!(
        directory.author_of(&first(), &public(10)).err(),
        Some(Unlisted::Contested)
    );
    assert_eq!(directory.author(&public(20)).unwrap().tag(), TAG_B);
}
