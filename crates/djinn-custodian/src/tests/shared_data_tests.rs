use custody_wire::Operation;
use custody_wire::contract::{Answer, DeviceEntry, Outcome, Source};
use custody_wire::secret::Bytes;
use insigne::document::directory::Directory;
use notochord::permits::{
    Access, Edit, ListedMachines, Permit, Place, Reach, Refused, Rules, SHARED_DATA_KEY,
    admit_edit, admit_reader,
};
use personae::{Ed25519Keypair, PersonaId};
use serde_json::json;

use super::h2_tests::{HOME, WORK, answer, base, config, vault};
use super::{Harness, code, djinn};
use crate::core::SessionId;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_798_200_000_000;

fn persona_of(seed: [u8; 32]) -> PersonaId {
    PersonaId::for_master(&Ed25519Keypair::from_seed(seed).public_key().to_bytes())
}

fn granted(dir: &tempfile::TempDir, grants: serde_json::Value) -> (Harness, SessionId) {
    let mut h = Harness::new(config(dir, "deny", base(grants)));
    let session = h.open(djinn());
    (h, session)
}

fn harness(dir: &tempfile::TempDir) -> (Harness, SessionId) {
    let device = json!({"operation": "sign", "profile": "current", "consent": "none",
        "purpose": {"purpose": "device", "labels": [{"exact": "mesh"}]}});
    granted(dir, json!([device]))
}

fn unlocked(dir: &tempfile::TempDir) -> (Harness, SessionId) {
    let (mut h, session) = harness(dir);
    h.unlock(session);
    (h, session)
}

fn ask(persona: PersonaId, label: &str, write: bool) -> Operation {
    Operation::SharedDataPermit {
        persona: persona.as_uuid().to_string(),
        device_label: Some("this device".into()),
        label: Bytes(label.into()),
        write,
    }
}

fn given(outcome: Outcome) -> Permit {
    let Answer::Permit { bytes } = answer(outcome) else {
        panic!("not a permission")
    };
    Permit::from_bytes(&bytes.0).unwrap()
}

fn publish(h: &mut Harness, session: SessionId) -> Directory {
    let entry = DeviceEntry {
        label: "mesh".into(),
        author: true,
        carrier: false,
        agree: false,
        services: Vec::new(),
    };
    let operation = Operation::PublishDeviceEntries {
        persona: persona_of(WORK).as_uuid().to_string(),
        device_label: Some("this device".into()),
        entries: vec![entry],
    };
    let Answer::Documents { persona, devices, .. } = answer(h.outcome(session, operation)) else {
        panic!("not the documents")
    };
    let mut directory = Directory::new();
    directory.take_persona(&persona.unwrap()).unwrap();
    directory.take_device(&devices[0]).unwrap();
    directory
}

fn author(h: &mut Harness, session: SessionId) -> [u8; 32] {
    let operation = Operation::DeviceAuthorKey {
        persona: persona_of(WORK).as_uuid().to_string(),
        device_label: Some("this device".into()),
        label: Bytes(b"mesh".to_vec()),
    };
    let Answer::PublicKey { key, .. } = answer(h.outcome(session, operation)) else {
        panic!("not a key")
    };
    key
}

#[test]
fn the_main_machine_gives_itself_all_of_the_data_its_document_lists() {
    let dir = vault();
    let (mut h, session) = unlocked(&dir);
    let directory = publish(&mut h, session);
    let persona = *persona_of(WORK).as_uuid();
    let machines = ListedMachines::new(&directory, persona);
    let own = author(&mut h, session);
    let write = given(h.outcome(session, ask(persona_of(WORK), "mesh", true)));
    let read = given(h.outcome(session, ask(persona_of(WORK), "mesh", false)));

    let listed = directory.persona(&persona).unwrap().document();
    assert_eq!(listed.purpose_key(SHARED_DATA_KEY), Some(&write.space()));
    assert_eq!(read.space(), write.space());
    assert_eq!((write.access(), read.access()), (Access::Write, Access::Read));
    assert_eq!((write.holder(), read.holder()), (own, own));
    let place = Place::new(&["turnstone", "sessions"]).unwrap();
    let edit = Edit { writer: own, place: &place, at_ms: NOW };
    assert_eq!(admit_edit(&edit, &write, &machines, Rules::OWN_MACHINES, NOW), Ok(()));
    assert!(admit_reader(own, &read, &machines, Rules::OWN_MACHINES, NOW).is_ok());
}

#[test]
fn it_passes_the_data_on_by_signing_as_itself() {
    let dir = vault();
    let (mut h, session) = unlocked(&dir);
    let directory = publish(&mut h, session);
    let machines = ListedMachines::new(&directory, *persona_of(WORK).as_uuid());
    let friend = Ed25519Keypair::from_seed([0x55; 32]).public_key().to_bytes();
    let reach = Reach {
        writer: None,
        place: Place::new(&["turnstone"]).unwrap(),
        from_ms: NOW,
        until_ms: Some(NOW + 30 * DAY),
    };
    let own = given(h.outcome(session, ask(persona_of(WORK), "mesh", false)));
    let narrower = own.narrow(&reach, friend).unwrap();
    let sign = Operation::DeviceAuthorSign {
        persona: persona_of(WORK).as_uuid().to_string(),
        device_label: Some("this device".into()),
        label: Bytes(b"mesh".to_vec()),
        message: Bytes(narrower.message().to_vec()),
    };
    let Answer::Signature { public_key, signature, .. } = answer(h.outcome(session, sign)) else {
        panic!("not a signature")
    };
    assert_eq!(&public_key, narrower.signer());
    let permit = narrower.signed(signature).unwrap();
    let read = |now| admit_reader(friend, &permit, &machines, Rules::AND_A_FRIEND, now).map(drop);
    assert_eq!(read(NOW + DAY), Ok(()));
    assert_eq!(read(NOW + 30 * DAY), Err(Refused::Ended));
}

#[test]
fn the_key_is_the_same_after_a_restart_and_differs_between_personas() {
    let dir = vault();
    let (mut h, session) = unlocked(&dir);
    let first = given(h.outcome(session, ask(persona_of(WORK), "mesh", true)));
    let (mut again, session) = unlocked(&dir);
    let second = given(again.outcome(session, ask(persona_of(WORK), "mesh", true)));
    assert_eq!(first, second);
    let owner = |seed| {
        crate::wallet::shared_data::owner(
            |salt| Ok(Ed25519Keypair::from_seed(*blake3::keyed_hash(&seed, salt).as_bytes())),
            |key| key.public_key().to_bytes(),
        )
        .unwrap()
        .public_key()
        .to_bytes()
    };
    assert_ne!(owner(WORK), owner(HOME));
    for seed in 0..64 {
        assert!(notochord::permits::can_own(&owner([seed; 32])));
    }
}

#[test]
fn nothing_else_can_use_the_key() {
    let any = json!([{"prefix": "dramatis/"}]);
    let signing = json!([
        {"operation": "sign", "profile": "any", "consent": "none",
            "purpose": {"purpose": "derived", "salts": any}},
        {"operation": "attest", "profile": "any", "consent": "none", "salts": any}
    ]);
    let releasing = json!([
        {"operation": "release", "profile": "any", "consent": "none", "salts": any}
    ]);
    let salt = Bytes(b"dramatis/shared-data/v1/\0".to_vec());
    let (source, profile) = (Source::Persona, None);
    let sign = Operation::SignDerived {
        source,
        profile: profile.clone(),
        salt: salt.clone(),
        message: Bytes(b"anything".to_vec()),
    };
    let attest = Operation::Attest {
        source,
        profile: profile.clone(),
        salt: salt.clone(),
    };
    let release = Operation::Derive {
        source,
        profile,
        salts: vec![salt],
    };
    for (grants, operation) in [(signing.clone(), sign), (signing, attest), (releasing, release)] {
        let dir = vault();
        let (mut h, session) = granted(&dir, grants);
        h.unlock(session);
        let refused = h.outcome(session, operation);
        assert_eq!(code(&refused), "shared-data-key-only-permits");
    }
}

#[test]
fn it_is_refused_locked_for_another_label_and_for_another_persona() {
    let dir = vault();
    let (mut h, session) = harness(&dir);
    let work = persona_of(WORK);
    assert_eq!(code(&h.outcome(session, ask(work, "mesh", true))), "locked");
    h.unlock(session);
    assert_eq!(code(&h.outcome(session, ask(work, "other", true))), "operation-or-scope");
    assert_eq!(code(&h.outcome(session, ask(persona_of(HOME), "mesh", true))), "persona-not-open");
}
