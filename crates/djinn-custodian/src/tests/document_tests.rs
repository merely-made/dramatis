use std::fs;
use std::path::PathBuf;

use custody_wire::Operation;
use custody_wire::contract::{Answer, DeviceEntry, DeviceService, Outcome, Source};
use custody_wire::secret::Bytes;
use insigne::document::device::{DeviceDocument, Service};
use insigne::document::persona::PersonaDocument;
use insigne::document::{Role, is_utc_seconds};
use personae::carry::{DeviceId, LocalDeviceIdentity};
use personae::{DeviceDocumentKey, Ed25519Keypair, PersonaId, device_tag};
use serde_json::json;
use sporran::wallet_store::{device_document_path, persona_document_path};

use super::h2_tests::{WORK, answer, base, config, direct, vault, wallet};
use super::{Harness, code, djinn};
use crate::Refusal;
use crate::core::SessionId;
use crate::wallet::documents::{Published, publish_device, publish_persona, system_clock};

const DEVICE: Option<&str> = Some("this device");
const LEASE: &str = "mere.graphshell/carriage-lease-key/v1";

fn master() -> [u8; 32] {
    Ed25519Keypair::from_seed(WORK).public_key().to_bytes()
}

fn persona() -> PersonaId {
    PersonaId::for_master(&master())
}

fn grants(snapshot: bool) -> serde_json::Value {
    let labels = json!([{"exact": "mesh"}, {"exact": "lan"}]);
    let device = json!({"operation": "sign", "profile": "current", "consent": "none",
        "purpose": {"purpose": "device", "labels": labels}});
    let lease = json!({"operation": "sign", "profile": "current", "consent": "none",
        "purpose": {"purpose": "derived", "salts": [{"exact": LEASE}]}});
    let mut all = vec![device, lease];
    if snapshot {
        all.push(json!({"operation": "snapshot"}));
    }
    base(json!(all))
}

fn custodian(dir: &tempfile::TempDir) -> (Harness, SessionId) {
    let mut h = Harness::new(config(dir, "deny", grants(true)));
    let session = h.open(djinn());
    h.unlock(session);
    (h, session)
}

fn relock(h: &mut Harness, session: SessionId) {
    assert!(matches!(
        h.outcome(session, Operation::Lock {}),
        Outcome::Success { .. }
    ));
    h.unlock(session);
}

type Held = (Option<String>, Vec<String>, Option<String>);

fn held(outcome: Outcome) -> Held {
    let Answer::Documents {
        persona,
        devices,
        tag,
    } = answer(outcome)
    else {
        panic!("not the documents")
    };
    (persona, devices, tag)
}

fn documents(h: &mut Harness, session: SessionId, persona: Option<PersonaId>) -> Held {
    let persona = persona.map(|persona| persona.as_uuid().to_string());
    held(h.outcome(session, Operation::Documents { persona }))
}

fn entry(label: &str, author: bool, carrier: bool, services: &[(&str, &str, &str)]) -> DeviceEntry {
    DeviceEntry {
        label: label.into(),
        author,
        carrier,
        agree: false,
        services: services
            .iter()
            .map(|(carrier, kind, endpoint)| DeviceService {
                carrier: (*carrier).into(),
                kind: (*kind).into(),
                endpoint: (*endpoint).into(),
            })
            .collect(),
    }
}

fn publish_for(persona: PersonaId, entries: Vec<DeviceEntry>) -> Operation {
    Operation::PublishDeviceEntries {
        persona: persona.as_uuid().to_string(),
        device_label: DEVICE.map(Into::into),
        entries,
    }
}

fn published(h: &mut Harness, session: SessionId, entries: Vec<DeviceEntry>) -> DeviceDocument {
    let (text, devices, _) = held(h.outcome(session, publish_for(persona(), entries)));
    let listed = PersonaDocument::parse_signed(&text.unwrap()).unwrap();
    let [device] = devices.as_slice() else {
        panic!("one device document")
    };
    DeviceDocument::parse_signed(listed.document(), device)
        .unwrap()
        .into_document()
}

fn device_key(label: &[u8], author: bool) -> Operation {
    let persona = persona().as_uuid().to_string();
    let (device_label, label) = (DEVICE.map(Into::into), Bytes(label.to_vec()));
    match author {
        true => Operation::DeviceAuthorKey {
            persona,
            device_label,
            label,
        },
        false => Operation::DeviceCarrierKey {
            persona,
            device_label,
            label,
        },
    }
}

fn paths(dir: &tempfile::TempDir, tag: &str) -> [PathBuf; 2] {
    let root = wallet(dir);
    [
        persona_document_path(&root, persona()),
        device_document_path(&root, persona(), tag),
    ]
}

#[test]
fn unlock_leaves_both_documents_signed_and_a_second_unlock_writes_no_byte() {
    let dir = vault();
    let (mut h, session) = custodian(&dir);
    let (text, devices, tag) = documents(&mut h, session, None);
    let first = PersonaDocument::parse_signed(&text.unwrap()).unwrap();
    assert_eq!(first.document().controller(), &master());
    assert!(first.document().devices().is_empty() && devices.is_empty() && tag.is_none());
    let sign = Operation::SignDerived {
        source: Source::Persona,
        profile: None,
        salt: Bytes(LEASE.into()),
        message: Bytes(b"lease".to_vec()),
    };
    let Answer::Signature {
        public_key: lease, ..
    } = answer(h.outcome(session, sign))
    else {
        panic!()
    };
    let authority =
        personae::ssh_ca::SshCertAuthority::derive(&direct(dir.path(), "work")).unwrap();
    let authority = authority.public_key().key_data().ed25519().unwrap().0;
    assert_eq!(first.document().purpose_key("carriage-lease"), Some(&lease));
    assert_eq!(first.document().purpose_key("ssh-ca"), Some(&authority));
    let shared = first.document().purpose_key(notochord::permits::SHARED_DATA_KEY);
    assert!(shared.is_some_and(notochord::permits::can_own));
    assert_eq!(first.document().purpose_keys().len(), 3);

    answer(h.outcome(session, device_key(b"mesh", true)));
    relock(&mut h, session);
    let (text, devices, tag) = documents(&mut h, session, None);
    let second = PersonaDocument::parse_signed(&text.unwrap()).unwrap();
    assert_eq!(second.replaces(&first), Ok(true));
    let device = castellan::custody::wallet::load_local_device_identity(&wallet(&dir))
        .unwrap()
        .unwrap();
    let tag = tag.unwrap();
    assert_eq!(tag, device_tag(&device, persona()));
    let key = DeviceDocumentKey::new(&device, persona())
        .public_key()
        .to_bytes();
    assert_eq!(second.document().device_key(&tag), Some(&key));
    assert_eq!(
        second.document().purpose_keys(),
        first.document().purpose_keys()
    );
    let [own] = devices.as_slice() else {
        panic!("one device document")
    };
    let own = DeviceDocument::parse_signed(second.document(), own).unwrap();
    assert_eq!(own.document().tag(), tag);
    assert!(
        Role::ALL
            .iter()
            .all(|role| own.document().keys(*role).is_empty())
    );

    let stamps = || {
        paths(&dir, &tag).map(|path| {
            let modified = fs::metadata(&path).unwrap().modified().unwrap();
            (fs::read(&path).unwrap(), modified)
        })
    };
    let before = stamps();
    relock(&mut h, session);
    assert_eq!(stamps(), before);
}

#[test]
fn an_app_sets_the_entries_of_the_labels_its_grant_names() {
    let dir = vault();
    let (mut h, session) = custodian(&dir);
    let mesh = entry("mesh", true, true, &[("iroh", "IrohEndpoint", "node-id")]);
    let own = published(&mut h, session, vec![mesh]);
    let Answer::PublicKey { key: author, .. } = answer(h.outcome(session, device_key(b"mesh", true)))
    else {
        panic!()
    };
    let Answer::Seed {
        public_key: carrier,
        ..
    } = answer(h.outcome(session, device_key(b"mesh", false)))
    else {
        panic!()
    };
    assert_eq!(own.keys(Role::Author).get("mesh"), Some(&author));
    assert_eq!(own.keys(Role::Carrier).get("mesh"), Some(&carrier));
    let address = ("iroh".to_string(), "mesh".to_string());
    assert_eq!(
        own.services().get(&address),
        Some(&Service::new("IrohEndpoint", "node-id"))
    );

    let both = published(&mut h, session, vec![entry("lan", false, true, &[])]);
    assert_eq!(both.keys(Role::Author), own.keys(Role::Author));
    assert_eq!(both.services(), own.services());
    assert_eq!(both.keys(Role::Carrier).get("mesh"), Some(&carrier));
    assert!(both.keys(Role::Carrier).contains_key("lan"));

    let [_, path] = paths(&dir, both.tag());
    let before = fs::read(&path).unwrap();
    let refused = |h: &mut Harness, persona, entries| {
        code(&h.outcome(session, publish_for(persona, entries))).to_string()
    };
    let mixed = vec![
        entry("lan", true, false, &[]),
        entry("other", false, true, &[]),
    ];
    assert_eq!(refused(&mut h, persona(), mixed), "operation-or-scope");
    let twice = vec![
        entry("lan", true, false, &[]),
        entry("lan", false, true, &[]),
    ];
    assert_eq!(refused(&mut h, persona(), twice), "operation-or-scope");
    assert_eq!(refused(&mut h, persona(), Vec::new()), "operation-or-scope");
    let other = super::any_root().persona_id();
    let lan = vec![entry("lan", true, false, &[])];
    assert_eq!(refused(&mut h, other, lan), "persona-not-open");
    assert_eq!(fs::read(&path).unwrap(), before);

    let left = published(&mut h, session, vec![entry("mesh", false, false, &[])]);
    assert!(left.keys(Role::Author).is_empty() && left.services().is_empty());
    assert_eq!(
        left.keys(Role::Carrier),
        &[("lan".to_string(), both.keys(Role::Carrier)["lan"])].into()
    );
}

#[test]
fn an_entry_that_names_agree_lists_the_devices_own_x25519_key() {
    let dir = vault();
    let (mut h, session) = custodian(&dir);
    let with = |agree| DeviceEntry {
        agree,
        ..entry("mesh", false, true, &[])
    };
    let own = published(&mut h, session, vec![with(true)]);
    let release = Operation::DeviceAgreementKey {
        persona: persona().as_uuid().to_string(),
        device_label: DEVICE.map(Into::into),
        label: Bytes(b"mesh".to_vec()),
    };
    let Answer::Seed { public_key, seed } = answer(h.outcome(session, release)) else {
        panic!()
    };
    let secret = <[u8; 32]>::try_from(seed.expose()).unwrap();
    assert_eq!(
        personae::DeviceAgreement::from_secret(secret).public_key(),
        public_key
    );
    assert_eq!(own.keys(Role::Agree).get("mesh"), Some(&public_key));
    assert_ne!(
        own.keys(Role::Agree).get("mesh"),
        own.keys(Role::Carrier).get("mesh")
    );
    let left = published(&mut h, session, vec![with(false)]);
    assert!(left.keys(Role::Agree).is_empty());
    assert_eq!(left.keys(Role::Carrier), own.keys(Role::Carrier));
}

#[test]
fn both_documents_are_read_while_locked_and_need_the_snapshot_grant() {
    let dir = vault();
    let (mut h, session) = custodian(&dir);
    published(&mut h, session, vec![entry("mesh", true, false, &[])]);
    let (text, devices, tag) = documents(&mut h, session, None);
    assert!(text.is_some() && devices.len() == 1 && tag.is_some());
    assert!(matches!(
        h.outcome(session, Operation::Lock {}),
        Outcome::Success { .. }
    ));
    let locked = (text.clone(), devices.clone(), None);
    assert_eq!(documents(&mut h, session, None), locked);
    assert_eq!(documents(&mut h, session, Some(persona())), locked);
    drop(h);
    let mut h = Harness::new(config(&dir, "deny", grants(true)));
    let session = h.open(djinn());
    assert_eq!(documents(&mut h, session, None), locked);
    drop(h);
    let mut h = Harness::new(config(&dir, "deny", grants(false)));
    let session = h.open(djinn());
    let read = Operation::Documents { persona: None };
    assert_eq!(code(&h.outcome(session, read)), "operation-denied");
}

fn at(time: &'static str) -> impl Fn(Option<&str>) -> Option<String> {
    move |held| {
        held.is_none_or(|held| time > held)
            .then(|| time.to_string())
    }
}

#[test]
fn a_clock_behind_the_stored_document_signs_nothing_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key = Ed25519Keypair::from_seed([0x41; 32]);
    let master = key.public_key().to_bytes();
    let sign = |hash: &[u8; 64]| Ok::<_, Refusal>(key.sign(hash).to_bytes());
    let never = |_: &[u8; 64]| -> Result<[u8; 64], Refusal> { panic!("nothing is signed") };
    let (one, two) = ([("carriage-lease", [1; 32])], [("carriage-lease", [2; 32])]);

    let (first, made) =
        publish_persona(root, &master, &one, None, &at("2026-12-07T00:00:10Z"), sign).unwrap();
    assert_eq!(made, Published::Signed);
    let path = persona_document_path(root, PersonaId::for_master(&master));
    let before = fs::read(&path).unwrap();
    let (_, made) = publish_persona(
        root,
        &master,
        &one,
        None,
        &at("2026-12-07T00:00:05Z"),
        never,
    )
    .unwrap();
    assert_eq!(made, Published::Unchanged);
    let (stands, made) = publish_persona(
        root,
        &master,
        &two,
        None,
        &at("2026-12-07T00:00:05Z"),
        never,
    )
    .unwrap();
    assert_eq!((stands, made), (first, Published::ClockBehind));
    let (_, made) = publish_persona(
        root,
        &master,
        &two,
        None,
        &at("2026-12-07T00:00:10Z"),
        never,
    )
    .unwrap();
    assert_eq!(made, Published::ClockBehind, "the same second is not later");
    assert_eq!(fs::read(&path).unwrap(), before);
    let device = LocalDeviceIdentity::new(DeviceId::new(), [5; 32], String::new());
    let (tag, own) = (
        device_tag(&device, PersonaId::for_master(&master)),
        DeviceDocumentKey::new(&device, PersonaId::for_master(&master)),
    );
    let listing = Some((tag.as_str(), own.public_key().to_bytes()));
    let (listed, made) = publish_persona(
        root,
        &master,
        &two,
        listing,
        &at("2026-12-07T00:00:11Z"),
        sign,
    )
    .unwrap();
    assert_eq!(made, Published::Signed);
    let read = PersonaDocument::parse_signed(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        (read.created(), read.document()),
        ("2026-12-07T00:00:11Z", &listed)
    );

    let keep = |held: &DeviceDocument| Ok(held.clone());
    let (text, made) =
        publish_device(root, &listed, &tag, &own, keep, &at("2026-12-07T00:00:20Z")).unwrap();
    assert_eq!(made, Published::Signed);
    let change = |held: &DeviceDocument| {
        Ok(held
            .clone()
            .with_key(Role::Carrier, "mesh", [9; 32])
            .unwrap())
    };
    let refused = publish_device(
        root,
        &listed,
        &tag,
        &own,
        change,
        &at("2026-12-07T00:00:15Z"),
    );
    assert_eq!(refused.err(), Some(Refusal("clock-behind")));
    let (again, made) =
        publish_device(root, &listed, &tag, &own, keep, &at("2026-12-07T00:00:15Z")).unwrap();
    assert_eq!((again, made), (text, Published::Unchanged));
    fs::write(&path, "{}").unwrap();
    let (_, made) = publish_persona(
        root,
        &master,
        &two,
        listing,
        &at("2026-12-07T00:00:12Z"),
        sign,
    )
    .unwrap();
    assert_eq!(made, Published::Signed);
}

#[test]
fn the_system_clock_is_utc_whole_seconds_and_never_ties_or_runs_back() {
    let now = system_clock(None).unwrap();
    assert!(is_utc_seconds(&now));
    assert_eq!(system_clock(Some("9999-12-31T23:59:59Z")), None);
    let next = system_clock(Some(&now)).unwrap();
    assert!(
        next > now,
        "made within the same second, it waits that second out"
    );
}

#[test]
fn a_place_only_sees_its_own_keys_and_the_normal_document_does_not_gain_its_id() {
    let dir = vault();
    let mut rights = grants(true);
    let place = format!("place-{}", "ab".repeat(32));
    rights[3]["purpose"]["labels"] = json!([{"exact": "mesh"}, {"exact": place}]);
    let mut h = Harness::new(config(&dir, "deny", rights));
    let session = h.open(djinn());
    h.unlock(session);
    let normal = entry("mesh", true, true, &[]);
    published(&mut h, session, vec![normal.clone()]);
    let before = documents(&mut h, session, None);
    let here = entry(&place, true, true, &[]);
    let only = published(&mut h, session, vec![here.clone()]);
    for role in [Role::Author, Role::Carrier] {
        assert_eq!(only.keys(role).len(), 1);
        assert!(only.keys(role).contains_key(&place));
    }
    assert!(only.keys(Role::Agree).is_empty() && only.services().is_empty());
    assert_eq!(documents(&mut h, session, None), before);
    let combined = publish_for(persona(), vec![here, normal]);
    assert_eq!(code(&h.outcome(session, combined)), "operation-or-scope");
    assert_eq!(documents(&mut h, session, None), before);
}

#[test]
fn a_joined_wallet_cannot_open_or_transfer_shared_keys_without_a_current_listing() {
    use crate::wallet::{documents::take_persona, shared_keys::require_listed};
    let dir = vault();
    let (mut h, session) = custodian(&dir);
    let root = wallet(&dir);
    assert!(require_listed(&root, &master(), false).is_err());
    assert!(require_listed(&root, &master(), true).is_ok());
    published(&mut h, session, vec![entry("mesh", true, true, &[])]);
    assert!(require_listed(&root, &master(), false).is_ok());
    let without = PersonaDocument::new(master())
        .sign("2099-01-01T00:00:00Z", |hash| {
            Ok::<_, ()>(Ed25519Keypair::from_seed(WORK).sign(hash).to_bytes())
        })
        .unwrap();
    let text = serde_json::Value::Object(without).to_string();
    assert!(take_persona(&root, &text).unwrap().1);
    assert_eq!(require_listed(&root, &master(), false), Err(Refusal("device-not-listed")));
}
