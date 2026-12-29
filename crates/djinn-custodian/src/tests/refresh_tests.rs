use std::path::{Path, PathBuf};

use castellan::custody::wallet::load_local_device_identity;
use custody_wire::Operation;
use custody_wire::contract::{Answer, Outcome};
use custody_wire::secret::Bytes;
use insigne::document::persona::PersonaDocument;
use personae::{Ed25519Keypair, PersonaId};
use sporran::wallet_grant::{decode_remote_auth_refresh, encode_remote_auth_refresh};

use super::h2_tests::{WORK, answer, vault, wallet};
use super::pairing_tests::{
    changed, compared, confirm, custodian, epoch_key, files, held, install, message,
    second_machine, step,
};
use super::{Harness, code};
use crate::core::SessionId;
use crate::wallet::device_author;

fn knot_author(root: &Path, persona: PersonaId) -> [u8; 32] {
    let author = device_author(root, persona, None, b"knot").unwrap();
    author.public_key().to_bytes()
}

pub(super) fn enrol(
    first: &mut Harness,
    a: SessionId,
    dir: &tempfile::TempDir,
) -> (Harness, SessionId, String) {
    let (mut other, session) = custodian(dir);
    let shown = compared(first, a, &mut other, session);
    let bundle = message(confirm(first, a, &shown, true));
    confirm(&mut other, session, &shown, true);
    answer(step(&mut other, session, install(bundle, "studio")));
    let device = load_local_device_identity(&wallet(dir)).unwrap().unwrap();
    (other, session, device.device_id.as_uuid().to_string())
}

fn make(h: &mut Harness, session: SessionId, device: &str) -> Outcome {
    let device_id = device.into();
    h.outcome(session, Operation::MakeRefresh { device_id })
}

fn take(h: &mut Harness, session: SessionId, message: &[u8]) -> Outcome {
    let message = Bytes(message.to_vec());
    h.outcome(session, Operation::InstallRefresh { message })
}

fn refresh(outcome: Outcome) -> Vec<u8> {
    match answer(outcome) {
        Answer::Refresh { message } => message.0,
        other => panic!("not a refresh: {other:?}"),
    }
}

fn lists(text: &str, tag: &str) -> bool {
    let listed = PersonaDocument::parse_signed(text).unwrap().into_document();
    listed.device_key(tag).is_some()
}

#[test]
fn revoking_one_machine_unlists_it_and_the_other_takes_a_refresh_once() {
    let (first_dir, second_dir, third_dir) = (vault(), second_machine(), second_machine());
    let (mut first, a) = custodian(&first_dir);
    let master = Ed25519Keypair::from_seed(WORK).public_key().to_bytes();
    let persona = PersonaId::for_master(&master).as_uuid().to_string();
    let (mut second, b, stays) = enrol(&mut first, a, &second_dir);
    let (mut third, c, gone) = enrol(&mut first, a, &third_dir);
    let (_, _, second_tag) = held(&mut second, b, &persona);
    let (_, _, third_tag) = held(&mut third, c, &persona);
    let (before_revoke, _, first_tag) = held(&mut first, a, &persona);
    assert!(
        [&first_tag, &second_tag, &third_tag]
            .iter()
            .all(|tag| lists(&before_revoke, tag))
    );
    let root = wallet(&second_dir);
    let nothing = Vec::<PathBuf>::new();
    let persona_id = PersonaId::for_master(&master);
    let (first_author, second_author) = (
        knot_author(&wallet(&first_dir), persona_id),
        knot_author(&root, persona_id),
    );

    let unchanged = files(&root);
    let early = refresh(make(&mut first, a, &stays));
    assert_eq!(code(&take(&mut second, b, &early)), "refresh-not-newer");
    let theirs = refresh(make(&mut first, a, &gone));
    assert_eq!(
        code(&take(&mut second, b, &theirs)),
        "refresh-not-for-this-device"
    );
    assert_eq!(changed(&root, &unchanged), nothing);

    let old_key = epoch_key(&mut first, a, &persona);
    let revoke = Operation::RevokeDevice {
        device_id: gone.clone(),
    };
    let Answer::Value { value } = answer(first.outcome(a, revoke)) else {
        panic!("a revocation")
    };
    assert_eq!(value["persona_document"], "signed");
    let (after_revoke, _, _) = held(&mut first, a, &persona);
    assert!(lists(&after_revoke, &first_tag) && lists(&after_revoke, &second_tag));
    assert!(!lists(&after_revoke, &third_tag));
    let new_key = epoch_key(&mut first, a, &persona);
    assert_ne!(new_key, old_key);
    assert_eq!(epoch_key(&mut second, b, &persona), old_key);
    assert_eq!(code(&make(&mut first, a, &gone)), "device-revoked");

    let ours = refresh(make(&mut first, a, &stays));
    let mut altered = decode_remote_auth_refresh(&ours).unwrap();
    *altered.sealed.last_mut().unwrap() ^= 1;
    let altered = encode_remote_auth_refresh(&altered).unwrap();
    assert_eq!(
        code(&take(&mut second, b, &altered)),
        "refresh-not-for-this-device"
    );
    assert_eq!(
        code(&take(&mut second, b, &ours[..ours.len() - 1])),
        "refresh-invalid"
    );
    assert_eq!(changed(&root, &unchanged), nothing);
    let Answer::Refreshed {
        persona: named,
        rotation,
        stored,
        listed,
    } = answer(take(&mut second, b, &ours))
    else {
        panic!("an installed refresh")
    };
    assert_eq!((named.as_str(), rotation), (persona.as_str(), 1));
    assert_eq!((stored, listed), (true, Some(true)));
    assert_eq!(epoch_key(&mut second, b, &persona), new_key);
    assert_eq!(held(&mut second, b, &persona).0, after_revoke);

    let installed = files(&root);
    assert_eq!(code(&take(&mut second, b, &ours)), "refresh-not-newer");
    assert_eq!(code(&take(&mut second, b, &early)), "refresh-not-newer");
    assert_eq!(changed(&root, &installed), nothing);

    assert_eq!(knot_author(&root, persona_id), second_author);
    assert_eq!(knot_author(&wallet(&first_dir), persona_id), first_author);

    answer(second.outcome(b, Operation::Lock {}));
    assert_eq!(code(&take(&mut second, b, &ours)), "locked");
    answer(first.outcome(a, Operation::Lock {}));
    assert_eq!(code(&make(&mut first, a, &stays)), "locked");
    first.unlock(a);
    assert_eq!(held(&mut first, a, &persona).0, after_revoke);
}

fn epochs(root: &Path, persona: PersonaId) -> Vec<(uuid::Uuid, Vec<u8>)> {
    let bridge = castellan::custody::wallet::load_persona_epoch_bridge(root, persona);
    let kept = bridge.unwrap().unwrap().epochs.into_iter();
    let mut kept: Vec<_> = kept.map(|epoch| (epoch.epoch_id.0, epoch.epoch_secret)).collect();
    kept.sort();
    kept
}

#[test]
fn a_machine_that_joins_after_a_removal_opens_what_was_sealed_before_it() {
    use custody_wire::contract::PayloadOperation;
    let (first_dir, gone_dir, late_dir) = (vault(), second_machine(), second_machine());
    let (mut first, a) = custodian(&first_dir);
    let master = Ed25519Keypair::from_seed(WORK).public_key().to_bytes();
    let persona_id = PersonaId::for_master(&master);
    let persona = persona_id.as_uuid().to_string();
    let (_left, _, gone) = enrol(&mut first, a, &gone_dir);

    let (clear, scope) = (b"kept before the removal".to_vec(), b"test.scope".as_slice());
    let hash = eidetic::Hash::of(&clear);
    let seal = PayloadOperation::Seal { bytes: Bytes(clear.clone()) };
    let (sealed, marker) =
        crate::wallet::payload(&wallet(&first_dir), persona_id, &hash, scope, &seal).unwrap();
    let opens = |dir: &tempfile::TempDir| {
        let unseal = PayloadOperation::Unseal {
            bytes: Bytes(sealed.clone()),
            marker: marker.clone().unwrap(),
        };
        crate::wallet::payload(&wallet(dir), persona_id, &hash, scope, &unseal).map(|(bytes, _)| bytes)
    };

    let before = epochs(&wallet(&first_dir), persona_id);
    let old = epoch_key(&mut first, a, &persona);
    let context = "mere.knot.persona-vault.root.v1";
    let named = |unmarked| Operation::EpochKeys {
        persona: persona.clone(),
        device_label: None,
        keys: vec![custody_wire::EpochKeyRequest {
            context: context.into(), device_bound: false, public_only: false,
            generation: None, unmarked,
        }],
    };
    let Answer::EpochKeys { keys: original } = answer(first.outcome(a, named(None))) else {
        panic!("missing Knot key")
    };
    let sync = blake3::derive_key("mere.knot.personal-vault-sync.v1", original[0].key.expose());
    let edit = personae::seal_bytes(&sync, b"binding", b"before").unwrap();
    answer(first.outcome(a, Operation::RevokeDevice { device_id: gone }));
    let kept = epochs(&wallet(&first_dir), persona_id);
    assert_eq!((before.len(), kept.len()), (1, 2), "the removal turned the epoch");

    let (mut late, c, _) = enrol(&mut first, a, &late_dir);
    assert_eq!(epochs(&wallet(&late_dir), persona_id), kept, "every epoch the main machine keeps");
    assert_eq!(epoch_key(&mut late, c, &persona), epoch_key(&mut first, a, &persona));
    assert_ne!(epoch_key(&mut late, c, &persona), old);
    let request = |id| Operation::EpochKeys {
        persona: persona.clone(),
        device_label: None,
        keys: vec![custody_wire::EpochKeyRequest {
            context: "mere.test.epoch.v1".into(),
            device_bound: false,
            public_only: false,
            generation: Some(id),
            unmarked: None,
        }],
    };
    let earlier = before[0].0.into_bytes();
    let Answer::EpochKeys { keys } = answer(late.outcome(c, request(earlier))) else {
        panic!("missing earlier generation")
    };
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].generation, earlier);
    assert_eq!(keys[0].key.expose(), old);
    assert_eq!(code(&late.outcome(c, request([0; 16]))), "operation-or-scope");
    let item = |binding: &[u8]| dramatis::epoch::KeyMatch::Item {
        kind: dramatis::epoch::UnmarkedKind::KnotSync,
        binding: binding.into(),
        sealed: edit.as_slice().into(),
    };
    let Answer::EpochKeys { keys } = answer(late.outcome(c, named(Some(item(b"binding"))))) else {
        panic!("the late machine could not open an old unmarked edit")
    };
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].generation, earlier);
    assert_eq!(keys[0].key, original[0].key);
    assert_eq!(keys[0].request.unmarked, item(b"binding").receipt());
    assert_eq!(code(&late.outcome(c, named(Some(item(b"wrong"))))), "operation-or-scope");
    assert_eq!(opens(&late_dir).unwrap(), clear);
    assert_eq!(epochs(&wallet(&gone_dir), persona_id), before, "the removed machine has nothing new");
}
