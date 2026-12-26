use std::path::{Path, PathBuf};

use personae::{Ed25519Keypair, PersonaId};

use super::store_test_support::{fixture_epoch, fixture_persona, fixture_root, temp_data_root};
use super::*;

const SITE: &[u8] = b"personae/gemini-client-identity/v1/gemini://example.org";
const EPOCH: &[u8] = b"an epoch both machines hold";

fn key(byte: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_seed([byte; 32])
}

fn public(byte: u8) -> [u8; 32] {
    key(byte).public_key().to_bytes()
}

fn machine(tag: &str) -> PathBuf {
    let root = temp_data_root(&format!("shared-keys-{tag}"));
    ensure_wallet_state(&root, fixture_root(), "a machine").unwrap();
    let persona = fixture_persona();
    let mut wallet = load_persona_wallet(&root, persona).unwrap().unwrap();
    wallet.private_epoch_head = fixture_epoch();
    save_persona_wallet(&root, &wallet).unwrap();
    stage_persona_private_epoch(&root, persona, fixture_epoch(), EPOCH).unwrap();
    root
}

fn in_use(root: &Path) -> Option<[u8; 32]> {
    let held = shared_key(root, fixture_persona(), SITE).unwrap();
    held.map(|key| key.public_key().to_bytes())
}

fn copy(root: &Path) -> Vec<u8> {
    shared_key_view(root, fixture_persona(), SITE).unwrap().unwrap().copy
}

fn take(root: &Path, copy: &[u8]) -> SharedKeyTaken {
    take_shared_key(root, fixture_persona(), copy).unwrap()
}

#[test]
fn a_copy_gives_another_machine_the_same_key_and_shows_neither_key_nor_site() {
    let (first, second) = (machine("copy-a"), machine("copy-b"));
    keep_shared_key(&first, fixture_persona(), SITE, &key(1)).unwrap();
    let copy = copy(&first);
    for hidden in [&[1_u8; 32][..], &public(1)[..], b"example.org"] {
        assert!(!copy.windows(hidden.len()).any(|part| part == hidden));
    }
    assert_eq!(in_use(&second), None);
    assert_eq!(take(&second, &copy), SharedKeyTaken::Used);
    assert_eq!(in_use(&second), Some(public(1)));
    assert_eq!(take(&second, &copy), SharedKeyTaken::Nothing, "a copy seen twice changes nothing");
    let kept = keep_shared_key(&second, fixture_persona(), SITE, &key(2)).unwrap();
    assert_eq!(kept.public_key().to_bytes(), public(1), "a key already held stays");
}

#[test]
fn keys_made_apart_wait_for_a_choice_that_every_machine_then_follows() {
    let (first, second) = (machine("rival-a"), machine("rival-b"));
    let persona = fixture_persona();
    keep_shared_key(&first, persona, SITE, &key(1)).unwrap();
    keep_shared_key(&second, persona, SITE, &key(2)).unwrap();
    let (ours, theirs) = (copy(&first), copy(&second));
    assert_eq!(take(&first, &theirs), SharedKeyTaken::Rival);
    assert_eq!(take(&second, &ours), SharedKeyTaken::Rival);
    assert_eq!((in_use(&first), in_use(&second)), (Some(public(1)), Some(public(2))));
    let shown = shared_keys(&first, persona).unwrap();
    assert_eq!((shown.len(), &shown[0].rivals), (1, &vec![public(2)]));

    assert!(choose_shared_key(&first, persona, SITE, public(9)).is_err());
    choose_shared_key(&first, persona, SITE, public(2)).unwrap();
    assert_eq!(take(&second, &copy(&first)), SharedKeyTaken::Used);
    assert_eq!((in_use(&first), in_use(&second)), (Some(public(2)), Some(public(2))));
    assert!([&first, &second].iter().all(|root| shared_keys(root, persona).unwrap()[0].rivals.is_empty()));
    assert_eq!(take(&second, &ours), SharedKeyTaken::Nothing, "the key not chosen stays away");
}

#[test]
fn a_key_brought_in_replaces_the_one_in_use_everywhere() {
    let (first, second) = (machine("bring-a"), machine("bring-b"));
    let persona = fixture_persona();
    keep_shared_key(&first, persona, SITE, &key(1)).unwrap();
    take(&second, &copy(&first));
    bring_shared_key(&second, persona, SITE, &key(7)).unwrap();
    assert_eq!(take(&first, &copy(&second)), SharedKeyTaken::Used);
    assert_eq!(in_use(&first), Some(public(7)));
}

#[test]
fn a_copy_opens_only_with_its_epoch_its_persona_and_a_shared_salt() {
    let (first, second) = (machine("closed-a"), machine("closed-b"));
    let persona = fixture_persona();
    keep_shared_key(&first, persona, SITE, &key(1)).unwrap();
    let made = copy(&first);
    let mut altered = made.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(take_shared_key(&second, persona, &altered).is_err());
    assert!(take_shared_key(&second, PersonaId::new(), &made).is_err());

    let next = KeyEpochId(uuid::Uuid::from_u128(0x4444));
    stage_persona_private_epoch(&first, persona, next, b"made after the second machine left").unwrap();
    let mut wallet = load_persona_wallet(&first, persona).unwrap().unwrap();
    wallet.private_epoch_head = next;
    save_persona_wallet(&first, &wallet).unwrap();
    assert_eq!(in_use(&first), Some(public(1)), "an earlier epoch's key still opens");
    bring_shared_key(&first, persona, SITE, &key(5)).unwrap();
    let error = take_shared_key(&second, persona, &copy(&first)).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

    keep_shared_key(&first, persona, b"another/salt", &key(3)).unwrap();
    let other = shared_key_view(&first, persona, b"another/salt").unwrap().unwrap().copy;
    let third = machine("closed-c");
    stage_persona_private_epoch(&third, persona, next, b"made after the second machine left").unwrap();
    let error = take_shared_key(&third, persona, &other).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "only a shared kind of key travels");
}
