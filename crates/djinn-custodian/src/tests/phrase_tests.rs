use std::fs;

use castellan::custody::bootstrap::{self, Unlock};
use castellan::custody::phrase::seat_new_root;
use castellan::custody::roster::enroll_profile;
use castellan::custody::{
    IdentityStorage, InMemoryStorage, Profile, ProfileMaster, UnlockMethod,
    UnlockMethods,
};
use custody_wire::Operation;
use custody_wire::contract::{Answer, Outcome};
use custody_wire::secret::{Bytes, Secret};
use insigne::document::directory::{Directory, Taken};
use insigne::document::persona::PersonaDocument;
use insigne::document::PersonaError;
use insigne::document::root::SignedRoot;
use personae::recovery_phrase::RecoveryPhrase;
use personae::{IdentityError, IdentityProvider, PersonaId, ProfileId, ProfileSummary};
use serde_json::json;
use sporran::wallet_store::{persona_document_path, root_record_path};

use super::h2_tests::{answer, base, config, direct, vault, wallet};
use super::pairing_tests::{
    compared, confirm, custodian, epoch_key, held, install, message, open, second_machine, step,
};
use crate::Refusal;
use crate::wallet::documents::take_persona;
use super::{Harness, PASSPHRASE, code, djinn};
use crate::core::SessionId;

const WORDS: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
const EARLY: &str = "2026-12-20T00:00:00Z";
const LATE: &str = "2026-12-21T00:00:00Z";

fn words() -> RecoveryPhrase {
    RecoveryPhrase::parse(WORDS).unwrap()
}

fn persona() -> PersonaId {
    PersonaId::for_master(&words().keypair().public_key().to_bytes())
}

fn work() -> ProfileId {
    ProfileId("work".into())
}

fn machine() -> (tempfile::TempDir, Box<dyn IdentityStorage>) {
    let dir = tempfile::tempdir().unwrap();
    let unlock = Unlock::passphrase(PASSPHRASE);
    let opened = bootstrap::open_storage(&dir.path().join("vault"), unlock).unwrap();
    fs::create_dir(dir.path().join("data")).unwrap();
    castellan::custody::os_kek::install_memory_os_kek(&wallet(&dir));
    (dir, opened.storage)
}

fn seat(dir: &tempfile::TempDir, storage: &dyn IdentityStorage, created: &str) {
    seat_new_root(storage, &wallet(dir), &work(), "Work", &words(), created).unwrap();
}

fn unlocked(dir: &tempfile::TempDir) {
    let grants = base(json!([
        {"operation": "wallet", "consent": "none"},
        {"operation": "manage", "consent": "none"},
        {"operation": "sign", "profile": "current", "consent": "none",
            "purpose": {"purpose": "device", "labels": [{"exact": "mesh"}]}}
    ]));
    let mut h = Harness::new(config(dir, "deny", grants));
    let session = h.open(djinn());
    h.unlock(session);
    let key = Operation::DeviceCarrierKey {
        persona: persona().as_uuid().to_string(),
        device_label: Some("this machine".into()),
        label: Bytes(b"mesh".to_vec()),
    };
    assert!(matches!(h.outcome(session, key), Outcome::Success { .. }));
    assert!(matches!(
        h.outcome(session, Operation::Lock {}),
        Outcome::Success { .. }
    ));
    h.unlock(session);
    assert!(matches!(
        h.outcome(session, Operation::Lock {}),
        Outcome::Success { .. }
    ));
}

fn texts(dir: &tempfile::TempDir) -> (String, String) {
    let root = wallet(dir);
    (
        fs::read_to_string(root_record_path(&root, persona())).unwrap(),
        fs::read_to_string(persona_document_path(&root, persona())).unwrap(),
    )
}

#[test]
fn a_persona_made_with_words_is_named_by_them_and_signed_by_its_root() {
    let (dir, storage) = machine();
    seat(&dir, &*storage, EARLY);
    unlocked(&dir);
    let named = words().keypair();
    let vault = direct(dir.path(), "work");
    let root = vault.master_public_key().to_bytes();
    assert_ne!(root, named.public_key().to_bytes());
    assert_eq!(vault.public_profile().persona_public_key, named.public_key());

    let (record, document) = texts(&dir);
    let record = SignedRoot::parse(&record).unwrap();
    assert_eq!(record.record().root(), &root);
    let document = PersonaDocument::parse_signed(&document).unwrap();
    assert_eq!(document.document().root(), Some(&record));
    assert_eq!(document.document().signing_key(), &root);
    assert_eq!(document.document().devices().len(), 1);

    let mut files = vec![dir.path().to_path_buf()];
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(fs::read_dir(path).unwrap().map(|entry| entry.unwrap().path()));
        } else {
            let bytes = fs::read(&path).unwrap();
            let seed = named.to_seed();
            assert!(!bytes.windows(32).any(|part| part == seed), "{}", path.display());
            assert!(!bytes.windows(12).any(|part| part == b"legal winner"));
        }
    }
}

#[test]
fn words_bring_the_persona_back_and_shut_the_old_machine_out() {
    let (lost, lost_storage) = machine();
    seat(&lost, &*lost_storage, EARLY);
    unlocked(&lost);
    let (new, storage) = machine();
    seat(&new, &*storage, LATE);
    unlocked(&new);

    let (old, now) = (texts(&lost), texts(&new));
    let mut peer = Directory::new();
    assert_eq!(peer.take_persona(&old.1), Ok(Taken::Stored));
    assert_eq!(peer.take_persona(&now.1), Ok(Taken::Stored));
    assert_eq!(peer.take_persona(&old.1), Err(PersonaError::RootReplaced));
    assert_eq!(peer.personas().collect::<Vec<_>>(), vec![*persona().as_uuid()]);

    let named = words().keypair().public_key().to_bytes();
    assert_eq!(take_persona(&wallet(&lost), &now.1), Ok((named, true)));
    assert_eq!(texts(&lost), now);
    unlocked(&lost);
    assert_eq!(texts(&lost), now);
    assert_eq!(take_persona(&wallet(&new), &old.1), Err(Refusal("root-replaced")));
    assert_eq!(texts(&new), now);
}

fn seat_through(h: &mut Harness, session: SessionId, profile: &str) -> Outcome {
    let operation = Operation::SeatPersona {
        profile: profile.into(),
        display_name: "Words".into(),
        words: Secret::copy_from(WORDS.as_bytes()),
    };
    h.outcome(session, operation)
}

#[test]
fn the_custodian_makes_a_persona_from_words_and_opens_it() {
    let dir = vault();
    let (mut h, session) = custodian(&dir);
    let named = words().keypair().public_key().to_bytes();
    let bad = Operation::SeatPersona {
        profile: "words".into(),
        display_name: "Words".into(),
        words: Secret::copy_from(b"legal winner"),
    };
    assert_eq!(code(&h.outcome(session, bad)), "words-refused");
    assert_eq!(code(&seat_through(&mut h, session, "work")), "profile-refused");
    assert_eq!(h.core.status().profile.as_deref(), Some("work"));
    assert_eq!(h.core.status().persona_public_key, None);
    assert_eq!(
        answer(seat_through(&mut h, session, "words")),
        Answer::PublicKey { key: named, persona: None }
    );
    let status = h.core.status();
    assert_eq!(status.profile.as_deref(), Some("words"));
    assert_eq!(status.persona_public_key, Some(named));
    let root = status.master_public_key.unwrap();
    assert_ne!(root, named);
    let (text, _, tag) = held(&mut h, session, &persona().as_uuid().to_string());
    let document = PersonaDocument::parse_signed(&text).unwrap().into_document();
    assert_eq!((document.controller(), document.signing_key()), (&named, &root));
    assert!(document.device_key(&tag).is_some());
    assert_eq!(code(&seat_through(&mut h, session, "again")), "profile-refused");
}

#[test]
fn a_persona_from_words_pairs_a_machine_until_the_words_are_used_again() {
    let (first_dir, second_dir) = (vault(), second_machine());
    let (mut first, a) = custodian(&first_dir);
    let (mut second, b) = custodian(&second_dir);
    let named = words().keypair().public_key().to_bytes();
    assert!(matches!(seat_through(&mut first, a, "words"), Outcome::Success { .. }));
    let old_root = first.core.status().master_public_key.unwrap();

    let shown = compared(&mut first, a, &mut second, b);
    let bundle = message(confirm(&mut first, a, &shown, true));
    assert!(matches!(confirm(&mut second, b, &shown, true), Outcome::Success { .. }));
    let installed = step(&mut second, b, install(bundle, "studio"));
    assert!(matches!(installed, Outcome::Success { .. }), "{installed:?}");

    let id = persona().as_uuid().to_string();
    let (text, _, _) = held(&mut second, b, &id);
    assert_eq!(text, held(&mut first, a, &id).0);
    assert_eq!(epoch_key(&mut second, b, &id), epoch_key(&mut first, a, &id));
    let roots = || -> Vec<[u8; 32]> {
        let roots = sporran::wallet_grant::wallet_trusted_roots(&wallet(&second_dir), [9; 32]);
        roots.unwrap().iter().map(|root| root.issuer).collect()
    };
    assert!(roots().contains(&old_root) && !roots().contains(&named));

    let (third, storage) = machine();
    let document = PersonaDocument::parse_signed(&text).unwrap();
    let made = document.document().root().unwrap().created().to_string();
    let later = crate::wallet::documents::system_clock(Some(&made)).unwrap();
    seat(&third, &*storage, &later);
    unlocked(&third);
    let restored = texts(&third).1;
    let take = Operation::TakePersonaDocument { document: restored };
    assert_eq!(
        answer(second.outcome(b, take)),
        Answer::DocumentTaken { stored: true, listed: Some(false) }
    );
    assert!(!roots().contains(&old_root));
}

#[test]
fn a_machine_enrolled_for_the_persona_can_take_its_root() {
    let (dir, storage) = machine();
    let named = words().keypair().public_key();
    enroll_profile(&*storage, &work(), "Enrolled", named).unwrap();
    seat(&dir, &*storage, EARLY);
    let held = storage.load_profile(&work()).unwrap();
    assert_eq!(held.display_name, "Enrolled");
    assert!(matches!(held.master, ProfileMaster::Under { persona, .. } if persona == named));
    unlocked(&dir);
}

#[test]
fn a_persona_already_held_or_a_clock_behind_changes_nothing() {
    let (dir, storage) = machine();
    seat(&dir, &*storage, LATE);
    let path = root_record_path(&wallet(&dir), persona());
    let before = fs::read(&path).unwrap();
    let again = |id: &str| {
        seat_new_root(&*storage, &wallet(&dir), &ProfileId(id.into()), "Again", &words(), LATE)
    };
    assert!(again("work").is_err());
    assert!(again("other").is_err());
    storage.delete_profile(&work()).unwrap();
    let early = seat_new_root(&*storage, &wallet(&dir), &work(), "Work", &words(), EARLY);
    assert!(early.is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(storage.list_profiles().unwrap().is_empty());
}

struct FullDisk(InMemoryStorage);

impl IdentityStorage for FullDisk {
    fn load_profile(&self, id: &ProfileId) -> Result<Profile, IdentityError> {
        self.0.load_profile(id)
    }
    fn save_profile(&self, _: &Profile) -> Result<(), IdentityError> {
        Err(IdentityError::Backend("full disk".into()))
    }
    fn delete_profile(&self, id: &ProfileId) -> Result<(), IdentityError> {
        self.0.delete_profile(id)
    }
    fn list_profiles(&self) -> Result<Vec<ProfileSummary>, IdentityError> {
        self.0.list_profiles()
    }
    fn unlock_methods(&self) -> UnlockMethods {
        self.0.unlock_methods()
    }
    fn lock(&self) {}
    fn is_locked(&self) -> bool {
        false
    }
    fn unlock(&self, _: UnlockMethod<'_>) -> Result<(), IdentityError> {
        Ok(())
    }
}

#[test]
fn a_profile_that_cannot_be_saved_leaves_the_root_record_as_it_was() {
    let (dir, storage) = machine();
    let path = root_record_path(&wallet(&dir), persona());
    let full = FullDisk(InMemoryStorage::new());
    let try_seat = || seat_new_root(&full, &wallet(&dir), &work(), "Work", &words(), LATE);
    assert!(try_seat().is_err());
    assert!(!path.exists());
    seat(&dir, &*storage, EARLY);
    let before = fs::read(&path).unwrap();
    assert!(try_seat().is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
}
