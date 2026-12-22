use std::fs;

use castellan::custody::bootstrap::{self, Unlock};
use castellan::custody::phrase::{ShownPhrase, seat_new_root};
use castellan::custody::roster::enroll_profile;
use castellan::custody::{
    IdentityStorage, InMemoryStorage, Profile, ProfileMaster, UnlockMethod,
    UnlockMethods,
};
use custody_wire::Operation;
use custody_wire::contract::Outcome;
use custody_wire::secret::Bytes;
use insigne::document::directory::{Directory, Taken};
use insigne::document::persona::PersonaDocument;
use insigne::document::root::RootRecord;
use personae::recovery_phrase::RecoveryPhrase;
use personae::{IdentityError, IdentityProvider, PersonaId, ProfileId, ProfileSummary};
use serde_json::json;
use sporran::wallet_store::{persona_document_path, root_record_path};

use super::h2_tests::{base, config, direct, wallet};
use super::pairing_tests::{open, step};
use super::{Harness, PASSPHRASE, code, djinn};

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
    assert_eq!(code(&step(&mut h, session, open())), "persona-under-root");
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
fn words_are_given_only_when_some_are_typed_back() {
    let shown = ShownPhrase::make().unwrap();
    let words: Vec<_> = shown.words().collect();
    let asked = shown.asked();
    assert!(asked.windows(2).all(|pair| pair[0] < pair[1]) && asked[2] <= 12);
    let shown = shown.confirm(["wrong", "wrong", "wrong"]).err().expect("refused");
    let typed = asked.map(|place| format!(" {} ", words[place - 1].to_uppercase()));
    let phrase = shown.confirm([&typed[0], &typed[1], &typed[2]]).ok().expect("confirmed");
    assert_eq!(phrase.words().collect::<Vec<_>>(), words);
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
    let record = RootRecord::parse_signed(&record).unwrap();
    assert_eq!(record.document().root(), &root);
    let document = PersonaDocument::parse_signed_under(&document, record.document()).unwrap();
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
    assert_eq!(peer.take_root(&old.0), Ok(Taken::Stored));
    assert_eq!(peer.take_persona(&old.1), Ok(Taken::Stored));
    assert_eq!(peer.take_root(&now.0), Ok(Taken::Stored));
    assert_eq!(peer.take_persona(&now.1), Ok(Taken::Stored));
    assert!(peer.take_persona(&old.1).is_err());
    assert_eq!(peer.take_root(&old.0), Ok(Taken::Kept));
    assert_eq!(peer.personas().collect::<Vec<_>>(), vec![*persona().as_uuid()]);

    fs::write(root_record_path(&wallet(&lost), persona()), &now.0).unwrap();
    fs::remove_file(persona_document_path(&wallet(&lost), persona())).unwrap();
    unlocked(&lost);
    assert!(!persona_document_path(&wallet(&lost), persona()).exists());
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
