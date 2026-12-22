use super::*;
use crate::custody::profile_wire::PlaintextProfile;
use crate::custody::roster::{create_profile, enroll_profile, enrollable};
use crate::custody::{PassphraseEncryptedStorage, SealedProfileStorage};

fn persona_master() -> Ed25519PublicKey {
    Ed25519Keypair::from_seed([0x61; 32]).public_key()
}

fn id(name: &str) -> ProfileId {
    ProfileId(name.into())
}

#[test]
fn every_kind_of_profile_round_trip_in_every_storage() {
    let dir = tempfile::tempdir().unwrap();
    let storages: Vec<Box<dyn IdentityStorage>> = vec![
        Box::new(InMemoryStorage::new()),
        Box::new(SealedProfileStorage::open_with_key(
            dir.path().join("sealed"),
            [0x11; 32],
        )),
        Box::new(PassphraseEncryptedStorage::open(dir.path().join("vault.json"), b"pw").unwrap()),
    ];
    for storage in &storages {
        storage
            .save_profile(&Profile::elsewhere(
                id("enrolled"),
                "Enrolled",
                persona_master(),
            ))
            .unwrap();
        storage
            .save_profile(&Profile::new(
                id("own"),
                "Own",
                Ed25519Keypair::from_seed([7; 32]),
            ))
            .unwrap();
        let enrolled = storage.load_profile(&id("enrolled")).unwrap();
        assert!(
            matches!(enrolled.master, ProfileMaster::Elsewhere(key) if key == persona_master())
        );
        assert!(matches!(
            enrolled.master.held(),
            Err(IdentityError::NoMaster)
        ));
        let own = storage.load_profile(&id("own")).unwrap();
        assert_eq!(own.master.held().unwrap().to_seed(), [7; 32]);
        assert_eq!(storage.list_profiles().unwrap().len(), 2);
        let mut under = own;
        under.id = id("under");
        under.master = ProfileMaster::Under {
            root: Ed25519Keypair::from_seed([8; 32]),
            persona: persona_master(),
        };
        storage.save_profile(&under).unwrap();
        let under = storage.load_profile(&id("under")).unwrap().master;
        assert_eq!(under.held().unwrap().to_seed(), [8; 32]);
        assert_eq!(under.persona_key(), persona_master());
        assert_ne!(under.public_key(), persona_master());
    }
}

#[test]
fn a_held_master_is_stored_exactly_as_before() {
    let old = format!(
        r#"{{"display_name":"Own","master_seed":{:?},"slots":[]}}"#,
        [7u8; 32]
    );
    let read: PlaintextProfile = serde_json::from_str(&old).unwrap();
    assert_eq!(
        (read.master_seed, read.persona_master),
        (Some([7; 32]), None)
    );
    let written: serde_json::Value = serde_json::to_value(&read).unwrap();
    let keys: Vec<&str> = written
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["display_name", "master_seed", "slots"]);
    assert_eq!(
        written,
        serde_json::from_str::<serde_json::Value>(&old).unwrap()
    );
    assert!(ProfileMaster::from_stored(None, None).is_err());
}

#[test]
fn an_open_profile_without_a_master_names_its_persona_and_derives_nothing() {
    let storage = InMemoryStorage::new();
    enroll_profile(&storage, &id("enrolled"), "Enrolled", persona_master()).unwrap();
    let vault = IdentityVault::open(storage, &id("enrolled")).unwrap();
    assert_eq!(vault.master_public_key(), persona_master());
    assert!(matches!(
        vault.derive_keypair(b"salt"),
        Err(IdentityError::NoMaster)
    ));
    assert!(matches!(
        vault.attest_derived_key(b"salt"),
        Err(IdentityError::NoMaster)
    ));
}

#[test]
fn enrolling_is_refused_wherever_it_would_shadow_a_persona() {
    let storage = InMemoryStorage::new();
    let own = create_profile(&storage, &id("own"), "Own")
        .unwrap()
        .master
        .public_key();
    assert!(matches!(
        enrollable(&storage, &id("enrolled"), persona_master()),
        Ok(None)
    ));
    assert_eq!(storage.list_profiles().unwrap().len(), 1);
    enroll_profile(&storage, &id("enrolled"), "Enrolled", persona_master()).unwrap();
    assert!(matches!(
        enrollable(&storage, &id("enrolled"), persona_master()),
        Ok(Some(_))
    ));
    enroll_profile(&storage, &id("enrolled"), "Renamed", persona_master()).unwrap();
    assert_eq!(
        storage.load_profile(&id("enrolled")).unwrap().display_name,
        "Enrolled"
    );
    let other = Ed25519Keypair::from_seed([0x62; 32]).public_key();
    for (profile, master) in [
        ("enrolled", other),
        ("own", other),
        ("again", persona_master()),
        ("mine", own),
        ("own", own),
    ] {
        assert!(
            enrollable(&storage, &id(profile), master).is_err(),
            "{profile}"
        );
        assert!(
            enroll_profile(&storage, &id(profile), "x", master).is_err(),
            "{profile}"
        );
    }
    assert_eq!(storage.list_profiles().unwrap().len(), 2);
    assert!(matches!(
        storage.load_profile(&id("own")).unwrap().master,
        ProfileMaster::Held(_)
    ));
}
