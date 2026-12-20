mod residue;

use castellan::custody::sealed_profile_storage::PASSPHRASE_ROOT_FILE;
use castellan::custody::{
    IdentitySlot, IdentityStorage, IdentityVault, PassphraseEncryptedStorage, Profile,
    SealedProfileStorage, SecretBytes, UnlockMethod,
};
use personae::{
    CredentialLineage, Ed25519Keypair, ProfileId, ProtocolKey, SealedRecordStorage, UnlockTier,
};
use zeroize::Zeroizing;

use residue::*;

fn canary_profile(seed: [u8; 32], payload: &[u8]) -> Profile {
    let mut profile = Profile::new(
        ProfileId("work".into()),
        "Work",
        Ed25519Keypair::from_seed(seed),
    );
    profile.slots.insert(
        ProtocolKey::new("canary", None),
        IdentitySlot::Direct {
            kind: "canary".into(),
            payload: SecretBytes::new(payload.to_vec()),
            lineage: CredentialLineage::LocallyDerived,
            unlock_tier: UnlockTier::Session,
        },
    );
    profile
}

const STORAGE_PHASES: [&str; 6] = ["setup", "save", "open", "switch", "list", "drop"];

fn storage_round_trip<S: IdentityStorage>(storage: S, seed: [u8; 32], payload: &[u8]) {
    let profile = canary_profile(seed, payload);
    phase(1);
    storage.save_profile(&profile).unwrap();
    drop(profile);
    phase(2);
    let mut vault = IdentityVault::open(storage, &ProfileId("work".into())).unwrap();
    assert_eq!(vault.current_profile().unwrap().master.held().unwrap().to_seed(), seed);
    phase(3);
    vault.switch_profile(&ProfileId("work".into())).unwrap();
    label_allocation(
        vault.public_profile().slots.as_ptr() as usize,
        vault.public_profile().slots.capacity()
            * std::mem::size_of::<castellan::custody::vault::RetainedSlotSummary>(),
        "public slot summaries after switch",
    );
    phase(4);
    let listed = vault.storage().list_profiles().unwrap();
    assert_eq!(listed.len(), 1);
    phase(5);
    drop(listed);
    drop(vault);
}

fn main() {
    let mut report = Report { failures: 0 };
    let seed: [u8; 32] = canary_bytes(0);
    let payload: [u8; 48] = canary_bytes(32);

    positive_control(&seed);

    plant(1, "slot payload", &payload, true);

    let dir = tempfile::tempdir().unwrap();
    let sealed = SealedProfileStorage::open_with_key(dir.path().join("sealed"), [0x51; 32]);
    arm();
    storage_round_trip(sealed, seed, &payload);
    let (hits, overflow) = disarm();
    report.check("sealed profile storage", &STORAGE_PHASES, &hits, overflow);

    let path = dir.path().join("vault.json");
    let pass = PassphraseEncryptedStorage::open(&path, b"canary").unwrap();
    arm();
    storage_round_trip(pass, seed, &payload);
    phase(6);
    drop(PassphraseEncryptedStorage::open(&path, b"canary").unwrap());
    let (hits, overflow) = disarm();
    let phases = [&STORAGE_PHASES[..], &["reopen"]].concat();
    report.check("passphrase storage", &phases, &hits, overflow);

    sealed_lock(&mut report, dir.path(), seed, &payload);
    passphrase_lock(&mut report, dir.path(), seed, &payload);
    authoritative_lock(&mut report, dir.path());

    #[cfg(windows)]
    {
        let path = dir.path().join("auto-unlock-root.json");
        let root = Zeroizing::new(
            castellan::custody::load_or_create_auto_unlock_root(&path)
                .unwrap()
                .unwrap(),
        );
        plant(2, "DPAPI root", root.as_ref(), false);
        arm();
        phase(1);
        let again = Zeroizing::new(
            castellan::custody::load_existing_auto_unlock_root(&path)
                .unwrap()
                .unwrap(),
        );
        assert_eq!(*again, *root);
        drop(again);
        let (hits, overflow) = disarm();
        report.check("DPAPI root", &["setup", "load"], &hits, overflow);
        forget_canary(2);
    }
    #[cfg(feature = "ssh-ca")]
    certificate_minting(&mut report, &seed, &payload);

    clear_canaries();
    if report.failures > 0 {
        println!(
            "no-residue: FAILED ({} scenario(s) left key residue)",
            report.failures
        );
        std::process::exit(1);
    }
    println!("no-residue: ok");
}

fn sealed_lock(report: &mut Report, root: &std::path::Path, seed: [u8; 32], payload: &[u8]) {
    let dir = root.join("sealed-lock");
    std::fs::create_dir_all(&dir).unwrap();
    let key: [u8; 32] = canary_bytes(96);
    castellan::custody::save_passphrase_root(dir.join(PASSPHRASE_ROOT_FILE), &key, b"lock")
        .unwrap();
    plant(2, "sealed root key", &key, false);
    let profile = canary_profile(seed, payload);
    arm();
    phase(1);
    let storage = SealedProfileStorage::open_with_key(&dir, key);
    storage.save_profile(&profile).unwrap();
    phase(2);
    let mut vault = IdentityVault::open(storage, &ProfileId("work".into())).unwrap();
    phase(3);
    vault.lock().unwrap();
    let (hits, overflow) = disarm();
    drop(profile);
    report.check(
        "sealed vault locked",
        &["setup", "save", "open", "lock"],
        &hits,
        overflow,
    );
    vault.unlock(UnlockMethod::Passphrase(b"lock")).unwrap();
    assert_eq!(vault.current_profile().unwrap().master.held().unwrap().to_seed(), seed);
    drop(vault);
    forget_canary(2);
}

fn passphrase_lock(report: &mut Report, root: &std::path::Path, seed: [u8; 32], payload: &[u8]) {
    let path = root.join("lock-vault.json");
    PassphraseEncryptedStorage::open(&path, b"lock")
        .unwrap()
        .save_profile(&canary_profile(seed, payload))
        .unwrap();
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let salt: Vec<u8> = file["salt"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_u64().unwrap() as u8)
        .collect();
    let argon = argon2::Argon2::default();
    let mut blocks = vec![argon2::Block::default(); argon.params().block_count()];
    let mut kek = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into_with_memory(b"lock", &salt, kek.as_mut(), &mut blocks[..])
        .unwrap();
    let last: Vec<u8> = blocks.last().unwrap().as_ref()[..8]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    drop(blocks);
    plant(2, "passphrase KEK", kek.as_ref(), false);
    plant(3, "argon2 final block", &last, false);
    arm();
    phase(1);
    let storage = PassphraseEncryptedStorage::open(&path, b"lock").unwrap();
    phase(2);
    let mut vault = IdentityVault::open(storage, &ProfileId("work".into())).unwrap();
    phase(7);
    vault
        .remove_slot(&ProtocolKey::new("absent", None))
        .unwrap();
    vault
        .add_slot(
            ProtocolKey::new("second", None),
            IdentitySlot::Direct {
                kind: "second".into(),
                payload: SecretBytes::new(vec![7; 8]),
                lineage: CredentialLineage::LocallyDerived,
                unlock_tier: UnlockTier::Session,
            },
        )
        .unwrap();
    phase(3);
    vault.lock().unwrap();
    phase(4);
    vault
        .storage()
        .unlock(UnlockMethod::Passphrase(b"lock"))
        .unwrap();
    phase(6);
    vault.unlock(UnlockMethod::Passphrase(b"lock")).unwrap();
    label_allocation(
        vault.public_profile().slots.as_ptr() as usize,
        vault.public_profile().slots.capacity()
            * std::mem::size_of::<castellan::custody::vault::RetainedSlotSummary>(),
        "public slot summaries after unlock",
    );
    phase(5);
    vault.lock().unwrap();
    let kept_snapshot = vault.public_profile().clone();
    let temporary_snapshot = kept_snapshot.clone();
    label_allocation(
        kept_snapshot.slots.as_ptr() as usize,
        kept_snapshot.slots.capacity()
            * std::mem::size_of::<castellan::custody::vault::RetainedSlotSummary>(),
        "cloned locked public slot summaries",
    );
    drop(temporary_snapshot);
    let (hits, overflow) = disarm();
    drop(kept_snapshot);
    report.check(
        "passphrase vault locked",
        &[
            "setup",
            "open storage",
            "open vault",
            "lock",
            "storage unlock",
            "relock",
            "vault unlock",
            "save",
        ],
        &hits,
        overflow,
    );
    drop(vault);
    forget_canary(2);
    forget_canary(3);
}

fn authoritative_lock(report: &mut Report, root: &std::path::Path) {
    let record_key: [u8; 32] = canary_bytes(128);
    let freshness_key: [u8; 32] = canary_bytes(160);
    plant(2, "record key", &record_key, false);
    plant(3, "freshness key", &freshness_key, false);
    arm();
    phase(1);
    let store = SealedRecordStorage::claim_with_file_freshness(
        root.join("auth-records"),
        record_key,
        root.join("auth-freshness"),
        freshness_key,
    )
    .unwrap();
    let clone = store.clone();
    store.save_record("item.json", &7u32).unwrap();
    phase(2);
    clone.lock();
    let (hits, overflow) = disarm();
    report.check(
        "authoritative store locked",
        &["setup", "claim and save", "lock"],
        &hits,
        overflow,
    );
    store.unlock(record_key, Some(freshness_key)).unwrap();
    assert_eq!(store.load_record::<u32>("item.json").unwrap(), Some(7));
    drop((store, clone));
    forget_canary(2);
    forget_canary(3);
}

#[cfg(feature = "ssh-ca")]
fn certificate_minting(report: &mut Report, seed: &[u8; 32], payload: &[u8]) {
    let profile = canary_profile(*seed, payload);
    let subject = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[0x33; 32]))
        .public_key()
        .to_openssh()
        .unwrap();
    let principals = ["work".to_string()];
    arm();
    phase(1);
    let cert = castellan::custody::ssh_mint::mint_for_request(
        &profile,
        &subject,
        &principals,
        3_600,
        "residue-host",
        1_760_000_000_000,
    );
    phase(2);
    assert!(cert.as_ref().is_ok_and(|text| text.starts_with("ssh-ed25519-cert-v01")));
    drop(cert);
    let (hits, overflow) = disarm();
    drop(profile);
    report.check("certificate minting", &["setup", "mint", "drop"], &hits, overflow);
}
