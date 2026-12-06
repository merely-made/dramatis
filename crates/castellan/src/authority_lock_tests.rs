// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Vault lock, L2: castellan obeys (rulings 1, 10, 11, 13, 14, 27, 31).
//!
//! Every host here sits over a lockable temp vault, a sealed storage with a
//! passphrase enrolled, since `InMemoryStorage` cannot lock.

use std::path::Path;
use std::sync::Mutex;

use crate::custody::{Profile, SealedProfileStorage};
use personae::{Ed25519Keypair, PersonaId, ProfileId};
use tempfile::tempdir;
use uuid::Uuid;

use super::*;

const PASSPHRASE: &[u8] = b"castellan lock";
const ROOT: [u8; 32] = [0x5d; 32];
/// A holder of one vault-derived key, as any keeper of stored secrets is.
struct Holder(Mutex<Option<[u8; 32]>>);

impl Holder {
    fn derive(vault: &dyn IdentityProvider) -> Result<[u8; 32], IdentityError> {
        Ok(vault.derive_keypair(b"castellan-test/holder")?.public_key().to_bytes())
    }

    fn claim(vault: &dyn IdentityProvider) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Some(Self::derive(vault).unwrap()))))
    }

    fn is_locked(&self) -> bool {
        self.0.lock().unwrap().is_none()
    }

    fn key(&self) -> Option<[u8; 32]> {
        *self.0.lock().unwrap()
    }
}

impl VaultLockHolder for Holder {
    fn name(&self) -> &str {
        "test-holder"
    }

    fn lock(&self) {
        *self.0.lock().unwrap() = None;
    }

    fn unlock(&self, vault: &dyn IdentityProvider) -> Result<(), IdentityError> {
        *self.0.lock().unwrap() = Some(Self::derive(vault)?);
        Ok(())
    }
}

/// A host over a lockable temp vault holding `research` (one Ed25519 key)
/// and `personal`, plus a holder registered with it.
struct Locked {
    host: PersonaeHost<SealedProfileStorage>,
    resident: Arc<Holder>,
}

fn lockable(dir: &Path) -> Locked {
    let storage = SealedProfileStorage::open_with_key(dir.join("vault"), ROOT);
    storage.enroll_passphrase(PASSPHRASE).unwrap();
    let research = Profile::new(
        ProfileId("research".into()),
        "Research",
        Ed25519Keypair::from_seed([0x2b; 32]),
    );
    storage.save_profile(&research).unwrap();
    storage
        .save_profile(&Profile::new(
            ProfileId("personal".into()),
            "Personal",
            Ed25519Keypair::from_seed([0x2c; 32]),
        ))
        .unwrap();
    let host = PersonaeHost::new(
        IdentityVault::open(storage, &ProfileId("research".into())).unwrap(),
        None,
        VaultProtectionView::OsProtected,
    );
    let resident = Holder::claim(&host);
    host.register_lock_holder(resident.clone());
    Locked { host, resident }
}

fn unlock(host: &PersonaeHost<SealedProfileStorage>) {
    host.unlock_vault(UnlockMethod::Passphrase(PASSPHRASE))
        .unwrap();
}

// ─── Ruling 1: the holder hook drops castellan's keys ─────────────────────

#[test]
fn a_lock_drops_the_holders_keys_and_unlock_derives_them_again() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    let key = fixture.resident.key().unwrap();

    fixture.host.lock_vault().unwrap();
    assert!(
        fixture.resident.is_locked(),
        "the hook ran before lock returned"
    );
    assert_eq!(fixture.resident.key(), None);

    unlock(&fixture.host);
    assert!(!fixture.resident.is_locked(), "re-derived on unlock");
    assert_eq!(fixture.resident.key(), Some(key), "the same key comes back");
}

/// A holder that cannot re-derive leaves nothing half unlocked.
#[test]
fn a_holder_that_cannot_rederive_relocks_everything() {
    struct Refuses;
    impl VaultLockHolder for Refuses {
        fn name(&self) -> &str {
            "refuses"
        }
        fn lock(&self) {}
        fn unlock(&self, _: &dyn IdentityProvider) -> Result<(), IdentityError> {
            Err(IdentityError::Backend("refused".into()))
        }
    }
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    fixture.host.register_lock_holder(Arc::new(Refuses));
    fixture.host.lock_vault().unwrap();
    assert!(
        fixture
            .host
            .unlock_vault(UnlockMethod::Passphrase(PASSPHRASE))
            .is_err()
    );
    assert!(fixture.host.is_locked());
    assert!(fixture.resident.is_locked());
    assert_eq!(*fixture.host.lock_state().borrow(), VaultLockView::Locked);
}

// ─── Ruling 27: no lock nobody can undo ───────────────────────────────────

#[test]
fn a_refused_lock_leaves_the_holders_their_keys() {
    let _dir = tempdir().unwrap();
    let host = PersonaeHost::new(
        IdentityVault::with_profile(
            crate::custody::InMemoryStorage::new(),
            Profile::new(
                ProfileId("research".into()),
                "Research",
                Ed25519Keypair::from_seed([0x2d; 32]),
            ),
        ),
        None,
        VaultProtectionView::Ephemeral,
    );
    let resident = Holder::claim(&host);
    host.register_lock_holder(resident.clone());
    assert!(host.lock_vault().is_err());
    assert!(!host.is_locked());
    assert!(!resident.is_locked());
    assert_eq!(*host.lock_state().borrow(), VaultLockView::Unlocked);
}

// ─── Ruling 31: the watch channel ─────────────────────────────────────────

#[test]
fn observers_see_every_change() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    let mut state = fixture.host.lock_state();
    assert_eq!(*state.borrow_and_update(), VaultLockView::Unlocked);
    fixture.host.lock_vault().unwrap();
    assert!(state.has_changed().unwrap());
    assert_eq!(*state.borrow_and_update(), VaultLockView::Locked);
    unlock(&fixture.host);
    assert_eq!(*state.borrow_and_update(), VaultLockView::Unlocked);
}

#[test]
fn failed_restart_barrier_locks_memory_but_never_reports_success_even_on_retry() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    let blocked = dir.path().join("blocked-marker-directory");
    std::fs::write(&blocked, b"a file cannot be the marker directory").unwrap();
    let host = fixture.host.with_persisted_lock(blocked.clone());
    assert!(host.lock_vault().is_err());
    assert!(host.is_locked());
    assert!(fixture.resident.is_locked());
    assert_eq!(*host.lock_state().borrow(), VaultLockView::Locked);
    assert!(
        host.lock_vault().is_err(),
        "an already locked vault must retry the barrier"
    );
    std::fs::remove_file(&blocked).unwrap();
    host.lock_vault().unwrap();
    assert!(crate::custody::lock_persisted(&blocked));
    assert_eq!(
        std::fs::read_dir(&blocked).unwrap().count(),
        1,
        "only the complete marker remains"
    );
}

#[test]
fn failure_to_clear_the_restart_barrier_relocks_every_holder() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    let marker_dir = dir.path().join("marker");
    let host = fixture.host.with_persisted_lock(marker_dir.clone());
    host.lock_vault().unwrap();
    let marker = marker_dir.join(crate::custody::PERSISTED_LOCK_FILE);
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();
    assert!(
        host.unlock_vault(UnlockMethod::Passphrase(PASSPHRASE))
            .is_err()
    );
    assert!(host.is_locked());
    assert!(fixture.resident.is_locked());
    assert_eq!(*host.lock_state().borrow(), VaultLockView::Locked);
    assert!(
        crate::custody::lock_persisted(&marker_dir),
        "a malformed marker is fail-closed"
    );
}

/// A holder registered while locked drops its keys at once.
#[test]
fn a_holder_joining_a_locked_vault_locks() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    fixture.host.lock_vault().unwrap();
    let late = Arc::new(Holder(Mutex::new(Some([0x41; 32]))));
    fixture.host.register_lock_holder(late.clone());
    assert!(late.is_locked());
}

// ─── Rulings 10, 11, 14: the surfaces ─────────────────────────────────────

#[test]
fn the_snapshot_reports_locked_with_the_view_kept_at_lock_time() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    let before = fixture.host.snapshot().unwrap();
    assert_eq!(before.vault.lock, VaultLockView::Unlocked);
    fixture.host.lock_vault().unwrap();
    let locked = fixture.host.snapshot().unwrap();
    assert_eq!(locked.vault.lock, VaultLockView::Locked);
    assert_eq!(locked.profiles, before.profiles);
    let json = locked.to_public_json().unwrap();
    assert!(!json.contains("BEGIN OPENSSH PRIVATE KEY"));
}

#[test]
fn the_lock_intent_works_from_any_surface_and_unlock_is_native_only() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    // The payload is canonical CBOR only (Mere engine split D231): JSON and a
    // non-canonical empty map are refused, and nothing locks.
    for refused in [&b"{}"[..], &[0xb8, 0x00][..]] {
        assert!(matches!(
            fixture.host.apply_intent(VAULT_LOCK_INTENT, refused),
            Err(IdentityIntentError::InvalidPayload(_))
        ));
    }
    assert!(!fixture.host.is_locked());
    let outcome = fixture.host.apply_intent(VAULT_LOCK_INTENT, &dramatis::intents::encode_payload(&dramatis::intents::LockVaultIntentV1 {}).unwrap()).unwrap();
    assert_eq!(outcome, IdentityIntentOutcome::VaultLocked);
    assert!(fixture.host.is_locked());
    // Locking a locked vault through the intent is harmless.
    fixture.host.apply_intent(VAULT_LOCK_INTENT, &dramatis::intents::encode_payload(&dramatis::intents::LockVaultIntentV1 {}).unwrap()).unwrap();

    let passphrase =
        serde_json::to_vec(&serde_json::json!({ "passphrase": "castellan lock" })).unwrap();
    for payload in [&b"{}"[..], &passphrase] {
        assert!(matches!(
            fixture.host.apply_intent(VAULT_UNLOCK_INTENT, payload),
            Err(IdentityIntentError::UnlockNativeOnly)
        ));
    }
    assert!(fixture.host.is_locked());
    assert!(
        fixture
            .host
            .unlock_vault(UnlockMethod::Passphrase(b"wrong"))
            .is_err()
    );
    assert!(fixture.host.is_locked());
    unlock(&fixture.host);
    assert!(!fixture.host.is_locked());
}

#[test]
fn a_switch_is_refused_while_locked() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    fixture.host.lock_vault().unwrap();
    let payload = dramatis::intents::encode_payload(&SwitchProfileIntentV1 {
        profile: "personal".into(),
    })
    .unwrap();
    assert!(matches!(
        fixture.host.apply_intent(PROFILE_SWITCH_INTENT, &payload),
        Err(IdentityIntentError::Locked)
    ));
    unlock(&fixture.host);
    let selected: Vec<String> = fixture
        .host
        .snapshot()
        .unwrap()
        .profiles
        .into_iter()
        .filter(|p| p.selected)
        .map(|p| p.id)
        .collect();
    assert_eq!(selected, ["research"]);
}

#[test]
fn creation_is_refused_while_locked() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    fixture.host.lock_vault().unwrap();
    let create = dramatis::intents::encode_payload(&CreateProfileIntentV1 {
        id: "late".into(),
        display_name: "Late".into(),
    })
    .unwrap();
    assert!(matches!(
        fixture.host.apply_intent(PROFILE_CREATE_INTENT, &create),
        Err(IdentityIntentError::Locked)
    ));
    unlock(&fixture.host);
}

/// pandect's wallet is not relocked yet (ruling 15 is a fork), so castellan
/// refuses to reach it while locked.
#[test]
fn revocation_and_the_wallet_sealer_are_refused_while_locked() {
    let dir = tempdir().unwrap();
    let fixture = lockable(dir.path());
    fixture.host.lock_vault().unwrap();
    assert!(matches!(
        fixture.host.revoke_device(RevokeDeviceIntentV1 {
            device_id: Uuid::new_v4(),
            confirmed: true,
        }),
        Err(IdentityIntentError::Locked)
    ));
    assert!(matches!(
        fixture.host.payload_sealer(PersonaId::new()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied
    ));
}

/// The persisted lock (rulings 5, 80): with it kept, a lock writes the
/// vault's marker and an unlock clears it; without it, nothing is written.
#[test]
fn a_kept_persisted_lock_follows_lock_and_unlock() {
    let dir = tempdir().unwrap();
    let vault_dir = dir.path().join("vault");
    let Locked { host, resident, .. } = lockable(dir.path());
    host.lock_vault().unwrap();
    assert!(
        !crate::custody::lock_persisted(&vault_dir),
        "only a host that keeps it writes it"
    );
    unlock(&host);

    let host = host.with_persisted_lock(vault_dir.clone());
    host.lock_vault().unwrap();
    assert!(crate::custody::lock_persisted(&vault_dir));
    assert!(resident.is_locked());
    unlock(&host);
    assert!(
        !crate::custody::lock_persisted(&vault_dir),
        "an unlock by a user act clears it"
    );
    assert!(
        host.unlock_vault(UnlockMethod::Passphrase(PASSPHRASE))
            .is_ok()
    );
}
