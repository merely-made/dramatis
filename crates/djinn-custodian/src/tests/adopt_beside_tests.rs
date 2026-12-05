// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Adopting one of the two things a custodian holds beside the other: a
//! wallet into a root that already holds a credential catalog, and a catalog
//! into one that already holds a wallet. What was there is never read as a
//! copy, cleared or counted as the adoption's.

use std::fs;
use std::path::{Path, PathBuf};

use castellan::custody::os_kek::{install_memory_os_kek, install_os_kek_store, os_kek_store};
use castellan::custody::wallet::{
    ensure_wallet_state, load_identity_seed, relock_wallet_after_manual_unlock,
    unlock_wallet_with_passphrase,
};

use super::adopt_sealed_tests::raw_wallet;
use crate::wallet::{PASSPHRASE_FLAG, adopt_wallet, carry_files, wallet_files};

const PHRASE: &str = "owner phrase";

/// The catalog a custodian holds once a credential has been used and no
/// wallet adopted (O-PC, 2026-12-04).
pub(super) const CATALOG: [(&str, &[u8]); 2] = [
    ("castellan/profiles/default/freshness/records/a38c0b14.json", b"{\"fresh\":1}"),
    ("castellan/profiles/default/records/.personae-authority.lock", b""),
];

pub(super) fn write(root: &Path, files: &[(&str, &[u8])]) {
    for (relative, bytes) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
}

fn held(root: &Path, dir: &str) -> Vec<(PathBuf, Vec<u8>)> {
    wallet_files(root)
        .unwrap()
        .into_iter()
        .filter(|relative| relative.starts_with(dir))
        .map(|relative| (relative.clone(), fs::read(root.join(relative)).unwrap()))
        .collect()
}

pub(super) fn catalog(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    held(root, "castellan")
}

pub(super) fn wallet(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = held(root, "identity");
    files.extend(held(root, "personas"));
    files
}

/// A sealed wallet and a custodian root that shares its store and already
/// holds a catalog.
fn sealed_wallet_and_a_root_with_a_catalog() -> (tempfile::TempDir, tempfile::TempDir) {
    let source = tempfile::tempdir().unwrap();
    install_memory_os_kek(source.path());
    ensure_wallet_state(source.path(), super::any_root(), "fixture").unwrap();
    let dest = tempfile::tempdir().unwrap();
    install_os_kek_store(dest.path(), os_kek_store(source.path()).unwrap());
    write(dest.path(), &CATALOG);
    (source, dest)
}

#[test]
fn a_sealed_wallet_is_adopted_beside_a_catalog_already_held() {
    let (source, dest) = sealed_wallet_and_a_root_with_a_catalog();
    let (carried, theirs) = (wallet(source.path()), catalog(dest.path()));
    let adopted = adopt_wallet(source.path(), dest.path(), None).unwrap();
    assert!(adopted.left.is_empty(), "{:?}", adopted.left);
    assert_eq!(adopted.files.len(), carried.len());
    assert_eq!(wallet(dest.path()), carried, "the same files, the same bytes");
    assert_eq!(catalog(dest.path()), theirs, "the catalog is as it was");
    assert!(wallet_files(source.path()).unwrap().is_empty());
    assert!(load_identity_seed(dest.path()).unwrap().is_some());
}

#[test]
fn a_raw_wallet_is_sealed_beside_a_catalog_already_held() {
    let (source, dest) = (raw_wallet(), tempfile::tempdir().unwrap());
    write(dest.path(), &CATALOG);
    let theirs = catalog(dest.path());

    // With nothing to seal under it is refused, and both sides stay whole.
    let before = wallet(source.path());
    assert!(adopt_wallet(source.path(), dest.path(), None).unwrap_err().contains(PASSPHRASE_FLAG));
    assert_eq!((wallet(source.path()), catalog(dest.path())), (before, theirs.clone()));
    assert!(wallet(dest.path()).is_empty());

    adopt_wallet(source.path(), dest.path(), Some(PHRASE)).unwrap();
    assert!(wallet_files(source.path()).unwrap().is_empty());
    assert_eq!(catalog(dest.path()), theirs);
    assert!(unlock_wallet_with_passphrase(dest.path(), PHRASE).unwrap());
    assert!(load_identity_seed(dest.path()).unwrap().is_some());
    relock_wallet_after_manual_unlock(dest.path());
}

#[test]
fn a_restart_beside_a_catalog_clears_only_the_wallet_copies() {
    let (source, dest) = (raw_wallet(), tempfile::tempdir().unwrap());
    write(dest.path(), &CATALOG);
    let theirs = catalog(dest.path());
    // Killed after the copy, before anything was sealed or retired.
    carry_files(source.path(), dest.path()).unwrap();
    assert_eq!(catalog(dest.path()), theirs);
    adopt_wallet(source.path(), dest.path(), Some(PHRASE)).unwrap();
    assert!(wallet_files(source.path()).unwrap().is_empty());
    assert_eq!(catalog(dest.path()), theirs);
    assert!(unlock_wallet_with_passphrase(dest.path(), PHRASE).unwrap());
    relock_wallet_after_manual_unlock(dest.path());
}

#[test]
fn a_catalog_is_adopted_beside_a_wallet_already_held() {
    let source = tempfile::tempdir().unwrap();
    write(source.path(), &CATALOG);
    let dest = tempfile::tempdir().unwrap();
    install_memory_os_kek(dest.path());
    ensure_wallet_state(dest.path(), super::any_root(), "theirs").unwrap();
    let (carried, theirs) = (catalog(source.path()), wallet(dest.path()));
    let adopted = adopt_wallet(source.path(), dest.path(), None).unwrap();
    assert!(adopted.left.is_empty(), "{:?}", adopted.left);
    assert_eq!(catalog(dest.path()), carried);
    assert_eq!(wallet(dest.path()), theirs, "the wallet is as it was");
    assert!(wallet_files(source.path()).unwrap().is_empty());
}

#[test]
fn the_same_kind_on_both_sides_is_still_refused_and_named() {
    // A catalog onto a catalog, though no path is shared.
    let (source, dest) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write(source.path(), &[("castellan/profiles/work/store.json", b"theirs")]);
    write(dest.path(), &CATALOG);
    let (before, theirs) = (catalog(source.path()), catalog(dest.path()));
    let refusal = adopt_wallet(source.path(), dest.path(), None).unwrap_err();
    assert!(refusal.contains("already holds a credential catalog"), "{refusal}");
    assert_eq!((catalog(source.path()), catalog(dest.path())), (before, theirs));

    // A wallet with a catalog onto a root holding only a catalog.
    let (source, dest) = sealed_wallet_and_a_root_with_a_catalog();
    write(source.path(), &[("castellan/profiles/work/store.json", b"mine")]);
    let before = wallet_files(source.path()).unwrap();
    let refusal = adopt_wallet(source.path(), dest.path(), None).unwrap_err();
    assert!(refusal.contains("already holds a credential catalog"), "{refusal}");
    assert_eq!(wallet_files(source.path()).unwrap(), before);
    assert!(wallet(dest.path()).is_empty());
}
