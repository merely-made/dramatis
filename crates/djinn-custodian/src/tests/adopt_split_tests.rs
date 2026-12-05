// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Persona document D26: an adoption puts Djinn's wallet beside the vault
//! and its credential catalog in the data root.

use castellan::custody::os_kek::{install_memory_os_kek, install_os_kek_store, os_kek_store};
use castellan::custody::wallet::{ensure_wallet_state, load_identity_seed};

use super::adopt_beside_tests::{CATALOG, catalog, wallet, write};
use super::adopt_sealed_tests::raw_wallet;
use crate::wallet::{PASSPHRASE_FLAG, adopt_split, wallet_files};

/// Djinn's data root holding a sealed wallet and a catalog, and the two
/// places they go, the wallet's sharing the source's store.
fn djinn_root() -> (tempfile::TempDir, tempfile::TempDir) {
    let source = tempfile::tempdir().unwrap();
    install_memory_os_kek(source.path());
    ensure_wallet_state(source.path(), super::any_root(), "fixture").unwrap();
    write(source.path(), &CATALOG);
    let places = tempfile::tempdir().unwrap();
    install_os_kek_store(&places.path().join("wallet"), os_kek_store(source.path()).unwrap());
    (source, places)
}

#[test]
fn the_wallet_goes_beside_the_vault_and_the_catalog_to_the_data_root() {
    let (source, places) = djinn_root();
    let (to_wallet, to_catalog) = (places.path().join("wallet"), places.path().join("data"));
    let (carried, theirs) = (wallet(source.path()), catalog(source.path()));
    let adopted = adopt_split(source.path(), &to_wallet, &to_catalog, None).unwrap();
    assert!(adopted.left.is_empty(), "{:?}", adopted.left);
    assert_eq!(adopted.files.len(), carried.len() + theirs.len());
    assert_eq!(wallet(&to_wallet), carried);
    assert!(catalog(&to_wallet).is_empty(), "no catalog beside the vault");
    assert_eq!(catalog(&to_catalog), theirs);
    assert!(wallet(&to_catalog).is_empty(), "no wallet in the data root");
    assert!(wallet_files(source.path()).unwrap().is_empty());
    assert!(load_identity_seed(&to_wallet).unwrap().is_some());
}

#[test]
fn a_refused_wallet_leaves_no_catalog_copy_and_the_source_whole() {
    let source = raw_wallet();
    write(source.path(), &CATALOG);
    let places = tempfile::tempdir().unwrap();
    let (to_wallet, to_catalog) = (places.path().join("wallet"), places.path().join("data"));
    let before = (wallet(source.path()), catalog(source.path()));
    let refusal = adopt_split(source.path(), &to_wallet, &to_catalog, None).unwrap_err();
    assert!(refusal.contains(PASSPHRASE_FLAG), "{refusal}");
    assert_eq!((wallet(source.path()), catalog(source.path())), before);
    assert!(!to_catalog.exists() || wallet_files(&to_catalog).unwrap().is_empty());
    assert!(!to_wallet.exists() || wallet_files(&to_wallet).unwrap().is_empty());
}

#[test]
fn a_catalog_alone_goes_to_the_data_root_and_a_rerun_finishes() {
    let source = tempfile::tempdir().unwrap();
    write(source.path(), &CATALOG);
    let places = tempfile::tempdir().unwrap();
    let (to_wallet, to_catalog) = (places.path().join("wallet"), places.path().join("data"));
    // An earlier run that copied the catalog and stopped.
    write(&to_catalog, &CATALOG);
    let adopted = adopt_split(source.path(), &to_wallet, &to_catalog, None).unwrap();
    assert!(adopted.left.is_empty(), "{:?}", adopted.left);
    assert_eq!(catalog(&to_catalog).len(), CATALOG.len());
    assert!(!to_wallet.exists());
    assert!(wallet_files(source.path()).unwrap().is_empty());
}
