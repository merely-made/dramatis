// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Adoption split by kind (persona document D24, D26): Djinn's wallet goes
//! to the wallet beside the vault, its credential catalog to the data root.

use std::path::{Path, PathBuf};
use std::{fs, io};

use super::adopt::{Adopted, Kind, already, carry_of, files_of, prune, retire_files};
use super::adopt_sealed::adopt_sealed;

/// Adopt the wallet under `source` into `wallet` and the credential catalog
/// into `catalog`, removing the source copies. The wallet goes as
/// [`super::adopt_wallet`] takes it, raw secrets sealed on the way.
///
/// # Errors
/// Refused when `source` holds neither, or a destination already holds
/// another of its kind. When the wallet fails the catalog copy is cleared
/// and the source is left whole.
pub fn adopt_split(
    source: &Path,
    wallet: &Path,
    catalog: &Path,
    passphrase: Option<&str>,
) -> Result<Adopted, String> {
    let described = |error: io::Error| error.to_string();
    let brings = |kind| files_of(source, Some(kind)).map(|files| !files.is_empty());
    let (brings_wallet, brings_catalog) = (
        brings(Kind::Wallet).map_err(described)?,
        brings(Kind::Catalog).map_err(described)?,
    );
    if !brings_wallet && !brings_catalog {
        return Err(format!("no wallet or credential catalog under {}", source.display()));
    }
    let catalog_files = match brings_catalog {
        true => carry_catalog(source, catalog)?,
        false => Vec::new(),
    };
    let mut adopted = match brings_wallet {
        true => match adopt_sealed(source, wallet, passphrase, Some(Kind::Wallet)) {
            Ok(adopted) => adopted,
            Err(reason) => {
                clear_copies(source, catalog, &catalog_files);
                return Err(reason);
            },
        },
        false => Adopted::default(),
    };
    adopted.left.extend(retire_files(source, catalog, &catalog_files));
    adopted.files.extend(catalog_files);
    adopted.files.sort();
    Ok(adopted)
}

/// Copy the catalog into `dest`. A copy an interrupted run left, every file
/// equal to the source's, is finished when whole and started again when
/// not; any other catalog there is refused.
fn carry_catalog(source: &Path, dest: &Path) -> Result<Vec<PathBuf>, String> {
    let described = |error: io::Error| error.to_string();
    let brought = files_of(source, Some(Kind::Catalog)).map_err(described)?;
    let held = files_of(dest, Some(Kind::Catalog)).map_err(described)?;
    if held.is_empty() {
        return carry_of(source, dest, Some(Kind::Catalog));
    }
    let same = |rel: &PathBuf| matches!((fs::read(source.join(rel)), fs::read(dest.join(rel))), (Ok(kept), Ok(copy)) if kept == copy);
    let retired = |rel: &PathBuf| !source.join(rel).exists();
    if !held.iter().all(|rel| same(rel) || retired(rel)) {
        return Err(already(&held));
    }
    if brought.iter().all(|rel| held.contains(rel)) {
        return Ok(brought);
    }
    if held.iter().any(|rel| retired(rel)) {
        return Err(already(&held));
    }
    clear_copies(source, dest, &held);
    carry_of(source, dest, Some(Kind::Catalog))
}

/// Remove from `dest` each of `files` that still equals the source's copy.
fn clear_copies(source: &Path, dest: &Path, files: &[PathBuf]) {
    for rel in files {
        if matches!((fs::read(source.join(rel)), fs::read(dest.join(rel))), (Ok(kept), Ok(copy)) if kept == copy) {
            let _ = fs::remove_file(dest.join(rel));
        }
    }
    prune(dest, files);
}
