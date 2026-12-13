// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use std::fs;
use std::io;
use std::path::Path;

use castellan::custody::wallet::{
    load_identity_seed_read_only, load_local_device_identity_read_only,
};
use personae::Ed25519Keypair;
use personae::carry::{DeviceId, DeviceMode, DevicePublicKey};
use sporran::wallet_store::{identity_seed_path, load_device_roster, local_device_identity_path};
use zeroize::{Zeroize, Zeroizing};

use super::{Refusal, storage};

/// Resolve this machine's id in the roster. Only reads existing records.
///
/// # Errors
///
/// A needed sealed store is locked, or the saved records cannot be read.
pub fn roster_device_id(root: &Path) -> Result<Option<DeviceId>, Refusal> {
    let Some(roster) = load_device_roster(root).map_err(storage)? else {
        return Ok(None);
    };

    if let Some(mut local) = load_local_device_identity_read_only(root).map_err(storage)? {
        local.device_seed.zeroize();
        if roster
            .devices
            .iter()
            .any(|record| record.device_id == local.device_id)
        {
            return Ok(Some(local.device_id));
        }
    } else {
        check_absent(&local_device_identity_path(root))?;
    }

    let Some(seed) = load_identity_seed_read_only(root)
        .map_err(storage)?
        .map(Zeroizing::new)
    else {
        check_absent(&identity_seed_path(root))?;
        return Ok(None);
    };
    let key = DevicePublicKey::from(Ed25519Keypair::from_seed(*seed).public_key());
    let mut copies = roster
        .devices
        .iter()
        .filter(|record| record.mode == DeviceMode::Copy && record.device_pubkey == key);
    Ok(match (copies.next(), copies.next()) {
        (Some(record), None) => Some(record.device_id),
        _ => None,
    })
}

// The sealed loaders return None for both a missing file and a closed store.
fn check_absent(path: &Path) -> Result<(), Refusal> {
    match fs::metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.is_file() => Err(Refusal("locked")),
        _ => Err(Refusal("vault-storage")),
    }
}
