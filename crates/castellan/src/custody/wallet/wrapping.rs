// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The retained per-device wrapping keys that let a later epoch rotation
//! refresh a grant without rerunning the pairing ceremony.

use std::io;
use std::path::Path;

use personae::PersonaId;
use serde::{Deserialize, Serialize};
use sporran::wallet_store::identity_dir;
use uuid::Uuid;

use super::secrets::{io_backend_error, wallet_local_secret_store};
use super::*;

/// Where an enrolled machine keeps the wrapping keys of its own pairings.
const KEPT_WRAPPING_KEYS_FILENAME: &str = "kept-wrapping-keys.json";

/// The wrapping keys this machine kept from being enrolled, by persona
/// (persona document D47).
#[derive(Default, Serialize, Deserialize)]
struct KeptWrappingKeys {
    schema_version: u32,
    #[serde(default)]
    keys: Vec<KeptWrappingKey>,
}

#[derive(Serialize, Deserialize)]
struct KeptWrappingKey {
    persona_id: PersonaId,
    wrapping_key: [u8; 32],
}

fn kept_wrapping_keys(data_root: &Path) -> io::Result<Option<KeptWrappingKeys>> {
    let path = identity_dir(data_root).join(KEPT_WRAPPING_KEYS_FILENAME);
    if !path.is_file() {
        return Ok(None);
    }
    let Some(store) = wallet_local_secret_store(data_root)? else {
        return Ok(None);
    };
    let relative = path.strip_prefix(data_root).expect("wallet path under data root");
    store.load_record(relative).map_err(io_backend_error)
}

/// Keep the wrapping key of the pairing that enrolled this machine for
/// `persona`, sealed under this machine's own store.
pub(crate) fn keep_wrapping_key(
    data_root: &Path,
    persona: PersonaId,
    wrapping_key: [u8; 32],
) -> io::Result<()> {
    let store = wallet_local_secret_store(data_root)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "this machine's store is locked; cannot keep the pairing's wrapping key",
        )
    })?;
    let mut kept = kept_wrapping_keys(data_root)?.unwrap_or_default();
    kept.schema_version = WALLET_SCHEMA_VERSION;
    kept.keys.retain(|known| known.persona_id != persona);
    kept.keys.push(KeptWrappingKey {
        persona_id: persona,
        wrapping_key,
    });
    let path = identity_dir(data_root).join(KEPT_WRAPPING_KEYS_FILENAME);
    let relative = path.strip_prefix(data_root).expect("wallet path under data root");
    store.save_record(relative, &kept).map_err(io_backend_error)
}

/// The wrapping key this machine kept for `persona`, if any.
pub(crate) fn load_kept_wrapping_key(
    data_root: &Path,
    persona: PersonaId,
) -> io::Result<Option<[u8; 32]>> {
    Ok(kept_wrapping_keys(data_root)?.and_then(|kept| {
        let known = kept.keys.into_iter().find(|known| known.persona_id == persona);
        known.map(|known| known.wrapping_key)
    }))
}

pub(crate) fn upsert_remote_auth_wrapping_key(
    data_root: &Path,
    device_id: DeviceId,
    ticket_id: Option<Uuid>,
    wrapping_key: [u8; 32],
) -> io::Result<()> {
    let mut bridge = load_remote_auth_wrapping_key_bridge(data_root)?
        .unwrap_or_else(RemoteAuthWrappingKeyBridge::new);
    if let Some(existing) = bridge
        .keys
        .iter_mut()
        .find(|known| known.device_id == device_id)
    {
        if ticket_id.is_some() {
            existing.ticket_id = ticket_id;
        }
        existing.wrapping_key = wrapping_key;
    } else {
        bridge.keys.push(RemoteAuthWrappingKeyRecord {
            device_id,
            ticket_id,
            wrapping_key,
        });
    }
    save_remote_auth_wrapping_key_bridge(data_root, &bridge)
}

pub(crate) fn remove_remote_auth_wrapping_key(
    data_root: &Path,
    device_id: DeviceId,
) -> io::Result<()> {
    let Some(mut bridge) = load_remote_auth_wrapping_key_bridge(data_root)? else {
        return Ok(());
    };
    let original_len = bridge.keys.len();
    bridge.keys.retain(|known| known.device_id != device_id);
    if bridge.keys.len() != original_len {
        save_remote_auth_wrapping_key_bridge(data_root, &bridge)?;
    }
    Ok(())
}

pub(crate) fn load_remote_auth_wrapping_key(
    data_root: &Path,
    device_id: DeviceId,
) -> io::Result<Option<[u8; 32]>> {
    Ok(load_remote_auth_wrapping_key_bridge(data_root)?
        .and_then(|bridge| {
            bridge
                .keys
                .into_iter()
                .find(|known| known.device_id == device_id)
        })
        .map(|known| known.wrapping_key))
}
