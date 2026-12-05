// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Shared fixtures for the store modules' test suites.

use std::fs;
use std::path::PathBuf;

use personae::PersonaId;
use uuid::Uuid;

use super::{DeviceId, KeyEpochId};

/// A fresh data root with its own in-memory OS-KEK store installed, so a
/// wallet created there opens the same way on every platform.
pub(super) fn temp_data_root(tag: &str) -> PathBuf {
    let dir = temp_data_root_without_store(tag);
    crate::custody::os_kek::install_memory_os_kek(&dir);
    dir
}

/// A fresh data root with no store: for tests of what happens without one.
pub(super) fn temp_data_root_without_store(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mere-wallet-store-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

/// The fixture persona's profile master (persona document D21).
pub(super) fn fixture_master() -> personae::InMemoryProvider {
    personae::InMemoryProvider::from_seed([0x11; 32])
}

pub(super) fn fixture_root() -> super::PersonaChainRoot {
    use personae::IdentityProvider;
    super::PersonaChainRoot(fixture_master().master_public_key().to_bytes())
}

pub(super) fn fixture_persona() -> PersonaId {
    fixture_root().persona_id()
}

pub(super) fn fixture_device() -> DeviceId {
    DeviceId::from_uuid(Uuid::from_u128(0x2222))
}

pub(super) fn fixture_epoch() -> KeyEpochId {
    KeyEpochId(Uuid::from_u128(0x3333))
}
