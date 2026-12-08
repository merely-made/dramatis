// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A device's keys from this data root's own device seed (persona document
//! D3, D4, D39): the carrier key a transport binds, the key-agreement key
//! it agrees keys with, and the author key that signs here and is never
//! returned. Callers own lock and admission.

use std::path::Path;

use personae::{DeviceAgreement, DeviceAuthor, DeviceKeypair, PersonaId};
use zeroize::Zeroize;

use super::{local_device, storage};
use crate::Refusal;

/// The device identity, checked against the persona and label first.
fn with_device<T>(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
    make: impl FnOnce(&personae::carry::LocalDeviceIdentity) -> Result<T, personae::IdentityError>,
) -> Result<T, Refusal> {
    if label.is_empty() {
        return Err(Refusal("operation-or-scope"));
    }
    if sporran::wallet_store::load_persona_wallet(root, persona)
        .map_err(storage)?
        .is_none()
    {
        return Err(Refusal("no-persona"));
    }
    let mut device = local_device(root, device_label)?;
    let made = make(&device).map_err(|_| Refusal("operation-or-scope"));
    device.device_seed.zeroize();
    made
}

/// This machine's carrier key for `persona` under `label`.
///
/// # Errors
///
/// `locked`, `no-persona`, `no-device-identity` or `operation-or-scope` for
/// an empty or malformed label.
pub fn device_carrier_key(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
) -> Result<DeviceKeypair, Refusal> {
    with_device(root, persona, device_label, label, |device| {
        DeviceKeypair::carrier(device, persona, label)
    })
}

/// This machine's X25519 key-agreement key for `persona` under `label`.
///
/// # Errors
///
/// As [`device_carrier_key`].
pub fn device_agreement(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
) -> Result<DeviceAgreement, Refusal> {
    with_device(root, persona, device_label, label, |device| {
        DeviceAgreement::new(device, persona, label)
    })
}

/// This machine's author key for `persona` under `label`. It is used here
/// and dropped; nothing outside custody receives it.
///
/// # Errors
///
/// `locked`, `no-persona`, `no-device-identity` or `operation-or-scope` for
/// an empty or malformed label.
pub fn device_author(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
) -> Result<DeviceAuthor, Refusal> {
    with_device(root, persona, device_label, label, |device| {
        DeviceAuthor::new(device, persona, label)
    })
}
