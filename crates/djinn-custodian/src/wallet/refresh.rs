// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The refresh after a rotation (persona document D47 to D49). The first
//! machine's custodian makes one for a device it enrolled; that device's
//! custodian checks all of it before writing any. An app carries the bytes
//! and reads nothing inside.

use std::io::ErrorKind;
use std::path::Path;

use castellan::custody::wallet::{
    check_remote_auth_refresh, install_remote_auth_refresh, make_remote_auth_refresh,
};
use personae::PersonaId;
use personae::carry::DeviceId;
use sporran::wallet_grant::{decode_remote_auth_refresh, encode_remote_auth_refresh};

use super::{documents, storage};
use crate::Refusal;

fn refused(error: std::io::Error) -> Refusal {
    let code = match error.kind() {
        ErrorKind::PermissionDenied => "refresh-not-for-this-device",
        ErrorKind::AlreadyExists => "refresh-not-newer",
        ErrorKind::NotFound => "refresh-not-enrolled",
        _ => "refresh-invalid",
    };
    eprintln!("djinn-custodian: {code}: {error}");
    Refusal(code)
}

/// On the machine that enrolled `device`: its refresh for `persona`, the
/// open one, as bytes to carry.
///
/// # Errors
///
/// `no-persona-document`, `device-revoked`, `refresh-no-device` when this
/// machine holds no wrapping key, grant or wrapped head epoch for the
/// device, or `refresh-invalid`.
pub fn make(root: &Path, persona: PersonaId, device: uuid::Uuid) -> Result<Vec<u8>, Refusal> {
    let document = documents::held(root, persona)?.0.ok_or(Refusal("no-persona-document"))?;
    let made = make_remote_auth_refresh(root, DeviceId::from_uuid(device), persona, document);
    let refresh = made.map_err(|error| {
        let code = match error.kind() {
            ErrorKind::PermissionDenied => "device-revoked",
            ErrorKind::NotFound => "refresh-no-device",
            _ => "refresh-invalid",
        };
        eprintln!("djinn-custodian: {code}: {error}");
        Refusal(code)
    })?;
    encode_remote_auth_refresh(&refresh).map_err(|_| Refusal("refresh-invalid"))
}

/// What an installed refresh left.
pub struct Installed {
    pub persona: PersonaId,
    /// The persona's master key.
    pub master: [u8; 32],
    /// The rotation count now held.
    pub rotation: u64,
    /// Whether the persona document it carried replaced the one held.
    pub stored: bool,
}

/// On the enrolled machine: check a refresh and the persona document it
/// carries, then move the epoch head and keep the later document.
///
/// # Errors
///
/// `refresh-invalid`, `refresh-not-enrolled`, `refresh-not-for-this-device`
/// (another device's, or changed), `refresh-not-newer` (D48),
/// `document-invalid`, `persona-not-held`, or a storage refusal. A refusal
/// writes nothing.
pub fn install(root: &Path, bytes: &[u8]) -> Result<Installed, Refusal> {
    let refresh = decode_remote_auth_refresh(bytes).map_err(|_| Refusal("refresh-invalid"))?;
    let opened = check_remote_auth_refresh(root, &refresh).map_err(refused)?;
    let (master, _) = documents::weigh_persona(root, opened.persona_document())?;
    if master != opened.master() {
        return Err(Refusal("document-invalid"));
    }
    let (persona, rotation) = (opened.persona(), opened.rotation());
    let document = opened.persona_document().to_string();
    install_remote_auth_refresh(root, opened).map_err(storage)?;
    let (_, stored) = documents::take_persona(root, &document)?;
    Ok(Installed {
        persona,
        master,
        rotation,
        stored,
    })
}
