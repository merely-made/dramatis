// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The refresh message after a rotation (persona document D47 to D49). The
//! first machine makes one for a device it enrolled; that device checks it
//! and, only then, moves its epoch head. An app carries the bytes.

use std::io;
use std::path::Path;

use personae::PersonaId;
use zeroize::{Zeroize, Zeroizing};

use super::*;

fn refused(kind: io::ErrorKind, why: impl Into<String>) -> io::Error {
    io::Error::new(kind, why.into())
}

/// Make the refresh for `device_id` and `persona` on the machine that
/// enrolled the device: the persona's head epoch wrapped for it, the
/// rotation count and `persona_document`, sealed under its wrapping key.
///
/// # Errors
///
/// `PermissionDenied` for a revoked device or certificate, `NotFound` when
/// no wrapping key, grant or wrapped head epoch is held for the device.
pub fn make_remote_auth_refresh(
    data_root: &Path,
    device_id: DeviceId,
    persona: PersonaId,
    persona_document: String,
) -> io::Result<RemoteAuthRefresh> {
    use io::ErrorKind::{NotFound, PermissionDenied};
    let named = device_id.as_uuid();
    let roster = load_device_roster(data_root)?.unwrap_or_else(DeviceRoster::new);
    if roster.revoked.contains(&device_id) {
        return Err(refused(
            PermissionDenied,
            format!("device {named} is revoked"),
        ));
    }
    let mut wrapping_key =
        load_remote_auth_wrapping_key(data_root, device_id)?.ok_or_else(|| {
            refused(
                NotFound,
                format!("no wrapping key is kept for device {named}"),
            )
        })?;
    let grant = load_device_grant_set(data_root, device_id)?;
    check_grant_set(&grant, "device grant certificate")?;
    let certificate = grant.personas.get(&persona).ok_or_else(|| {
        refused(
            NotFound,
            format!("device {named} holds no grant for the persona"),
        )
    })?;
    if load_revocation_ledger(data_root)?.revokes(&certificate.certificate) {
        return Err(refused(
            PermissionDenied,
            "the device's certificate is revoked",
        ));
    }
    let wallet = load_persona_wallet(data_root, persona)?
        .ok_or_else(|| refused(NotFound, "persona wallet missing"))?;
    let epoch = if requires_epoch_material(certificate) {
        let index = blinded_epoch_index(persona, wallet.private_epoch_head, wrapping_key);
        let record = load_wrapped_epoch_record(data_root, certificate.certificate.id())?;
        let wrapped = record.and_then(|record| {
            record
                .epochs
                .into_iter()
                .find(|material| material.index == index)
        });
        Some(wrapped.ok_or_else(|| {
            refused(
                NotFound,
                format!("the head epoch is not wrapped for device {named}"),
            )
        })?)
    } else {
        None
    };
    let body = RemoteAuthRefreshBody {
        device_id,
        persona_id: persona,
        rotation: wallet.rotation,
        epoch_id: wallet.private_epoch_head,
        epoch,
        persona_document,
    };
    let sealed = seal_remote_auth_refresh(&body, wrapping_key);
    wrapping_key.zeroize();
    sealed.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// A refresh checked on the machine it is for. Nothing is written until
/// [`install_remote_auth_refresh`].
pub struct OpenedRefresh {
    wallet: PersonaWalletManifest,
    rotation: u64,
    epoch_id: KeyEpochId,
    epoch: Option<(WrappedEpochRecord, Zeroizing<Vec<u8>>)>,
    persona_document: String,
}

impl OpenedRefresh {
    /// The persona whose epoch it moves.
    pub fn persona(&self) -> PersonaId {
        self.wallet.persona_id
    }

    /// The persona's master key, as this machine's wallet holds it.
    pub fn master(&self) -> [u8; 32] {
        self.wallet.chain_root.0
    }

    /// The rotation count it brings.
    pub fn rotation(&self) -> u64 {
        self.rotation
    }

    /// The signed persona document it carried, unchecked.
    pub fn persona_document(&self) -> &str {
        &self.persona_document
    }
}

/// Check a refresh on the enrolled machine, writing nothing: it opens under
/// the wrapping key kept for its persona, is for this device, brings a
/// rotation count above the one held (D48), and its epoch unwraps.
///
/// # Errors
///
/// `NotFound` when this machine has no device identity, kept key, wallet
/// record or grant for the persona; `PermissionDenied` when the seal does
/// not open here; `AlreadyExists` when the count is not above the one
/// held; `InvalidData` when a privately reading device is brought no epoch
/// or one that does not unwrap.
pub fn check_remote_auth_refresh(
    data_root: &Path,
    refresh: &RemoteAuthRefresh,
) -> io::Result<OpenedRefresh> {
    use io::ErrorKind::{AlreadyExists, InvalidData, NotFound, PermissionDenied};
    let persona = refresh.persona_id;
    let local = load_local_device_identity(data_root)?
        .ok_or_else(|| refused(NotFound, "this machine has no device identity"))?;
    let mut wrapping_key = load_kept_wrapping_key(data_root, persona)?
        .ok_or_else(|| refused(NotFound, "no wrapping key is kept for the persona"))?;
    let opened = (|| {
        let body = open_remote_auth_refresh(refresh, local.device_id, wrapping_key)
            .map_err(|error| io::Error::new(PermissionDenied, error))?;
        let wallet = load_persona_wallet(data_root, persona)?
            .ok_or_else(|| refused(NotFound, "persona wallet missing"))?;
        if body.rotation <= wallet.rotation {
            return Err(refused(
                AlreadyExists,
                "the refresh is not newer than what is held",
            ));
        }
        let grant = load_device_grant_set(data_root, local.device_id)?;
        let certificate = grant
            .personas
            .get(&persona)
            .ok_or_else(|| refused(NotFound, "this device holds no grant for the persona"))?;
        let epoch = match (requires_epoch_material(certificate), body.epoch) {
            (false, _) => None,
            (true, None) => return Err(refused(InvalidData, "the refresh carries no epoch")),
            (true, Some(material)) => {
                let secret =
                    unwrap_private_epoch_material(&material, persona, body.epoch_id, wrapping_key)
                        .map_err(|error| io::Error::new(InvalidData, error))?;
                let mut record = WrappedEpochRecord::new(certificate.certificate.id());
                record.epochs.push(material);
                Some((record, Zeroizing::new(secret)))
            },
        };
        Ok(OpenedRefresh {
            wallet,
            rotation: body.rotation,
            epoch_id: body.epoch_id,
            epoch,
            persona_document: body.persona_document,
        })
    })();
    wrapping_key.zeroize();
    opened
}

/// Install a checked refresh: stage its epoch, then move the persona's head
/// and count to it. The rest of the wallet record stands.
///
/// # Errors
///
/// A storage error.
pub fn install_remote_auth_refresh(data_root: &Path, opened: OpenedRefresh) -> io::Result<()> {
    let persona = opened.persona();
    if let Some((record, secret)) = &opened.epoch {
        save_wrapped_epoch_record(data_root, record)?;
        stage_persona_private_epoch(data_root, persona, opened.epoch_id, secret)?;
    }
    let mut wallet = opened.wallet;
    wallet.private_epoch_head = opened.epoch_id;
    wallet.rotation = opened.rotation;
    save_persona_wallet(data_root, &wallet)
}
