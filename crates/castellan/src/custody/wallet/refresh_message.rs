use std::io;
use std::path::Path;

use personae::PersonaId;
use zeroize::{Zeroize, Zeroizing};

use super::*;

fn refused(kind: io::ErrorKind, why: impl Into<String>) -> io::Error {
    io::Error::new(kind, why.into())
}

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

pub struct OpenedRefresh {
    wallet: PersonaWalletManifest,
    rotation: u64,
    epoch_id: KeyEpochId,
    epoch: Option<(WrappedEpochRecord, Zeroizing<Vec<u8>>)>,
    persona_document: String,
}

impl OpenedRefresh {
    pub fn persona(&self) -> PersonaId {
        self.wallet.persona_id
    }

    pub fn master(&self) -> [u8; 32] {
        self.wallet.chain_root.0
    }

    pub fn rotation(&self) -> u64 {
        self.rotation
    }

    pub fn persona_document(&self) -> &str {
        &self.persona_document
    }
}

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
