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

pub struct Installed {
    pub persona: PersonaId,
    pub master: [u8; 32],
    pub rotation: u64,
    pub stored: bool,
}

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
