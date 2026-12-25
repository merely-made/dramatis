use std::path::Path;

use castellan::custody::wallet::{
    PersonaMasters, install_remote_auth_pairing_bundle, issue_remote_auth_device_grant_for_pairing,
    load_current_private_epoch, load_persona_epoch_bridge, remote_auth_pairing_bundle,
};
use insigne::document::persona::PersonaDocument;
use personae::carry::{ACTION_PRIVATE_READ, DeviceExposure};
use personae::{DeviceDocumentKey, PersonaId, device_tag};
use sporran::{
    ConfirmedPairing, PairingClaims, PairingDeviceDocument, PairingError, PrivateEpochPlaintext,
    RemoteAuthPairingBundle, RemoteAuthPairingResponse, RemoteAuthPairingTicket,
};
use zeroize::Zeroize;

use super::documents::{Clock, Published, device_face};
use super::publish::{self, Signer};
use super::{local_device, storage};
use crate::Refusal;

#[must_use]
pub fn refusal(error: PairingError) -> Refusal {
    Refusal(match error {
        PairingError::Expired => "pairing-expired",
        PairingError::Version => "pairing-version",
        PairingError::WrongTicket => "pairing-wrong-ticket",
        PairingError::Commitment => "pairing-commitment",
        PairingError::Key => "pairing-key",
        PairingError::Encode => "pairing-invalid",
        PairingError::Mac => "pairing-mac",
        PairingError::Persona => "pairing-persona",
    })
}

fn refused(code: &'static str) -> impl FnOnce(std::io::Error) -> Refusal {
    move |error| {
        eprintln!("djinn-custodian: {code}: {error}");
        Refusal(code)
    }
}

pub fn persona(ticket: &RemoteAuthPairingTicket) -> Result<PersonaId, Refusal> {
    match ticket.personas.as_slice() {
        [only] => Ok(*only),
        _ => Err(Refusal("pairing-persona")),
    }
}

pub fn listed(
    response: &RemoteAuthPairingResponse,
    persona: PersonaId,
) -> Result<&PairingDeviceDocument, Refusal> {
    match response.documents.as_slice() {
        [only] if only.persona_id == persona => Ok(only),
        _ => Err(Refusal("pairing-documents")),
    }
}

pub fn claims(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    exposure: DeviceExposure,
) -> Result<PairingClaims, Refusal> {
    let mut device = local_device(root, device_label)?;
    let claims = PairingClaims {
        device_id: device.device_id,
        delegatee_pubkey: device.public_key(),
        label: device.label.clone(),
        exposure,
        documents: vec![PairingDeviceDocument {
            persona_id: persona,
            tag: device_tag(&device, persona),
            key: DeviceDocumentKey::new(&device, persona)
                .public_key()
                .to_bytes(),
        }],
    };
    device.device_seed.zeroize();
    Ok(claims)
}

pub fn issue<M: PersonaMasters + ?Sized>(
    root: &Path,
    signer: &Signer<'_>,
    pairing: &ConfirmedPairing,
    masters: &M,
    clock: Clock<'_>,
) -> Result<RemoteAuthPairingBundle, Refusal> {
    let ticket = pairing.ticket();
    let persona = persona(ticket)?;
    if persona != PersonaId::for_master(signer.public_key()) {
        return Err(Refusal("persona-not-open"));
    }
    let listed = listed(pairing.response(), persona)?;
    let mut epochs = Vec::new();
    if ticket
        .scopes
        .iter()
        .any(|scope| scope == ACTION_PRIVATE_READ)
    {
        // The newest and every earlier one, so what was sealed before opens there too (D22).
        load_current_private_epoch(root, persona)
            .map_err(storage)?
            .ok_or(Refusal("no-epoch"))?;
        let kept = load_persona_epoch_bridge(root, persona).map_err(storage)?;
        for epoch in kept.ok_or(Refusal("no-epoch"))?.epochs {
            epochs.push(PrivateEpochPlaintext {
                persona_id: persona,
                epoch_id: epoch.epoch_id,
                epoch_secret: epoch.epoch_secret,
            });
        }
    }
    let made = (|| {
        let document = publish::enrol(root, signer, &listed.tag, listed.key, clock)?;
        issue_remote_auth_device_grant_for_pairing(root, pairing, &epochs, masters)
            .map_err(refused("pairing-issue"))?;
        remote_auth_pairing_bundle(root, pairing, vec![document]).map_err(refused("pairing-bundle"))
    })();
    for epoch in &mut epochs {
        epoch.epoch_secret.zeroize();
    }
    made
}

pub struct Enrolled {
    pub persona: PersonaId,
    pub master: [u8; 32],
    document: String,
}

pub fn enrolled(
    root: &Path,
    pairing: &ConfirmedPairing,
    bundle: &RemoteAuthPairingBundle,
) -> Result<Enrolled, Refusal> {
    let body = pairing.open_bundle(bundle).map_err(refusal)?;
    let persona = persona(pairing.ticket())?;
    let [document] = body.persona_documents.as_slice() else {
        return Err(Refusal("pairing-documents"));
    };
    let signed =
        PersonaDocument::parse_signed(document).map_err(|_| Refusal("document-invalid"))?;
    let master = *signed.document().controller();
    if PersonaId::for_master(&master) != persona {
        return Err(Refusal("persona-not-enrolled"));
    }
    let (tag, key) = device_face(root, persona, None)?.ok_or(Refusal("no-device-identity"))?;
    if signed.document().device_key(&tag) != Some(&key.public_key().to_bytes()) {
        return Err(Refusal("device-not-listed"));
    }
    Ok(Enrolled {
        persona,
        master,
        document: document.clone(),
    })
}

pub fn install(
    root: &Path,
    pairing: &ConfirmedPairing,
    bundle: &RemoteAuthPairingBundle,
    enrolled: &Enrolled,
    clock: Clock<'_>,
) -> Result<Published, Refusal> {
    install_remote_auth_pairing_bundle(root, bundle, pairing)
        .map_err(refused("pairing-install"))?;
    publish::install(root, enrolled.persona, &enrolled.document, clock)
}
