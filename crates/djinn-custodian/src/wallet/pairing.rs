// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolment's wallet acts (persona document plan, phase E5): what this
//! machine says of itself to a ticket, what the first machine does once its
//! owner confirmed the code, and what the second does with the bundle.
//! Callers own lock, admission and the pairing's state.

use std::path::Path;

use castellan::custody::wallet::{
    PersonaMasters, install_remote_auth_pairing_bundle, issue_remote_auth_device_grant_for_pairing,
    load_current_private_epoch, remote_auth_pairing_bundle,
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

/// A pairing refusal by name.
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

/// A wallet act that refused: its reason goes to stderr, its name to the
/// caller. The reasons name ids, never key material.
fn refused(code: &'static str) -> impl FnOnce(std::io::Error) -> Refusal {
    move |error| {
        eprintln!("djinn-custodian: {code}: {error}");
        Refusal(code)
    }
}

/// The one persona a ticket enrols for: custody pairs one at a time.
///
/// # Errors
///
/// `pairing-persona` for a ticket that names none or several.
pub fn persona(ticket: &RemoteAuthPairingTicket) -> Result<PersonaId, Refusal> {
    match ticket.personas.as_slice() {
        [only] => Ok(*only),
        _ => Err(Refusal("pairing-persona")),
    }
}

/// The second machine's tag and document key for `persona`, as its
/// response gave them.
///
/// # Errors
///
/// `pairing-documents` unless the response names exactly that persona.
pub fn listed(
    response: &RemoteAuthPairingResponse,
    persona: PersonaId,
) -> Result<&PairingDeviceDocument, Refusal> {
    match response.documents.as_slice() {
        [only] if only.persona_id == persona => Ok(only),
        _ => Err(Refusal("pairing-documents")),
    }
}

/// What this machine says of itself in answer to a ticket for `persona`:
/// its device identity, and its tag and document key under that persona
/// (D17). A `device_label` mints the identity when there is none.
///
/// # Errors
///
/// `locked` or `no-device-identity`, or a storage refusal.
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

/// The first machine, its owner having confirmed the code: list the second
/// machine in the open persona's document, issue its grant, and make the
/// bundle that carries both. The listing comes first: a listed machine that
/// was issued nothing resolves to nothing, and pairing it again lists it
/// the same.
///
/// # Errors
///
/// `persona-not-open`, `pairing-documents`, `no-epoch` when the grant reads
/// privately and the persona has no current epoch, [`publish::enrol`]'s
/// refusals, `pairing-issue` or `pairing-bundle`.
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
        let epoch = load_current_private_epoch(root, persona)
            .map_err(storage)?
            .ok_or(Refusal("no-epoch"))?;
        epochs.push(PrivateEpochPlaintext {
            persona_id: persona,
            epoch_id: epoch.epoch_id,
            epoch_secret: epoch.epoch_secret,
        });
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

/// What a checked bundle enrols this machine for.
pub struct Enrolled {
    pub persona: PersonaId,
    /// The persona's master key, read from its signed document.
    pub master: [u8; 32],
    document: String,
}

/// Check a bundle against its confirmed pairing, writing nothing: it
/// carries the pairing's MAC, and one signed persona document, for the
/// ticket's persona, that lists this machine.
///
/// # Errors
///
/// The pairing's refusals, `pairing-documents`, `document-invalid`,
/// `persona-not-enrolled`, `no-device-identity` or `device-not-listed`.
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

/// Install a checked bundle on the second machine: the grant, the epochs
/// and the persona's wallet record, then the persona document and this
/// machine's device document under it.
///
/// # Errors
///
/// `pairing-install`, then as [`publish::install`].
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
