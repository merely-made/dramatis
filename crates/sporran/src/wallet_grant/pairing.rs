// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Remote-auth pairing (dramatis_repo D16, persona document D38): the ticket
//! the first machine shows, the second machine's response and the first
//! machine's reveal, after which both hold one compared code and one
//! wrapping key.
//!
//! vodozemac's SAS does the X25519 exchange, the code and the key material.
//! Ours are the commitment and the order, as Matrix's SAS verification lays
//! them out: the first machine commits to its exchange key in the ticket
//! (SHA-256 over the key's unpadded base64, then the ticket's terms), the
//! second machine sends its key, the first reveals its own, and the second
//! checks it against the commitment. Whoever sits between them must choose
//! its keys before seeing either, so it gets one guess at the code. The code
//! and the wrapping key are bound to the ticket and the response whole.
//! Nothing is issued or installed until an owner confirms the code
//! ([`Paired::confirm`]); what the first machine then sends carries the
//! exchange's MAC ([`ConfirmedPairing::mac`]), as Matrix's MAC step does.

use personae::PersonaId;
use sha2::{Digest, Sha256};
use vodozemac::Curve25519PublicKey;
use vodozemac::sas::{EstablishedSas, Mac, Sas};
use zeroize::Zeroizing;

use super::*;

/// What the commitment and both digests cover: every ticket field but the
/// commitment itself.
#[derive(Serialize)]
struct TicketTerms<'a> {
    schema_version: u32,
    ticket_id: Uuid,
    issued_at_ms: u64,
    pair_by_ms: u64,
    expires_at_ms: Option<u64>,
    personas: &'a [PersonaId],
    scopes: &'a [String],
    attenuations: &'a [String],
    pairing_secret: &'a [u8; REMOTE_AUTH_PAIRING_SECRET_LEN],
}

fn terms(ticket: &RemoteAuthPairingTicket) -> Result<Vec<u8>, PairingError> {
    encode_cbor(&TicketTerms {
        schema_version: ticket.schema_version,
        ticket_id: ticket.ticket_id,
        issued_at_ms: ticket.issued_at_ms,
        pair_by_ms: ticket.pair_by_ms,
        expires_at_ms: ticket.expires_at_ms,
        personas: &ticket.personas,
        scopes: &ticket.scopes,
        attenuations: &ticket.attenuations,
        pairing_secret: &ticket.pairing_secret,
    })
    .map_err(|_| PairingError::Encode)
}

/// SHA-256 over the exchange key's unpadded base64, then the ticket's terms.
fn commitment(key: Curve25519PublicKey, terms: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key.to_base64().as_bytes());
    hasher.update(terms);
    hasher.finalize().into()
}

/// Canonical CBOR bytes for a remote-auth pairing ticket (the QR payload).
pub fn encode_remote_auth_pairing_ticket(
    ticket: &RemoteAuthPairingTicket,
) -> Result<Vec<u8>, PairingTicketError> {
    encode_cbor(ticket).map_err(|_| PairingTicketError::Encode)
}

/// Decode a remote-auth pairing ticket from canonical CBOR bytes.
pub fn decode_remote_auth_pairing_ticket(
    bytes: &[u8],
) -> Result<RemoteAuthPairingTicket, PairingTicketError> {
    decode_cbor(bytes).map_err(|_| PairingTicketError::Decode)
}

impl RemoteAuthPairingTicket {
    /// Whether the pairing's deadline has passed at `now_ms` (D42).
    pub fn closed(&self, now_ms: u64) -> bool {
        self.pair_by_ms <= now_ms
    }
}

/// A pairing message as the bytes an app carries between machines (persona
/// document D40): canonical CBOR.
pub trait PairingMessage: Serialize + serde::de::DeserializeOwned {
    /// # Errors
    ///
    /// [`PairingError::Encode`] if the message does not encode.
    fn to_bytes(&self) -> Result<Vec<u8>, PairingError> {
        encode_cbor(self).map_err(|_| PairingError::Encode)
    }

    /// # Errors
    ///
    /// [`PairingError::Encode`] for bytes that are not this message.
    fn from_bytes(bytes: &[u8]) -> Result<Self, PairingError> {
        decode_cbor(bytes).map_err(|_| PairingError::Encode)
    }
}

impl PairingMessage for RemoteAuthPairingTicket {}
impl PairingMessage for RemoteAuthPairingResponse {}
impl PairingMessage for RemoteAuthPairingReveal {}
impl PairingMessage for RemoteAuthPairingBundle {}

/// The first machine's side of a pairing: its ticket and the exchange key
/// the ticket commits to, held until the second machine answers.
pub struct PairingOffer {
    sas: Sas,
    ticket: RemoteAuthPairingTicket,
}

impl PairingOffer {
    /// Mint a ticket and the exchange key it commits to.
    ///
    /// # Errors
    ///
    /// [`PairingError::Encode`] if the terms do not encode.
    pub fn mint(request: &RemoteAuthPairingTicketRequest) -> Result<Self, PairingError> {
        let mut pairing_secret = [0u8; REMOTE_AUTH_PAIRING_SECRET_LEN];
        getrandom::fill(&mut pairing_secret).expect("the platform supplies entropy");
        let sas = Sas::new();
        let mut ticket = RemoteAuthPairingTicket {
            schema_version: REMOTE_AUTH_PAIRING_TICKET_SCHEMA_VERSION,
            ticket_id: Uuid::new_v4(),
            issued_at_ms: request.issued_at_ms,
            pair_by_ms: request.pair_by_ms,
            expires_at_ms: request.expires_at_ms,
            personas: request.personas.clone(),
            scopes: request.scopes.clone(),
            attenuations: request.attenuations.clone(),
            pairing_secret,
            commitment: [0; 32],
        };
        ticket.commitment = commitment(sas.public_key(), &terms(&ticket)?);
        Ok(Self { sas, ticket })
    }

    /// The ticket to show the second machine.
    pub fn ticket(&self) -> &RemoteAuthPairingTicket {
        &self.ticket
    }

    /// Take the second machine's response: the reveal to send back, and the
    /// pairing whose code the owner compares.
    ///
    /// # Errors
    ///
    /// A pairing past its deadline, a response for another ticket, or a
    /// key the exchange refuses.
    pub fn accept(
        self,
        response: &RemoteAuthPairingResponse,
        now_ms: u64,
    ) -> Result<(RemoteAuthPairingReveal, Paired), PairingError> {
        if self.ticket.closed(now_ms) {
            return Err(PairingError::Expired);
        }
        if response.ticket_id != self.ticket.ticket_id {
            return Err(PairingError::WrongTicket);
        }
        let reveal = RemoteAuthPairingReveal {
            ticket_id: self.ticket.ticket_id,
            exchange_key: self.sas.public_key().to_bytes(),
        };
        let theirs = Curve25519PublicKey::from_bytes(response.exchange_key);
        let established = self
            .sas
            .diffie_hellman(theirs)
            .map_err(|_| PairingError::Key)?;
        let paired = Paired::new(
            established,
            reveal.exchange_key,
            self.ticket,
            response.clone(),
        )?;
        Ok((reveal, paired))
    }
}

/// What the second machine says of itself in its response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingClaims {
    pub device_id: DeviceId,
    pub delegatee_pubkey: DevicePublicKey,
    pub label: String,
    pub exposure: DeviceExposure,
    pub documents: Vec<PairingDeviceDocument>,
}

/// The second machine's side of a pairing: the ticket it read and the
/// response it sent, held until the first machine reveals its key.
pub struct PairingAnswer {
    sas: Sas,
    ticket: RemoteAuthPairingTicket,
    response: RemoteAuthPairingResponse,
}

impl PairingAnswer {
    /// Answer a ticket with this machine's exchange key and claims.
    ///
    /// # Errors
    ///
    /// A ticket of another schema version, or one past its deadline.
    pub fn new(
        ticket: RemoteAuthPairingTicket,
        claims: PairingClaims,
        now_ms: u64,
    ) -> Result<Self, PairingError> {
        if ticket.schema_version != REMOTE_AUTH_PAIRING_TICKET_SCHEMA_VERSION {
            return Err(PairingError::Version);
        }
        if ticket.closed(now_ms) {
            return Err(PairingError::Expired);
        }
        let sas = Sas::new();
        let response = RemoteAuthPairingResponse {
            ticket_id: ticket.ticket_id,
            device_id: claims.device_id,
            delegatee_pubkey: claims.delegatee_pubkey,
            label: claims.label,
            exposure: claims.exposure,
            exchange_key: sas.public_key().to_bytes(),
            documents: claims.documents,
        };
        Ok(Self {
            sas,
            ticket,
            response,
        })
    }

    /// The ticket this answers.
    pub fn ticket(&self) -> &RemoteAuthPairingTicket {
        &self.ticket
    }

    /// The response to send the first machine.
    pub fn response(&self) -> &RemoteAuthPairingResponse {
        &self.response
    }

    /// Take the first machine's reveal and check it against the ticket's
    /// commitment: the pairing whose code the owner compares.
    ///
    /// # Errors
    ///
    /// A pairing past its deadline, a reveal for another ticket, a key that
    /// is not the committed one, or a key the exchange refuses.
    pub fn reveal(
        self,
        reveal: &RemoteAuthPairingReveal,
        now_ms: u64,
    ) -> Result<Paired, PairingError> {
        if self.ticket.closed(now_ms) {
            return Err(PairingError::Expired);
        }
        if reveal.ticket_id != self.ticket.ticket_id {
            return Err(PairingError::WrongTicket);
        }
        let theirs = Curve25519PublicKey::from_bytes(reveal.exchange_key);
        if commitment(theirs, &terms(&self.ticket)?) != self.ticket.commitment {
            return Err(PairingError::Commitment);
        }
        let established = self
            .sas
            .diffie_hellman(theirs)
            .map_err(|_| PairingError::Key)?;
        Paired::new(established, reveal.exchange_key, self.ticket, self.response)
    }
}

/// A finished exchange, not yet confirmed: the code both screens show.
pub struct Paired {
    code: String,
    confirmed: ConfirmedPairing,
}

impl Paired {
    fn new(
        established: EstablishedSas,
        first_key: [u8; 32],
        ticket: RemoteAuthPairingTicket,
        response: RemoteAuthPairingResponse,
    ) -> Result<Self, PairingError> {
        // What both machines saw: the two keys, the ticket's terms and the
        // response, each whole. A change to any gives another code and key.
        let response_bytes = encode_cbor(&response).map_err(|_| PairingError::Encode)?;
        let transcript = format!(
            "{}|{}|{}|{}|{}",
            Curve25519PublicKey::from_bytes(first_key).to_base64(),
            Curve25519PublicKey::from_bytes(response.exchange_key).to_base64(),
            hex::encode(Sha256::digest(terms(&ticket)?)),
            hex::encode(Sha256::digest(&response_bytes)),
            ticket.ticket_id,
        );
        let (a, b, c) = established
            .bytes(&format!("{REMOTE_AUTH_PAIRING_SAS_INFO}|{transcript}"))
            .decimals();
        let mut wrapping_key = Zeroizing::new([0u8; 32]);
        let raw = established
            .bytes_raw(&format!("{REMOTE_AUTH_PAIRING_WRAP_INFO}|{transcript}"), 32)
            .map(Zeroizing::new)
            .map_err(|_| PairingError::Key)?;
        wrapping_key.copy_from_slice(&raw);
        Ok(Self {
            code: format!("{a:04}-{b:04}-{c:04}"),
            confirmed: ConfirmedPairing {
                established,
                transcript,
                wrapping_key,
                ticket,
                response,
            },
        })
    }

    /// The code to compare: three four-digit numbers, as Matrix's `decimal`
    /// method gives them.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The ticket and the response this exchange is bound to.
    pub fn ticket(&self) -> &RemoteAuthPairingTicket {
        &self.confirmed.ticket
    }

    pub fn response(&self) -> &RemoteAuthPairingResponse {
        &self.confirmed.response
    }

    /// The owner compared the codes and they match.
    pub fn confirm(self) -> ConfirmedPairing {
        self.confirmed
    }
}

/// A pairing an owner confirmed: what issuing and installing take.
pub struct ConfirmedPairing {
    established: EstablishedSas,
    transcript: String,
    wrapping_key: Zeroizing<[u8; 32]>,
    ticket: RemoteAuthPairingTicket,
    response: RemoteAuthPairingResponse,
}

impl ConfirmedPairing {
    /// The key that wraps the private epochs this pairing carries.
    pub fn wrapping_key(&self) -> [u8; 32] {
        *self.wrapping_key
    }

    pub fn ticket(&self) -> &RemoteAuthPairingTicket {
        &self.ticket
    }

    pub fn response(&self) -> &RemoteAuthPairingResponse {
        &self.response
    }

    /// The exchange's MAC over bytes one machine sends the other under this
    /// pairing, as unpadded base64.
    pub fn mac(&self, bytes: &[u8]) -> String {
        self.established
            .calculate_mac(&hex::encode(Sha256::digest(bytes)), &self.mac_info())
            .to_base64()
    }

    /// Check bytes against the MAC they came with.
    ///
    /// # Errors
    ///
    /// [`PairingError::Mac`] when the bytes are not what this pairing's
    /// other machine sent.
    pub fn verify(&self, bytes: &[u8], mac: &str) -> Result<(), PairingError> {
        let mac = Mac::from_base64(mac).map_err(|_| PairingError::Mac)?;
        self.established
            .verify_mac(&hex::encode(Sha256::digest(bytes)), &self.mac_info(), &mac)
            .map_err(|_| PairingError::Mac)
    }

    /// The first machine's last message: `enrollment` and the persona
    /// documents, under this pairing's MAC.
    ///
    /// # Errors
    ///
    /// [`PairingError::Encode`] if the body does not encode.
    pub fn seal_bundle(
        &self,
        mut enrollment: RemoteAuthEnrollmentBundle,
        persona_documents: Vec<String>,
    ) -> Result<RemoteAuthPairingBundle, PairingError> {
        enrollment.ticket_id = Some(self.ticket.ticket_id);
        let body = encode_cbor(&PairingBundleBody {
            ticket_id: self.ticket.ticket_id,
            enrollment,
            persona_documents,
        })
        .map_err(|_| PairingError::Encode)?;
        Ok(RemoteAuthPairingBundle {
            mac: self.mac(&body),
            body,
        })
    }

    /// Open the first machine's last message on the second.
    ///
    /// # Errors
    ///
    /// Bytes without this pairing's MAC, a body that does not decode, or
    /// one that names another ticket or a persona the ticket did not.
    pub fn open_bundle(
        &self,
        bundle: &RemoteAuthPairingBundle,
    ) -> Result<PairingBundleBody, PairingError> {
        self.verify(&bundle.body, &bundle.mac)?;
        let body: PairingBundleBody =
            decode_cbor(&bundle.body).map_err(|_| PairingError::Encode)?;
        if body.ticket_id != self.ticket.ticket_id
            || body.enrollment.ticket_id != Some(self.ticket.ticket_id)
        {
            return Err(PairingError::WrongTicket);
        }
        let named = |persona: &PersonaId| self.ticket.personas.contains(persona);
        if !body.enrollment.grant.personas.keys().all(named)
            || !body
                .enrollment
                .persona_wallets
                .iter()
                .all(|wallet| named(&wallet.persona_id))
        {
            return Err(PairingError::Persona);
        }
        Ok(body)
    }

    fn mac_info(&self) -> String {
        format!("{REMOTE_AUTH_PAIRING_MAC_INFO}|{}", self.transcript)
    }
}

#[cfg(test)]
mod tests;
