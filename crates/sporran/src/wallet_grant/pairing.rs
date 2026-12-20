use personae::PersonaId;
use sha2::{Digest, Sha256};
use vodozemac::Curve25519PublicKey;
use vodozemac::sas::{EstablishedSas, Mac, Sas};
use zeroize::Zeroizing;

use super::*;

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

fn commitment(key: Curve25519PublicKey, terms: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key.to_base64().as_bytes());
    hasher.update(terms);
    hasher.finalize().into()
}

pub fn encode_remote_auth_pairing_ticket(
    ticket: &RemoteAuthPairingTicket,
) -> Result<Vec<u8>, PairingTicketError> {
    encode_cbor(ticket).map_err(|_| PairingTicketError::Encode)
}

pub fn decode_remote_auth_pairing_ticket(
    bytes: &[u8],
) -> Result<RemoteAuthPairingTicket, PairingTicketError> {
    decode_cbor(bytes).map_err(|_| PairingTicketError::Decode)
}

impl RemoteAuthPairingTicket {
    pub fn closed(&self, now_ms: u64) -> bool {
        self.pair_by_ms <= now_ms
    }
}

pub trait PairingMessage: Serialize + serde::de::DeserializeOwned {
    fn to_bytes(&self) -> Result<Vec<u8>, PairingError> {
        encode_cbor(self).map_err(|_| PairingError::Encode)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, PairingError> {
        decode_cbor(bytes).map_err(|_| PairingError::Encode)
    }
}

impl PairingMessage for RemoteAuthPairingTicket {}
impl PairingMessage for RemoteAuthPairingResponse {}
impl PairingMessage for RemoteAuthPairingReveal {}
impl PairingMessage for RemoteAuthPairingBundle {}

pub struct PairingOffer {
    sas: Sas,
    ticket: RemoteAuthPairingTicket,
}

impl PairingOffer {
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

    pub fn ticket(&self) -> &RemoteAuthPairingTicket {
        &self.ticket
    }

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingClaims {
    pub device_id: DeviceId,
    pub delegatee_pubkey: DevicePublicKey,
    pub label: String,
    pub exposure: DeviceExposure,
    pub documents: Vec<PairingDeviceDocument>,
}

pub struct PairingAnswer {
    sas: Sas,
    ticket: RemoteAuthPairingTicket,
    response: RemoteAuthPairingResponse,
}

impl PairingAnswer {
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

    pub fn ticket(&self) -> &RemoteAuthPairingTicket {
        &self.ticket
    }

    pub fn response(&self) -> &RemoteAuthPairingResponse {
        &self.response
    }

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

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn ticket(&self) -> &RemoteAuthPairingTicket {
        &self.confirmed.ticket
    }

    pub fn response(&self) -> &RemoteAuthPairingResponse {
        &self.confirmed.response
    }

    pub fn confirm(self) -> ConfirmedPairing {
        self.confirmed
    }
}

pub struct ConfirmedPairing {
    established: EstablishedSas,
    transcript: String,
    wrapping_key: Zeroizing<[u8; 32]>,
    ticket: RemoteAuthPairingTicket,
    response: RemoteAuthPairingResponse,
}

impl ConfirmedPairing {
    pub fn wrapping_key(&self) -> [u8; 32] {
        *self.wrapping_key
    }

    pub fn ticket(&self) -> &RemoteAuthPairingTicket {
        &self.ticket
    }

    pub fn response(&self) -> &RemoteAuthPairingResponse {
        &self.response
    }

    pub fn mac(&self, bytes: &[u8]) -> String {
        self.established
            .calculate_mac(&hex::encode(Sha256::digest(bytes)), &self.mac_info())
            .to_base64()
    }

    pub fn verify(&self, bytes: &[u8], mac: &str) -> Result<(), PairingError> {
        let mac = Mac::from_base64(mac).map_err(|_| PairingError::Mac)?;
        self.established
            .verify_mac(&hex::encode(Sha256::digest(bytes)), &self.mac_info(), &mac)
            .map_err(|_| PairingError::Mac)
    }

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
