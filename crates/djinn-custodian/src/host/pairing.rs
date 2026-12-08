// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolling a second machine (persona document D40, phase E5): custody
//! makes and takes each pairing message as bytes and holds the pairing
//! between steps. One pairing at a time. Lock, a profile switch, the
//! deadline, and a response, reveal or code the exchange refuses each drop
//! it; a step asked out of turn leaves it as it is, and so does a bundle
//! that is refused, so the right one can still arrive.

use std::time::{SystemTime, UNIX_EPOCH};

use castellan::custody::wallet::{PersonaMasters as _, load_current_private_epoch};
use custody_wire::PairingStep;
use personae::carry::{ACTION_PRIVATE_READ, DeviceExposure, is_persona_scoped_action};
use personae::{Ed25519PublicKey, IdentityProvider as _, PersonaId, ProfileId};
use sporran::{
    ConfirmedPairing, Paired, PairingAnswer, PairingMessage as _, PairingOffer,
    REMOTE_AUTH_PAIRING_TICKET_SCHEMA_VERSION, RemoteAuthPairingBundle, RemoteAuthPairingResponse,
    RemoteAuthPairingReveal, RemoteAuthPairingTicket, RemoteAuthPairingTicketRequest,
};

use zeroize::Zeroize as _;

use super::{HostCustody, Refusal, identity, storage};
use crate::wallet::documents::system_clock;
use crate::wallet::pairing::{self as acts, refusal};
use crate::wallet::publish;

/// The pairing a custodian holds, by how far it has come.
pub(super) enum Pairing {
    /// First machine: the ticket is out.
    Offered(PairingOffer),
    /// Second machine: the response is out.
    Answered(PairingAnswer),
    /// Both keys are in hand and the owner has not confirmed the code.
    /// `issuing` on the first machine.
    Compared { paired: Paired, issuing: bool },
    /// Second machine: confirmed, waiting for the bundle.
    Confirmed(ConfirmedPairing),
}

impl Pairing {
    fn ticket(&self) -> &RemoteAuthPairingTicket {
        match self {
            Self::Offered(offer) => offer.ticket(),
            Self::Answered(answer) => answer.ticket(),
            Self::Compared { paired, .. } => paired.ticket(),
            Self::Confirmed(pairing) => pairing.ticket(),
        }
    }
}

/// What a step made: the message to carry to the other machine, and the
/// code to compare.
#[derive(Default)]
pub struct Step {
    pub message: Option<Vec<u8>>,
    pub code: Option<String>,
}

/// The most scopes or attenuations a pairing names, and the bytes each and
/// an enrolled profile's display name run to.
const MAX_TERMS: usize = 16;
const MAX_TERM_BYTES: usize = 64;
const MAX_DISPLAY_NAME: usize = 128;

fn now_ms() -> Result<u64, Refusal> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal("clock-behind"))?;
    u64::try_from(now.as_millis()).map_err(|_| Refusal("clock-behind"))
}

/// Why the vault would not take the enrolled profile, by name; the reason
/// goes to stderr.
fn profile(error: personae::IdentityError) -> Refusal {
    match error {
        personae::IdentityError::Backend(reason) => {
            eprintln!("djinn-custodian: profile-refused: {reason}");
            Refusal("profile-refused")
        },
        other => identity(other),
    }
}

impl HostCustody {
    /// The code of the pairing waiting for its owner, if there is one.
    pub fn pairing_code(&self) -> Option<&str> {
        match &self.pairing {
            Some(Pairing::Compared { paired, .. }) => Some(paired.code()),
            _ => None,
        }
    }

    /// Run one pairing step.
    ///
    /// # Errors
    ///
    /// `locked`; `pairing-open` when one is already held; `pairing-step`
    /// for a step out of turn; `pairing-expired` past the deadline (D42);
    /// and each step's own refusals.
    pub fn pairing(&mut self, step: PairingStep) -> Result<Step, Refusal> {
        self.unlocked()?;
        let now = now_ms()?;
        if self
            .pairing
            .as_ref()
            .is_some_and(|held| held.ticket().closed(now))
        {
            self.pairing = None;
            let begins = matches!(
                step,
                PairingStep::Open { .. } | PairingStep::Answer { .. } | PairingStep::Cancel {}
            );
            if !begins {
                return Err(Refusal("pairing-expired"));
            }
        }
        match step {
            PairingStep::Open {
                pair_by_ms,
                expires_at_ms,
                scopes,
                attenuations,
            } => self.pairing_open(now, pair_by_ms, expires_at_ms, scopes, attenuations),
            PairingStep::Answer {
                ticket,
                device_label,
                exposed,
            } => self.pairing_answer(now, &ticket.0, device_label.as_deref(), exposed),
            PairingStep::Accept { response } => self.pairing_accept(now, &response.0),
            PairingStep::Reveal { reveal } => self.pairing_reveal(now, &reveal.0),
            PairingStep::Confirm { code } => self.pairing_confirm(&code),
            PairingStep::Install {
                bundle,
                profile,
                display_name,
            } => self.pairing_install(&bundle.0, &profile, &display_name),
            PairingStep::Cancel {} => {
                self.pairing = None;
                Ok(Step::default())
            },
        }
    }

    /// First machine: a ticket for the open persona, whose master must be
    /// here to sign what the pairing issues.
    fn pairing_open(
        &mut self,
        now: u64,
        pair_by_ms: u64,
        expires_at_ms: u64,
        scopes: Vec<String>,
        attenuations: Vec<String>,
    ) -> Result<Step, Refusal> {
        if self.pairing.is_some() {
            return Err(Refusal("pairing-open"));
        }
        let fits = |terms: &[String]| {
            terms.len() <= MAX_TERMS
                && terms
                    .iter()
                    .all(|term| !term.is_empty() && term.len() <= MAX_TERM_BYTES)
        };
        // What issuing would refuse is refused here, before a code is shown:
        // the grant is a persona's to give and it expires.
        let granted = scopes.iter().any(|scope| is_persona_scoped_action(scope));
        if !granted || !fits(&scopes) || !fits(&attenuations) || expires_at_ms <= pair_by_ms {
            return Err(Refusal("operation-or-scope"));
        }
        if pair_by_ms <= now {
            return Err(Refusal("pairing-expired"));
        }
        let host = self.unlocked()?;
        if !host.holds_master().map_err(identity)? {
            return Err(Refusal("no-master"));
        }
        let persona = PersonaId::for_master(&host.master_public_key().to_bytes());
        if sporran::wallet_store::load_persona_wallet(&self.wallet, persona)
            .map_err(storage)?
            .is_none()
        {
            return Err(Refusal("no-persona"));
        }
        if scopes.iter().any(|scope| scope == ACTION_PRIVATE_READ) {
            let mut epoch = load_current_private_epoch(&self.wallet, persona)
                .map_err(storage)?
                .ok_or(Refusal("no-epoch"))?;
            epoch.epoch_secret.zeroize();
        }
        let offer = PairingOffer::mint(&RemoteAuthPairingTicketRequest {
            issued_at_ms: now,
            pair_by_ms,
            expires_at_ms: Some(expires_at_ms),
            personas: vec![persona],
            scopes,
            attenuations,
        })
        .map_err(refusal)?;
        let message = offer.ticket().to_bytes().map_err(refusal)?;
        self.pairing = Some(Pairing::Offered(offer));
        Ok(Step {
            message: Some(message),
            code: None,
        })
    }

    /// Second machine: this machine's answer to a ticket.
    fn pairing_answer(
        &mut self,
        now: u64,
        ticket: &[u8],
        device_label: Option<&str>,
        exposed: bool,
    ) -> Result<Step, Refusal> {
        if self.pairing.is_some() {
            return Err(Refusal("pairing-open"));
        }
        let host = self.unlocked()?;
        let ticket = RemoteAuthPairingTicket::from_bytes(ticket).map_err(refusal)?;
        // Checked before a label can mint this machine's device identity.
        if ticket.schema_version != REMOTE_AUTH_PAIRING_TICKET_SCHEMA_VERSION {
            return Err(Refusal("pairing-version"));
        }
        if ticket.closed(now) {
            return Err(Refusal("pairing-expired"));
        }
        let persona = acts::persona(&ticket)?;
        // A vault that holds the persona's master has nothing to enrol for.
        if host.persona_master(persona).is_ok() {
            return Err(Refusal("pairing-own-persona"));
        }
        let exposure = match exposed {
            true => DeviceExposure::ExposedEgress,
            false => DeviceExposure::HiddenClient,
        };
        let claims = acts::claims(&self.wallet, persona, device_label, exposure)?;
        let answer = PairingAnswer::new(ticket, claims, now).map_err(refusal)?;
        let message = answer.response().to_bytes().map_err(refusal)?;
        self.pairing = Some(Pairing::Answered(answer));
        Ok(Step {
            message: Some(message),
            code: None,
        })
    }

    /// First machine: the response is in, so the ticket is spent. Whoever
    /// answered gets this one try (D38).
    fn pairing_accept(&mut self, now: u64, response: &[u8]) -> Result<Step, Refusal> {
        let Some(Pairing::Offered(offer)) = self
            .pairing
            .take_if(|held| matches!(held, Pairing::Offered(_)))
        else {
            return Err(Refusal("pairing-step"));
        };
        let response = RemoteAuthPairingResponse::from_bytes(response).map_err(refusal)?;
        let persona = acts::persona(offer.ticket())?;
        let listed = acts::listed(&response, persona)?;
        // The tag must be free before anyone compares a code.
        self.with_signer(|signer| {
            publish::listable(&self.wallet, signer, &listed.tag, listed.key)
        })??;
        let (reveal, paired) = offer.accept(&response, now).map_err(refusal)?;
        let step = Step {
            message: Some(reveal.to_bytes().map_err(refusal)?),
            code: Some(paired.code().to_string()),
        };
        self.pairing = Some(Pairing::Compared {
            paired,
            issuing: true,
        });
        Ok(step)
    }

    /// Second machine: the first machine's key, checked against the
    /// ticket's commitment.
    fn pairing_reveal(&mut self, now: u64, reveal: &[u8]) -> Result<Step, Refusal> {
        let Some(Pairing::Answered(answer)) = self
            .pairing
            .take_if(|held| matches!(held, Pairing::Answered(_)))
        else {
            return Err(Refusal("pairing-step"));
        };
        let reveal = RemoteAuthPairingReveal::from_bytes(reveal).map_err(refusal)?;
        let paired = answer.reveal(&reveal, now).map_err(refusal)?;
        let code = paired.code().to_string();
        self.pairing = Some(Pairing::Compared {
            paired,
            issuing: false,
        });
        Ok(Step {
            message: None,
            code: Some(code),
        })
    }

    /// The owner compared the codes. The first machine lists, issues and
    /// answers the bundle; the second waits for it.
    fn pairing_confirm(&mut self, code: &str) -> Result<Step, Refusal> {
        let Some(Pairing::Compared { paired, issuing }) = self
            .pairing
            .take_if(|held| matches!(held, Pairing::Compared { .. }))
        else {
            return Err(Refusal("pairing-step"));
        };
        // Admission compared the code before the owner was asked; a
        // pairing that changed since is not the one they confirmed.
        if paired.code() != code {
            return Err(Refusal("pairing-code"));
        }
        let confirmed = paired.confirm();
        if !issuing {
            self.pairing = Some(Pairing::Confirmed(confirmed));
            return Ok(Step::default());
        }
        let host = self.unlocked()?;
        let bundle = self.with_signer(|signer| {
            acts::issue(
                &self.wallet,
                signer,
                &confirmed,
                host.as_ref(),
                &system_clock,
            )
        })??;
        Ok(Step {
            message: Some(bundle.to_bytes().map_err(refusal)?),
            code: None,
        })
    }

    /// Second machine: the bundle is checked whole and the profile's id
    /// tried before anything is written. A refusal leaves the pairing held,
    /// so the owner can name another id before the deadline.
    fn pairing_install(
        &mut self,
        bundle: &[u8],
        profile_id: &str,
        display_name: &str,
    ) -> Result<Step, Refusal> {
        let Some(Pairing::Confirmed(confirmed)) = &self.pairing else {
            return Err(Refusal("pairing-step"));
        };
        if display_name.is_empty() || display_name.len() > MAX_DISPLAY_NAME {
            return Err(Refusal("operation-or-scope"));
        }
        let host = self.unlocked()?;
        let bundle = RemoteAuthPairingBundle::from_bytes(bundle).map_err(refusal)?;
        let enrolled = acts::enrolled(&self.wallet, confirmed, &bundle)?;
        let id = ProfileId(profile_id.to_string());
        let master = Ed25519PublicKey::from_bytes(&enrolled.master).map_err(identity)?;
        host.enrollable(&id, master).map_err(profile)?;
        acts::install(&self.wallet, confirmed, &bundle, &enrolled, &system_clock)?;
        host.enroll_profile(&id, display_name, master)
            .map_err(profile)?;
        self.pairing = None;
        Ok(Step::default())
    }
}
