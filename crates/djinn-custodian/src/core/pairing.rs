// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Pairing's admission (persona document D40, D43): each step comes under
//! the wallet grant, as station grants and device revocation do. Confirming
//! is the exception to that grant's consent: custody asks the owner itself
//! for every pairing, and the petition names the code.

use custody_wire::PairingStep;

use super::*;

impl Core {
    /// The grant that admits a pairing step, its consent and summary.
    pub(super) fn authorize_pairing(
        &self,
        principal: &Principal,
        step: &PairingStep,
    ) -> Result<(usize, Consent, Summary), Refusal> {
        let digest = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
        let current = || self.vault.profile().unwrap_or_default().to_string();
        let none = String::new;
        let summary: Summary = match step {
            PairingStep::Open { scopes, .. } => (
                "pairing-open",
                current(),
                scopes.join(",").chars().take(160).collect(),
                none(),
            ),
            PairingStep::Answer { ticket, .. } => {
                ("pairing-answer", current(), none(), digest(&ticket.0))
            },
            PairingStep::Accept { response } => {
                ("pairing-accept", current(), none(), digest(&response.0))
            },
            PairingStep::Reveal { reveal } => {
                ("pairing-reveal", current(), none(), digest(&reveal.0))
            },
            PairingStep::Confirm { code } => {
                // Refused before the owner is asked about a code nobody holds.
                match self.vault.pairing_code() {
                    Some(held) if held == code => {},
                    Some(_) => return Err(Refusal("pairing-code")),
                    None => return Err(Refusal("pairing-step")),
                }
                ("pairing-confirm", current(), format!("code {code}"), none())
            },
            PairingStep::Install {
                bundle, profile, ..
            } => (
                "pairing-install",
                profile.chars().take(64).collect(),
                none(),
                digest(&bundle.0),
            ),
            PairingStep::Cancel {} => ("pairing-cancel", current(), none(), none()),
        };
        let (index, consent, summary) =
            self.coarse(principal, |g| matches!(g, Grant::Wallet { .. }), summary)?;
        let consent = match step {
            PairingStep::Confirm { .. } => Consent::PerOperation,
            PairingStep::Cancel {} => Consent::None,
            _ => consent,
        };
        Ok((index, consent, summary))
    }

    /// Run one admitted pairing step.
    pub(super) fn perform_pairing(&mut self, step: PairingStep) -> Outcome {
        self.vault.pairing(step).map_or_else(
            |refusal| Outcome::refused(refusal.0),
            |made| Outcome::Success {
                answer: Answer::Pairing {
                    message: made.message.map(Bytes),
                    code: made.code,
                },
            },
        )
    }
}
