// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use super::*;

impl Core {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn request(
        &mut self,
        session: SessionId,
        id: u64,
        instance: &str,
        generation: u64,
        operation: Operation,
        now: Instant,
        effects: &mut Effects,
    ) -> Option<Outcome> {
        let Some(state) = self.sessions.get(&session) else {
            return Some(Outcome::refused("session-closed"));
        };
        let principal = state.principal.clone();
        let requester = state.peer.clone();
        if self.revoked.contains(&principal.name) {
            effects.close.push(session);
            return Some(Outcome::refused("revoked"));
        }
        if instance != self.instance {
            return Some(Outcome::refused("stale-instance"));
        }
        let generation_free = matches!(operation, Operation::Status {} | Operation::Lock {});
        if self.exhausted && !generation_free {
            return Some(Outcome::refused("generation-exhausted"));
        }
        if !generation_free && generation != self.generation {
            return Some(Outcome::refused("stale-generation"));
        }
        match operation {
            Operation::Status {} => Some(
                self.granted(&principal, |g| matches!(g, Grant::Status))
                    .map_or_else(
                        |r| Outcome::refused(r.0),
                        |_| Outcome::Success {
                            answer: Answer::Status {
                                status: self.status(),
                            },
                        },
                    ),
            ),
            Operation::Lock {} => {
                if let Err(refusal) = self.granted(&principal, |g| matches!(g, Grant::Lock)) {
                    return Some(Outcome::refused(refusal.0));
                }
                let report = self.lock(effects);
                Some(lock_outcome(report))
            },
            Operation::Unlock { passphrase } => Some(self.unlock(&principal, passphrase, now, effects)),
            Operation::Revoke { principal: target } => {
                let (index, consent) =
                    match self.granted(&principal, |g| matches!(g, Grant::Revoke { .. })) {
                        Ok((index, Grant::Revoke { consent })) => (index, consent),
                        Ok(_) => unreachable!("matched a revoke grant"),
                        Err(refusal) => return Some(Outcome::refused(refusal.0)),
                    };
                if !self.config.principals.iter().any(|p| p.name == target) {
                    return Some(Outcome::refused("principal-unknown"));
                }
                let summary: Summary = (
                    "revoke",
                    String::new(),
                    target.clone(),
                    blake3::hash(target.as_bytes()).to_hex().to_string(),
                );
                self.gate(
                    session,
                    id,
                    &principal,
                    requester,
                    index,
                    consent,
                    summary,
                    Deferred::Revoke { principal: target },
                    now,
                    effects,
                )
            },
            operation => {
                // The door's kept keys sign locked or not (persona document D107).
                let kept = matches!(&operation, Operation::SignDerived { source, profile, salt, .. }
                    if self.vault.keeps(*source, profile.as_deref(), &salt.0));
                if self.vault.is_locked()
                    && !kept
                    && !matches!(
                        operation,
                        Operation::Snapshot {}
                            | Operation::WalletPublic {}
                            | Operation::Documents { .. }
                            | Operation::TakePersonaDocument { .. }
                    )
                {
                    return Some(Outcome::refused("locked"));
                }
                let (index, mut consent, summary) = match self.authorize(&principal, &operation) {
                    Ok(found) => found,
                    Err(refusal) => return Some(Outcome::refused(refusal.0)),
                };
                // The unlock that kept a door key consented for it until the
                // next unlock, through any lock between (custody D20, D107).
                if kept && consent == Consent::PerGeneration {
                    consent = Consent::None;
                }
                self.gate(
                    session,
                    id,
                    &principal,
                    requester,
                    index,
                    consent,
                    summary,
                    Deferred::Operation(operation),
                    now,
                    effects,
                )
            },
        }
    }

    pub(super) fn release_grant(
        &self,
        source: Source,
        profile: &str,
        salts: &[Bytes],
        releasable: &dyn Fn(Source, &str, &[u8]) -> Option<(usize, Consent)>,
    ) -> Result<(usize, Consent), Refusal> {
        if salts.is_empty() || salts.len() > MAX_SALTS {
            return Err(Refusal("operation-or-scope"));
        }
        let mut found: Option<(usize, Consent)> = None;
        for salt in salts {
            let (index, consent) =
                releasable(source, profile, &salt.0).ok_or(Refusal("operation-or-scope"))?;
            // Every salt must come under one grant, so one consent covers them.
            if found.is_some_and(|(i, _)| i != index) {
                return Err(Refusal("operation-or-scope"));
            }
            found = Some((index, consent));
        }
        found.ok_or(Refusal("operation-or-scope"))
    }

    /// A grant without namespaces (host, wallet, payload).
    pub(super) fn coarse(
        &self,
        principal: &Principal,
        wanted: impl Fn(&Grant) -> bool,
        summary: Summary,
    ) -> Result<(usize, Consent, Summary), Refusal> {
        let (index, grant) = principal
            .grants
            .iter()
            .enumerate()
            .find(|(_, g)| wanted(g))
            .ok_or(Refusal("operation-denied"))?;
        let consent = match grant {
            Grant::Manage { consent }
            | Grant::Wallet { consent }
            | Grant::Payload { consent }
            | Grant::Unassociated { consent } => *consent,
            _ => Consent::None,
        };
        Ok((index, consent, summary))
    }

    pub(super) fn granted(
        &self,
        principal: &Principal,
        wanted: impl Fn(&Grant) -> bool,
    ) -> Result<(usize, Grant), Refusal> {
        principal
            .grants
            .iter()
            .enumerate()
            .find(|(_, g)| wanted(g))
            .map(|(i, g)| (i, g.clone()))
            .ok_or(Refusal("operation-denied"))
    }
}

mod approval;
