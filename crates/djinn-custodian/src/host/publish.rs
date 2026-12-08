// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The open persona's documents in custody (persona document plan, phase
//! Pub): the host lends its master to `wallet::publish` and never returns
//! it. Unlock brings both documents up to date unprompted (D37).

use custody_wire::contract::DeviceEntry;
use personae::{IdentityProvider as _, PersonaId};

use super::{HostCustody, Refusal, identity, persona_id, storage};
use crate::wallet::documents::{self, Published, system_clock};
use crate::wallet::publish::{self, Documents, Master, Signer};

impl HostCustody {
    /// Run `with` over whoever stands behind the open persona here: its
    /// master, lent for the call, or the master's public key alone (D41).
    pub(super) fn with_signer<T>(&self, with: impl FnOnce(&Signer<'_>) -> T) -> Result<T, Refusal> {
        let host = self.unlocked()?;
        let public_key = host.master_public_key().to_bytes();
        if !host.holds_master().map_err(identity)? {
            return Ok(with(&Signer::Elsewhere(public_key)));
        }
        Ok(with(&Signer::Master(Master {
            public_key,
            derived: &|salt| {
                let key = host.derive_keypair(salt).map_err(identity)?;
                Ok(key.public_key().to_bytes())
            },
            sign: &|hash| Ok(host.sign_with_master(hash).map_err(identity)?.1),
        })))
    }

    /// At unlock (D37). Unlock never waits on this; what was signed or
    /// refused is one line on stderr.
    pub(super) fn publish_at_unlock(&self) {
        let outcome = self
            .with_signer(|signer| publish::at_unlock(&self.wallet, signer, &system_clock))
            .and_then(|outcome| outcome);
        match outcome {
            Ok((Published::Unchanged, Published::Unchanged)) | Err(Refusal("no-persona")) => {},
            Ok((persona, device)) => {
                eprintln!(
                    "djinn-custodian: documents at unlock: persona {persona:?}, device {device:?}"
                );
            },
            Err(refusal) => {
                eprintln!(
                    "djinn-custodian: documents not published at unlock: {}",
                    refusal.0
                );
            },
        }
    }

    /// After a revocation (D50): sign the open persona's document without
    /// the revoked device, now. What that did, by name; a revocation never
    /// fails on it, and another persona's document follows at its unlock.
    pub(super) fn publish_after_revoke(&self) -> &'static str {
        let outcome = self
            .with_signer(|signer| publish::at_unlock(&self.wallet, signer, &system_clock))
            .and_then(|outcome| outcome);
        match outcome {
            Ok((Published::Signed, _)) => "signed",
            Ok((Published::ClockBehind, _)) => "clock-behind",
            Ok((Published::Unchanged, _)) => "unchanged",
            Err(refusal) => refusal.0,
        }
    }

    /// The stored documents of wallet `persona`; absent, the open persona,
    /// or the wallet's only one before the first unlock. Answerable locked.
    ///
    /// # Errors
    ///
    /// `operation-or-scope` for a malformed persona, `persona-unresolved`
    /// when none is named and none is implied, or a storage refusal.
    pub fn documents(&self, persona: Option<&str>) -> Result<Documents, Refusal> {
        let root = self.wallet()?;
        let persona = match (persona, self.known_master) {
            (Some(named), _) => persona_id(named)?,
            (None, Some(master)) => PersonaId::for_master(&master),
            (None, None) => {
                let all = sporran::wallet_store::list_personas(root).map_err(storage)?;
                match all.as_slice() {
                    [only] => *only,
                    _ => return Err(Refusal("persona-unresolved")),
                }
            },
        };
        publish::read(root, persona, !self.is_locked())
    }

    /// Take a persona document an app carried (P3c): whether it replaced
    /// the one held, and whether the one that stands lists this machine
    /// (unknown while locked). Answerable locked.
    ///
    /// # Errors
    ///
    /// As [`documents::take_persona`].
    pub fn take_persona_document(&self, text: &str) -> Result<(bool, Option<bool>), Refusal> {
        let root = self.wallet()?;
        let (master, stored) = documents::take_persona(root, text)?;
        let listed = match self.is_locked() {
            true => None,
            false => documents::lists_this_machine(root, &master)?,
        };
        Ok((stored, listed))
    }

    /// Set this machine's entries in its device document for the open
    /// persona (D34) and answer the documents as they then stand.
    ///
    /// # Errors
    ///
    /// `locked`, then as [`publish::entries`].
    pub fn publish_device_entries(
        &self,
        persona: &str,
        device_label: Option<&str>,
        entries: &[DeviceEntry],
    ) -> Result<Documents, Refusal> {
        let persona = persona_id(persona)?;
        self.with_signer(|signer| {
            let root = &self.wallet;
            publish::entries(root, signer, persona, device_label, entries, &system_clock)
        })?
    }
}
