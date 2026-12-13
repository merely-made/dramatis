// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use super::*;

impl<S: IdentityStorage + 'static> PersonaeHost<S> {
    /// Switch the resident vault to another persona, live.
    ///
    /// Everything sharing the vault follows from its next operation, with no
    /// restart anywhere. The choice is then remembered beside the vault so the rest
    /// of the family opens on it too; a host with no on-disk vault switches
    /// without remembering, and the receipt says which happened.
    pub fn switch_profile(
        &self,
        payload: SwitchProfileIntentV1,
    ) -> Result<ProfileSwitchReceipt, IdentityIntentError> {
        let id = ProfileId(payload.profile);
        {
            let mut vault = self.vault.lock().unwrap();
            vault.switch_profile(&id)?;
            self.lock.generation.fetch_add(1, Ordering::SeqCst);
        }
        self.ensure_open_persona_record();
        // The kept sets follow the persona now speaking.
        let salts: Vec<Vec<Vec<u8>>> = self
            .retained
            .lock()
            .unwrap()
            .iter()
            .map(|kept| kept.salts())
            .collect();
        for set in salts {
            if let Err(error) = self.retained_keys(&set) {
                tracing::warn!(%error, "kept keys not recaptured after the switch");
            }
        }
        let remembered = match &self.vault_dir {
            Some(dir) => match roster::remember_profile(dir, &id) {
                Ok(()) => true,
                // The switch itself succeeded; a choice that could not be
                // written is worth saying, not worth unwinding.
                Err(error) => {
                    tracing::warn!(%error, profile = %id.0, "switched without remembering");
                    false
                },
            },
            None => false,
        };
        Ok(ProfileSwitchReceipt {
            profile: id.0,
            remembered,
        })
    }

    /// Mint a persona in the vault.
    ///
    /// **Does not switch to it.** Creating an identity and becoming it are
    /// separate decisions: a persona minted for another device or another
    /// purpose is not one the user is necessarily adopting, and the new card
    /// carries the ordinary switch action for when they are.
    ///
    /// The id is constrained rather than sanitized. It reaches a filename in
    /// `owner_settings::settings_path`, which replaces anything unsafe with
    /// `_`; accepting `a/b` here would mean it and `a_b` silently share one
    /// settings file. Refusing at the point of creation is the only place that
    /// cannot be worked around later.
    pub fn create_profile(
        &self,
        payload: CreateProfileIntentV1,
    ) -> Result<ProfileCreatedReceipt, IdentityIntentError> {
        let id = payload.id.trim();
        if id.is_empty()
            || id.chars().count() > 64
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(IdentityIntentError::InvalidProfileId);
        }
        let display_name = payload.display_name.trim();
        if display_name.is_empty()
            || display_name.chars().count() > 256
            || display_name.chars().any(char::is_control)
        {
            return Err(IdentityIntentError::InvalidProfileName);
        }
        // `roster::create_profile` refuses a taken id, which is the guard that
        // matters: minting over a persona would replace its master key and
        // every certificate rooted on it.
        let vault = self.vault.lock().unwrap();
        let profile =
            roster::create_profile(vault.storage(), &ProfileId(id.to_string()), display_name)?;
        let profiles = profile_count(vault.storage());
        self.ensure_record(&profile.id, &profile.master.public_key(), profiles);
        Ok(ProfileCreatedReceipt {
            id: profile.id.0,
            display_name: profile.display_name,
            master_public_fingerprint: format!(
                "blake3:{}",
                blake3::hash(&profile.master.public_key().to_bytes()).to_hex()
            ),
        })
    }

    /// Execute a resident act while profile authority and vault lock are stable.
    /// The callback must never prompt or wait for user input.
    pub fn with_profile_authority<R>(
        &self,
        profile: &ProfileId,
        act: impl FnOnce() -> R,
    ) -> Result<R, IdentityError> {
        let vault = self.vault.lock().unwrap();
        vault.current_profile()?;
        vault.storage().load_profile(profile)?;
        Ok(act())
    }

    /// A bounded content operation admitted to the currently selected profile.
    /// Lock and profile switching wait for the operation to finish. The callback
    /// must not call back into this host, prompt, or perform network operations.
    pub fn with_current_profile_authority<R>(
        &self,
        profile: &ProfileId,
        expected_master: &[u8; 32],
        act: impl FnOnce() -> R,
    ) -> Result<R, IdentityError> {
        let vault = self.vault.lock().unwrap();
        let current = vault.current_profile()?;
        if vault.profile_id() != profile
            || current.master.public_key().to_bytes() != *expected_master
        {
            return Err(IdentityError::Backend(
                "retained-content profile changed".into(),
            ));
        }
        Ok(act())
    }

    /// The wallet and carry data root this host was composed with.
    pub fn data_root(&self) -> Option<&std::path::Path> {
        self.data_root.as_deref()
    }

    /// Sign `message` with the open persona's master under the host's lock.
    /// Only the independent custodian calls this, after its own consent; no
    /// master seed is returned.
    pub fn sign_with_master(&self, message: &[u8]) -> Result<([u8; 32], [u8; 64]), IdentityError> {
        let vault = self.vault.lock().unwrap();
        let master = vault.current_profile()?.master.held()?;
        Ok((
            master.public_key().to_bytes(),
            master.sign(message).to_bytes(),
        ))
    }

    /// The persona currently spoken as.
    pub fn current_profile_id(&self) -> ProfileId {
        self.vault.lock().unwrap().profile_id().clone()
    }

    /// Whether the vault holds a persona `id`.
    pub fn has_profile(&self, id: &ProfileId) -> Result<bool, IdentityError> {
        let vault = self.vault.lock().unwrap();
        Ok(vault
            .storage()
            .list_profiles()?
            .iter()
            .any(|summary| &summary.id == id))
    }

    /// The persona whose master is `master`, if any. Refused while Locked.
    pub fn profile_holding(
        &self,
        master: &Ed25519PublicKey,
    ) -> Result<Option<ProfileId>, IdentityError> {
        if self.is_locked() {
            return Err(IdentityError::Locked);
        }
        let vault = self.vault.lock().unwrap();
        for summary in vault.storage().list_profiles()? {
            if vault
                .storage()
                .load_profile(&summary.id)?
                .master
                .public_key()
                == *master
            {
                return Ok(Some(summary.id));
            }
        }
        Ok(None)
    }

    /// Place an existing master in the vault as persona `id`, key unchanged,
    /// without switching to it: an application's own identity adopted into
    /// custody (dramatis D13). Refuses a taken id, as `create_profile` does.
    pub fn import_profile(
        &self,
        id: &ProfileId,
        display_name: &str,
        master: Ed25519Keypair,
    ) -> Result<(), IdentityError> {
        if self.is_locked() {
            return Err(IdentityError::Locked);
        }
        let vault = self.vault.lock().unwrap();
        let profile = roster::import_profile(vault.storage(), id, display_name, master)?;
        let profiles = profile_count(vault.storage());
        self.ensure_record(&profile.id, &profile.master.public_key(), profiles);
        Ok(())
    }

    /// Whether the open profile holds its persona's master, or only stands
    /// for a persona whose master is on another machine (D41).
    ///
    /// # Errors
    ///
    /// [`IdentityError::Locked`] while locked.
    pub fn holds_master(&self) -> Result<bool, IdentityError> {
        let vault = self.vault.lock().unwrap();
        Ok(matches!(
            vault.current_profile()?.master,
            ProfileMaster::Held(_)
        ))
    }

    /// Make the profile that stands here for a persona whose master is on
    /// another machine (D41), without switching to it. Its wallet persona
    /// record is the one its enrolment installed, never a fresh one.
    ///
    /// # Errors
    ///
    /// [`IdentityError::Locked`], an id that is not a profile id, or
    /// [`roster::enroll_profile`]'s refusals.
    pub fn enroll_profile(
        &self,
        id: &ProfileId,
        display_name: &str,
        persona_master: Ed25519PublicKey,
    ) -> Result<(), IdentityError> {
        self.enrollable(id, persona_master)?;
        let vault = self.vault.lock().unwrap();
        roster::enroll_profile(vault.storage(), id, display_name, persona_master).map(|_| ())
    }

    /// Whether [`Self::enroll_profile`] would take `id` for
    /// `persona_master`, writing nothing.
    ///
    /// # Errors
    ///
    /// As [`Self::enroll_profile`].
    pub fn enrollable(
        &self,
        id: &ProfileId,
        persona_master: Ed25519PublicKey,
    ) -> Result<(), IdentityError> {
        if self.is_locked() {
            return Err(IdentityError::Locked);
        }
        let valid = !id.0.is_empty()
            && id.0.chars().count() <= 64
            && id
                .0
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !valid {
            return Err(IdentityError::Backend("not a profile id".into()));
        }
        let vault = self.vault.lock().unwrap();
        roster::enrollable(vault.storage(), id, persona_master).map(|_| ())
    }

    /// Make the open profile's wallet persona record if it has none (D22).
    /// Done at every open; a second time changes nothing. A profile whose
    /// master is elsewhere has the record its enrolment installed (D41).
    pub fn ensure_open_persona_record(&self) {
        let (id, master, profiles) = {
            let vault = self.vault.lock().unwrap();
            match vault.current_profile() {
                Ok(profile) if matches!(profile.master, ProfileMaster::Held(_)) => {
                    (profile.id.clone(), profile.master.public_key(), profile_count(vault.storage()))
                },
                _ => return,
            }
        };
        self.ensure_record(&id, &master, profiles);
    }

    /// Make `profile`'s wallet persona record in this host's wallet, first
    /// looking for an old persona to carry (D25). A refusal (no sealed store,
    /// a locked wallet) is logged and retried at the next open, so the
    /// profile itself is never refused for it.
    fn ensure_record(&self, profile: &ProfileId, master: &Ed25519PublicKey, profiles: usize) {
        let Some(wallet) = &self.data_root else {
            return;
        };
        match crate::custody::wallet::carry_or_fresh(wallet, &self.old_wallets, profiles, master) {
            Ok(status) => {
                if let Some(reason) = status.reason() {
                    tracing::info!(profile = %profile.0, "{reason}");
                }
                *self.carry.lock().unwrap() = Some(status);
            },
            Err(error) => {
                use crate::custody::wallet::{CarryStatus, WalletSecretRefusal};
                let reason = match WalletSecretRefusal::of(&error) {
                    Some(WalletSecretRefusal::NoSealedStore { .. }) =>
                        "The vault opened, but the wallet has no open sealed store for its identity. Unlocking the vault alone does not open the wallet.",
                    Some(WalletSecretRefusal::LegacyRaw { .. }) =>
                        "The wallet contains a legacy secret that must be sealed before use.",
                    None => "The wallet record could not be prepared. Check the custodian log.",
                };
                *self.carry.lock().unwrap() = Some(CarryStatus::RecordUnavailable { reason });
                tracing::warn!(%error, profile = %profile.0, "wallet persona record not made");
            },
        }
    }

    /// Run the terminal vault command inside the host's lock boundary.
    /// No storage is reopened and no secret is returned to the application.
    pub fn vault_command(
        &self,
        profile: &ProfileId,
        command: &str,
        args: &[String],
    ) -> Result<VaultCommandOutput, IdentityIntentError> {
        let mut vault = self.vault.lock().unwrap();
        if vault.is_locked() {
            return Err(IdentityIntentError::Locked);
        }
        let valid_id = |id: &str| {
            !id.is_empty()
                && id.chars().count() <= 64
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        };
        // New names follow the native create intent. Existing profile ids
        // remain addressable, including names created by older CLI versions.
        if command == "new-profile" && args.first().is_some_and(|id| !valid_id(id)) {
            return Err(IdentityIntentError::InvalidProfileId);
        }
        let mut output = Vec::new();
        let result = crate::custody::vault_commands::execute(
            vault.storage(),
            profile,
            &format!("{:?}", self.protection),
            command,
            args,
            &mut output,
        );
        // Slot changes must be visible live, not just at the next restart.
        let selected = vault.profile_id().clone();
        vault.switch_profile(&selected)?;
        let made = match (command, args.first(), &result) {
            ("new-profile", Some(id), Ok(_)) => vault
                .storage()
                .load_profile(&ProfileId(id.clone()))
                .ok()
                .map(|profile| (profile.id.clone(), profile.master.public_key(), profile_count(vault.storage()))),
            _ => None,
        };
        drop(vault);
        if let Some((id, master, profiles)) = made {
            self.ensure_record(&id, &master, profiles);
        }
        match result.map_err(IdentityIntentError::VaultCommand)? {
            Some(enrollment) => Ok(VaultCommandOutput::Enrollment {
                target: enrollment.target,
                script: enrollment.script,
                confirmation: enrollment.confirmation,
            }),
            None => String::from_utf8(output)
                .map(VaultCommandOutput::Text)
                .map_err(|error| IdentityIntentError::VaultCommand(error.to_string())),
        }
    }

    /// Mint a user certificate for `public_key` with `profile`'s persona CA.
    /// The CA key is derived and used inside this call; only the certificate
    /// leaves (custody D20). Limits: twelve hours, the face's principals.
    #[cfg(feature = "ssh-ca")]
    pub fn mint_ssh_certificate(
        &self,
        profile: &ProfileId,
        public_key: &str,
        principals: &[String],
        valid_for_secs: u64,
    ) -> Result<String, crate::custody::ssh_mint::MintRefusal> {
        use crate::custody::ssh_mint::{MintRefusal, mint_for_request};
        let vault = self.vault.lock().unwrap();
        if vault.is_locked() {
            return Err(MintRefusal::Locked);
        }
        let profile = vault
            .storage()
            .load_profile(profile)
            .map_err(|e| MintRefusal::Other(e.to_string()))?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_millis() as u64);
        mint_for_request(
            &profile,
            public_key,
            principals,
            valid_for_secs,
            &personae::enroll::local_host_name(),
            now_ms,
        )
    }

    /// A provider for persona `id` without switching to it, for an
    /// application that speaks as a persona of its own (D13). Refused while
    /// Locked; it lives only as long as the caller's act.
    pub fn profile_provider(
        &self,
        id: &ProfileId,
    ) -> Result<personae::InMemoryProvider, IdentityError> {
        if self.is_locked() {
            return Err(IdentityError::Locked);
        }
        let vault = self.vault.lock().unwrap();
        vault.storage().load_profile(id)?.master.provider()
    }

    /// Apply one typed action a card offered (graphshell's
    /// `identity_projection`, names in [`dramatis::intents`]).
    pub fn apply_intent(
        &self,
        intent: &str,
        payload: &[u8],
    ) -> Result<IdentityIntentOutcome, IdentityIntentError> {
        match intent {
            DEVICE_REVOKE_INTENT => {
                let payload: RevokeDeviceIntentV1 = dramatis::intents::decode_payload(payload)?;
                self.revoke_device(payload)
                    .map(IdentityIntentOutcome::DeviceRevocation)
            },
            PROFILE_SWITCH_INTENT => {
                let payload: SwitchProfileIntentV1 = dramatis::intents::decode_payload(payload)?;
                self.switch_profile(payload)
                    .map(IdentityIntentOutcome::ProfileSwitch)
            },
            PROFILE_CREATE_INTENT => {
                let payload: CreateProfileIntentV1 = dramatis::intents::decode_payload(payload)?;
                self.create_profile(payload)
                    .map(IdentityIntentOutcome::ProfileCreated)
            },
            VAULT_LOCK_INTENT => {
                let _: LockVaultIntentV1 = dramatis::intents::decode_payload(payload)?;
                self.lock_vault()?;
                Ok(IdentityIntentOutcome::VaultLocked)
            },
            VAULT_UNLOCK_INTENT => Err(IdentityIntentError::UnlockNativeOnly),
            _ => Err(IdentityIntentError::UnknownIntent),
        }
    }
}

/// The vault's profile masters, each the persona its key computes (D21,
/// D23). Refused while Locked: no certificate or revocation is signed then.
impl<S: IdentityStorage + 'static> crate::custody::wallet::PersonaMasters for PersonaeHost<S> {
    fn persona_master(
        &self,
        persona: personae::PersonaId,
    ) -> std::io::Result<personae::InMemoryProvider> {
        let refused = |error: IdentityError| std::io::Error::other(error.to_string());
        if self.is_locked() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "locked",
            ));
        }
        let vault = self.vault.lock().unwrap();
        for summary in vault.storage().list_profiles().map_err(refused)? {
            let profile = vault.storage().load_profile(&summary.id).map_err(refused)?;
            if personae::PersonaId::for_master(&profile.master.public_key().to_bytes()) == persona {
                // A profile whose master is elsewhere signs nothing (D41).
                if let Ok(provider) = profile.master.provider() {
                    return Ok(provider);
                }
            }
        }
        Err(crate::custody::wallet::no_master(persona))
    }
}

/// How many profiles the vault holds; an unreadable list counts as none.
fn profile_count<S: IdentityStorage + ?Sized>(storage: &S) -> usize {
    storage.list_profiles().map(|profiles| profiles.len()).unwrap_or(0)
}
