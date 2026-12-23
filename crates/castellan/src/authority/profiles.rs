use personae::recovery_phrase::RecoveryPhrase;

use super::*;
use crate::custody::phrase::seat_new_root;

fn checked(payload: &CreateProfileIntentV1) -> Result<(ProfileId, &str), IdentityIntentError> {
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
    Ok((ProfileId(id.to_string()), display_name))
}

impl<S: IdentityStorage + 'static> PersonaeHost<S> {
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

    pub fn create_profile(
        &self,
        payload: CreateProfileIntentV1,
    ) -> Result<ProfileCreatedReceipt, IdentityIntentError> {
        let (id, display_name) = checked(&payload)?;
        let vault = self.vault.lock().unwrap();
        let profile = roster::create_profile(vault.storage(), &id, display_name)?;
        let profiles = profile_count(vault.storage());
        self.ensure_record(&profile.id, &profile.master.persona_key(), profiles);
        Ok(ProfileCreatedReceipt {
            id: profile.id.0,
            display_name: profile.display_name,
            master_public_fingerprint: format!(
                "blake3:{}",
                blake3::hash(&profile.master.public_key().to_bytes()).to_hex()
            ),
        })
    }

    pub fn seat_persona(
        &self,
        payload: CreateProfileIntentV1,
        phrase: &RecoveryPhrase,
        created: &str,
    ) -> Result<ProfileSwitchReceipt, IdentityIntentError> {
        let (id, display_name) = checked(&payload)?;
        if self.is_locked() {
            return Err(IdentityIntentError::Locked);
        }
        let wallet = self.data_root.as_deref().ok_or(IdentityIntentError::CarryUnavailable)?;
        {
            let vault = self.vault.lock().unwrap();
            seat_new_root(vault.storage(), wallet, &id, display_name, phrase, created)?;
        }
        self.switch_profile(SwitchProfileIntentV1 { profile: id.0 })
    }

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

    pub fn data_root(&self) -> Option<&std::path::Path> {
        self.data_root.as_deref()
    }

    pub fn sign_with_master(&self, message: &[u8]) -> Result<([u8; 32], [u8; 64]), IdentityError> {
        let vault = self.vault.lock().unwrap();
        let master = vault.current_profile()?.master.held()?;
        Ok((
            master.public_key().to_bytes(),
            master.sign(message).to_bytes(),
        ))
    }

    pub fn current_profile_id(&self) -> ProfileId {
        self.vault.lock().unwrap().profile_id().clone()
    }

    pub fn has_profile(&self, id: &ProfileId) -> Result<bool, IdentityError> {
        let vault = self.vault.lock().unwrap();
        Ok(vault
            .storage()
            .list_profiles()?
            .iter()
            .any(|summary| &summary.id == id))
    }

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
                .persona_key()
                == *master
            {
                return Ok(Some(summary.id));
            }
        }
        Ok(None)
    }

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
        self.ensure_record(&profile.id, &profile.master.persona_key(), profiles);
        Ok(())
    }

    pub fn holds_master(&self) -> Result<bool, IdentityError> {
        let vault = self.vault.lock().unwrap();
        Ok(vault.current_profile()?.master.is_held())
    }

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

    pub fn ensure_open_persona_record(&self) {
        let (id, master, profiles) = {
            let vault = self.vault.lock().unwrap();
            match vault.current_profile() {
                Ok(profile) if profile.master.is_held() => {
                    (profile.id.clone(), profile.master.persona_key(), profile_count(vault.storage()))
                },
                _ => return,
            }
        };
        self.ensure_record(&id, &master, profiles);
    }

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
        let selected = vault.profile_id().clone();
        vault.switch_profile(&selected)?;
        let made = match (command, args.first(), &result) {
            ("new-profile", Some(id), Ok(_)) => vault
                .storage()
                .load_profile(&ProfileId(id.clone()))
                .ok()
                .map(|profile| (profile.id.clone(), profile.master.persona_key(), profile_count(vault.storage()))),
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
            if personae::PersonaId::for_master(&profile.master.persona_key().to_bytes()) == persona {
                if let Ok(provider) = profile.master.provider() {
                    return Ok(provider);
                }
            }
        }
        Err(crate::custody::wallet::no_master(persona))
    }
}

fn profile_count<S: IdentityStorage + ?Sized>(storage: &S) -> usize {
    storage.list_profiles().map(|profiles| profiles.len()).unwrap_or(0)
}
