use std::path::Path;
use std::sync::Arc;

use castellan::authority::{PersonaeHost, VaultCommandOutput};
use castellan::custody::{IdentityStorage, UnlockMethod};
use custody_wire::contract::PayloadOperation;
use custody_wire::secret::Bytes;
use dramatis::authentication::PassphraseChangeFailureV1;
use dramatis::intents::{CreateProfileIntentV1, SwitchProfileIntentV1};
use castellan_client::custody::{CustodyRefusal, DeviceEntry, EpochKeyRequest, KeySource, PersonaDocuments, ReleasedDeviceKey, ReleasedEpochKey, ReleasedSecret, SharedKeyAct, SharedKeyState, StationGrantRequest, TakenDocument};
use djinn_custodian::wallet::documents::{next_root_time, system_clock};
use djinn_custodian::wallet::publish;
use castellan_client::custody_payload::{PayloadBytes, PayloadOperation as AppPayload, PayloadRequest, PayloadResult};
use dramatis::view::{IdentitySurfaceSnapshot, VaultLockView};
use notochord::permits::{Access, Permit};
use personae::recovery_phrase::RecoveryPhrase;
use personae::{IdentityError, IdentityProvider, InMemoryProvider, PersonaId, ProfileId, RetainedKeys};

use super::{LockHolder, ResidentCustody, SharedKeyEntry, SharedKeyOutcome, VaultOutput, WalletPublic, refusal};
use crate::identity_ui::NativeIdentityUi;

fn failed(error: impl std::fmt::Display) -> CustodyRefusal {
    CustodyRefusal::Failed {
        reason: error.to_string(),
    }
}

fn identity(error: IdentityError) -> CustodyRefusal {
    match error {
        IdentityError::Locked => CustodyRefusal::Locked,
        IdentityError::NoMaster => CustodyRefusal::no_main_key(),
        other => failed(other),
    }
}

struct Holder(Arc<dyn LockHolder>);

impl castellan::lock::VaultLockHolder for Holder {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn key_profile(&self) -> Option<&ProfileId> {
        self.0.key_profile()
    }

    fn lock(&self) {
        self.0.lock()
    }

    fn unlock(&self, vault: &dyn IdentityProvider) -> Result<(), IdentityError> {
        self.0.unlock(vault)
    }
}

fn provider<'a, S: IdentityStorage + 'static>(host: &'a PersonaeHost<S>, source: KeySource, profile: Option<&ProfileId>, wallet_root: Option<&Path>) -> Result<Box<dyn IdentityProvider + 'a>, CustodyRefusal> {
    match source {
        KeySource::Persona => match profile {
            Some(id) if *id != host.current_profile_id() => host.profile_provider(id).map(|p| Box::new(p) as Box<dyn IdentityProvider + 'a>).map_err(identity),
            _ => Ok(Box::new(Borrowed(host))),
        },
        KeySource::Wallet => {
            let root = wallet_root.ok_or(CustodyRefusal::NoWallet)?;
            let seed = castellan::custody::wallet::load_identity_seed(root).map_err(failed)?.ok_or(CustodyRefusal::NoWallet)?;
            Ok(Box::new(InMemoryProvider::from_seed(seed)))
        },
    }
}

fn listed_for_keys<S: IdentityStorage + 'static>(
    host: &PersonaeHost<S>, root: &Path, persona: PersonaId,
) -> Result<(), CustodyRefusal> {
    let named = host.persona_public_key().to_bytes();
    if PersonaId::for_master(&named) != persona {
        return Err(wallet_refusal(djinn_custodian::Refusal("persona-not-open")));
    }
    djinn_custodian::wallet::shared_keys::require_listed(
        root, &named, host.holds_master().map_err(identity)?,
    ).map_err(wallet_refusal)
}

/// A persona's shared keys come from the store its machines keep in step; every other
/// key comes from the main key alone.
fn derived<S: IdentityStorage + 'static>(host: &PersonaeHost<S>, provider: &dyn IdentityProvider, source: KeySource, salt: &[u8]) -> Result<personae::Ed25519Keypair, CustodyRefusal> {
    match host.data_root() {
        Some(root) if source == KeySource::Persona && personae::shared_key::is_shared_salt(salt) => {
            let named = provider.persona_public_key();
            if host.persona_public_key() == named {
                listed_for_keys(host, root, PersonaId::for_master(&named.to_bytes()))?;
            }
            djinn_custodian::wallet::shared_keys::key(root, provider, salt).map_err(wallet_refusal)
        },
        _ => provider.derive_keypair(salt).map_err(identity),
    }
}

struct Borrowed<'a, S: IdentityStorage + 'static>(&'a PersonaeHost<S>);

impl<S: IdentityStorage + 'static> IdentityProvider for Borrowed<'_, S> {
    fn master_public_key(&self) -> personae::Ed25519PublicKey {
        self.0.master_public_key()
    }

    fn persona_public_key(&self) -> personae::Ed25519PublicKey {
        self.0.persona_public_key()
    }

    fn derive_keypair(&self, salt: &[u8]) -> Result<personae::Ed25519Keypair, IdentityError> {
        self.0.derive_keypair(salt)
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<insigne::DerivedKeyAttestation, IdentityError> {
        self.0.attest_derived_key(salt)
    }
}

fn wallet_refusal(code: djinn_custodian::Refusal) -> CustodyRefusal {
    refusal(code.0)
}

fn documents(held: publish::Documents) -> PersonaDocuments {
    PersonaDocuments {
        persona: held.persona,
        devices: held.devices,
        tag: held.tag,
    }
}

impl<S: IdentityStorage + 'static> ResidentCustody for PersonaeHost<S> {
    fn device_label(&self) -> Option<String> {
        PersonaeHost::device_label(self)
    }

    fn name_device(&self, label: Option<String>) {
        PersonaeHost::name_device(self, label);
    }

    fn wallet_dir(&self) -> Option<std::path::PathBuf> {
        self.data_root().map(Path::to_path_buf)
    }

    fn wallet_carry(&self) -> Option<String> {
        self.carry_status()?.reason()
    }

    fn snapshot(&self) -> std::io::Result<IdentitySurfaceSnapshot> {
        PersonaeHost::snapshot(self)
    }

    fn is_locked(&self) -> bool {
        PersonaeHost::is_locked(self)
    }

    fn lock_state(&self) -> tokio::sync::watch::Receiver<VaultLockView> {
        PersonaeHost::lock_state(self)
    }

    fn lock_vault(&self) -> Result<(), String> {
        PersonaeHost::lock_vault(self).map_err(|e| e.to_string())
    }

    fn unlock_with_passphrase(&self, passphrase: &[u8]) -> Result<(), String> {
        self.unlock_vault(UnlockMethod::Passphrase(passphrase)).map_err(|e| e.to_string())
    }

    fn unlock_with_presence(&self, ui: &dyn NativeIdentityUi) -> Option<Result<(), String>> {
        let proof = ui.verify_presence().ok().flatten()?;
        Some(self.unlock_vault(UnlockMethod::OsPresence(proof)).map_err(|e| e.to_string()))
    }

    fn register_lock_holder(&self, holder: Arc<dyn LockHolder>) {
        PersonaeHost::register_lock_holder(self, Arc::new(Holder(holder)));
    }

    fn retained_keys(&self, salts: &[Vec<u8>]) -> Result<Arc<RetainedKeys>, IdentityError> {
        PersonaeHost::retained_keys(self, salts)
    }

    fn current_profile_id(&self) -> ProfileId {
        PersonaeHost::current_profile_id(self)
    }

    fn has_profile(&self, profile: &ProfileId) -> Result<bool, IdentityError> {
        PersonaeHost::has_profile(self, profile)
    }

    fn apply_intent(&self, intent: &str, payload: &[u8]) -> Result<(), String> {
        PersonaeHost::apply_intent(self, intent, payload).map(|_| ()).map_err(|e| e.to_string())
    }

    fn switch_profile(&self, intent: SwitchProfileIntentV1) -> Result<(), String> {
        PersonaeHost::switch_profile(self, intent).map(|_| ()).map_err(|e| e.to_string())
    }

    fn create_profile(&self, intent: CreateProfileIntentV1) -> Result<(), String> {
        PersonaeHost::create_profile(self, intent).map(|_| ()).map_err(|e| e.to_string())
    }

    fn seat_persona(&self, profile: &ProfileId, display_name: &str, phrase: &RecoveryPhrase) -> Result<[u8; 32], CustodyRefusal> {
        let root = self.data_root().ok_or(CustodyRefusal::NoWallet)?;
        let persona = phrase.keypair().public_key().to_bytes();
        let created = next_root_time(root, PersonaId::for_master(&persona)).map_err(wallet_refusal)?;
        let named = CreateProfileIntentV1 { id: profile.0.clone(), display_name: display_name.into() };
        PersonaeHost::seat_persona(self, named, phrase, &created).map_err(|error| CustodyRefusal::Refused { reason: error.to_string() })?;
        Ok(persona)
    }

    fn persona_keys(&self, profile: Option<&ProfileId>) -> Result<super::PersonaKeys, CustodyRefusal> {
        let provider = provider(self, KeySource::Persona, profile, self.data_root())?;
        Ok(super::PersonaKeys { root: provider.master_public_key().to_bytes(), persona: provider.persona_public_key().to_bytes() })
    }

    fn release(&self, source: KeySource, profile: Option<&ProfileId>, salts: &[Vec<u8>]) -> Result<([u8; 32], Vec<ReleasedSecret>), CustodyRefusal> {
        let root = provider(self, source, profile, self.data_root())?;
        let master = root.master_public_key().to_bytes();
        let secrets = salts
            .iter()
            .map(|salt| {
                Ok(ReleasedSecret {
                    secret: derived(self, &*root, source, salt)?.to_seed(),
                    salt: salt.clone(),
                })
            })
            .collect::<Result<_, CustodyRefusal>>()?;
        Ok((master, secrets))
    }

    fn attest(&self, source: KeySource, profile: Option<&ProfileId>, salt: &[u8]) -> Result<insigne::DerivedKeyAttestation, CustodyRefusal> {
        provider(self, source, profile, self.data_root())?.attest_derived_key(salt).map_err(identity)
    }

    fn sign(&self, source: KeySource, profile: Option<&ProfileId>, salt: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal> {
        let provider = provider(self, source, profile, self.data_root())?;
        let key = derived(self, &*provider, source, salt)?;
        Ok((key.public_key().to_bytes(), key.sign(message).to_bytes().to_vec()))
    }

    fn sign_delegation(&self, audience: &str, salt: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal> {
        self.sign_named_delegation(&self.current_profile_id(), audience, salt, message)
    }

    fn sign_named_delegation(&self, profile: &ProfileId, audience: &str, salt: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal> {
        let provider = provider(self, KeySource::Persona, Some(profile), self.data_root())?;
        djinn_custodian::delegation::check(audience, &provider.master_public_key().to_bytes(), salt, message)
            .map_err(|e| super::refusal(e.0))?;
        let key = provider.derive_keypair(salt).map_err(identity)?;
        Ok((key.public_key().to_bytes(), key.sign(message).to_bytes().to_vec()))
    }

    fn root_public_key(&self, source: KeySource, profile: Option<&ProfileId>) -> Result<[u8; 32], CustodyRefusal> {
        provider(self, source, profile, self.data_root()).map(|p| p.master_public_key().to_bytes())
    }

    fn vault_command(&self, profile: &ProfileId, command: &str, args: &[String]) -> Result<VaultOutput, CustodyRefusal> {
        match PersonaeHost::vault_command(self, profile, command, args) {
            Ok(VaultCommandOutput::Text(text)) => Ok(VaultOutput::Text(text)),
            Ok(VaultCommandOutput::Enrollment { target, script, confirmation }) => Ok(VaultOutput::Enrollment { target, script, confirmation }),
            Err(castellan::authority::IdentityIntentError::Locked) => Err(CustodyRefusal::Locked),
            Err(other) => Err(CustodyRefusal::Refused { reason: other.to_string() }),
        }
    }

    fn change_passphrase(&self, old: &[u8], new: &[u8]) -> Result<(), PassphraseChangeFailureV1> {
        use castellan::custody::PassphraseChangeError as E;
        PersonaeHost::change_passphrase(self, old, new).map_err(|e| match e {
            E::Locked => PassphraseChangeFailureV1::Locked,
            E::Unsupported => PassphraseChangeFailureV1::Unsupported,
            E::IncorrectCurrent => PassphraseChangeFailureV1::CurrentPassphraseRejected,
            E::InvalidNew => PassphraseChangeFailureV1::InvalidNewPassphrase,
            E::Storage => PassphraseChangeFailureV1::StorageFailure,
        })
    }

    fn device_carrier_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<ReleasedDeviceKey, CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        let key = djinn_custodian::wallet::device_carrier_key(wallet_root, persona, device_label, label).map_err(wallet_refusal)?;
        Ok(ReleasedDeviceKey { public_key: key.public_key().to_bytes(), seed: key.to_seed() })
    }

    fn device_agreement_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<ReleasedDeviceKey, CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        let key = djinn_custodian::wallet::device_agreement(wallet_root, persona, device_label, label).map_err(wallet_refusal)?;
        Ok(ReleasedDeviceKey { public_key: key.public_key(), seed: *key.secret() })
    }

    fn device_author_key(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8]) -> Result<[u8; 32], CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        let author = djinn_custodian::wallet::device_author(wallet_root, persona, device_label, label).map_err(wallet_refusal)?;
        Ok(author.public_key().to_bytes())
    }

    fn device_author_sign(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        let author = djinn_custodian::wallet::device_author(wallet_root, persona, device_label, label).map_err(wallet_refusal)?;
        Ok((author.public_key().to_bytes(), author.sign(message).to_bytes().to_vec()))
    }

    fn shared_data_permit(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, label: &[u8], access: Access) -> Result<Permit, CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        let refused = |reason| wallet_refusal(djinn_custodian::Refusal(reason));
        if persona != PersonaId::for_master(&self.persona_public_key().to_bytes()) {
            return Err(refused("persona-not-open"));
        }
        if !self.holds_master().map_err(|_| refused("identity-refused"))? {
            return Err(refused("no-master"));
        }
        let derive = |salt: &[u8]| IdentityProvider::derive_keypair(self, salt).map_err(|_| djinn_custodian::Refusal("identity-refused"));
        let bytes = djinn_custodian::wallet::shared_data::first_permit(wallet_root, persona, device_label, label, access, derive).map_err(wallet_refusal)?;
        Permit::from_bytes(&bytes).map_err(|_| refused("identity-refused"))
    }

    fn shared_key(&self, profile: Option<&ProfileId>, salt: &[u8], act: &SharedKeyAct) -> Result<SharedKeyState, CustodyRefusal> {
        let root = self.data_root().ok_or(CustodyRefusal::NoWallet)?;
        let provider = provider(self, KeySource::Persona, profile, Some(root))?;
        let named = provider.persona_public_key();
        if self.persona_public_key() == named {
            listed_for_keys(self, root, PersonaId::for_master(&named.to_bytes()))?;
        }
        let act = super::remote::shared_key::wire_act(act);
        let (public_key, rivals, login) = djinn_custodian::wallet::shared_keys::act(root, &*provider, salt, &act).map_err(wallet_refusal)?;
        Ok(super::remote::shared_key::answer(public_key, rivals, login))
    }

    fn shared_keys(&self, wallet_root: &Path, persona: PersonaId) -> Result<Vec<SharedKeyEntry>, CustodyRefusal> {
        if self.is_locked() {
            return Err(CustodyRefusal::Locked);
        }
        listed_for_keys(self, wallet_root, persona)?;
        djinn_custodian::wallet::shared_keys::list(wallet_root, persona).map_err(wallet_refusal)
    }

    fn take_shared_key(&self, wallet_root: &Path, persona: PersonaId, copy: &[u8]) -> Result<SharedKeyOutcome, CustodyRefusal> {
        if self.is_locked() {
            return Err(CustodyRefusal::Locked);
        }
        listed_for_keys(self, wallet_root, persona)?;
        djinn_custodian::wallet::shared_keys::take(wallet_root, persona, copy).map_err(wallet_refusal)
    }

    fn documents(&self, wallet_root: &Path, persona: Option<PersonaId>) -> Result<PersonaDocuments, CustodyRefusal> {
        let named = self.persona_public_key().to_bytes();
        let persona = persona.unwrap_or_else(|| PersonaId::for_master(&named));
        publish::read(wallet_root, persona, !PersonaeHost::is_locked(self)).map(documents).map_err(wallet_refusal)
    }

    fn take_persona_document(&self, wallet_root: &Path, document: &str) -> Result<TakenDocument, CustodyRefusal> {
        use djinn_custodian::wallet::documents::{lists_this_machine, take_persona};
        let (master, stored) = take_persona(wallet_root, document).map_err(wallet_refusal)?;
        let listed = match PersonaeHost::is_locked(self) {
            true => None,
            false => lists_this_machine(wallet_root, &master).map_err(wallet_refusal)?,
        };
        Ok(TakenDocument { stored, listed })
    }

    fn publish_device_entries(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, entries: &[DeviceEntry]) -> Result<PersonaDocuments, CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        let refused = |_| djinn_custodian::Refusal("identity-refused");
        let public_key = IdentityProvider::master_public_key(self).to_bytes();
        let derived = |salt: &[u8]| IdentityProvider::derive_keypair(self, salt).map(|key| key.public_key().to_bytes()).map_err(refused);
        let sign = |hash: &[u8; 64]| self.sign_with_master(hash).map(|signed| signed.1).map_err(refused);
        let signer = match self.holds_master() {
            Ok(false) => publish::Signer::Elsewhere(public_key),
            _ => publish::Signer::Master(publish::Master { public_key, persona: self.persona_public_key().to_bytes(), derived: &derived, sign: &sign }),
        };
        let entries = super::wire_entries(entries);
        publish::entries(wallet_root, &signer, persona, device_label, &entries, &system_clock).map(documents).map_err(wallet_refusal)
    }

    fn epoch_keys(&self, wallet_root: &Path, persona: PersonaId, device_label: Option<&str>, requests: &[EpochKeyRequest]) -> Result<Vec<ReleasedEpochKey>, CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        let wire: Vec<_> = requests
            .iter()
            .map(|r| custody_wire::EpochKeyRequest {
                context: r.context.clone(),
                device_bound: r.device_bound,
                public_only: r.public_only,
            })
            .collect();
        let keys = djinn_custodian::wallet::epoch_keys(wallet_root, persona, device_label, &wire).map_err(wallet_refusal)?;
        keys.into_iter()
            .zip(requests)
            .map(|(key, request)| {
                Ok(ReleasedEpochKey {
                    request: request.clone(),
                    key: <[u8; 32]>::try_from(key.key.expose()).map_err(failed)?,
                })
            })
            .collect()
    }

    fn station_grant(&self, wallet_root: &Path, request: &StationGrantRequest, issuer: [u8; 32]) -> Result<personae::carry::DeviceGrantSet, CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        let wire = djinn_custodian::wallet::StationGrantWire {
            device_id: request.device_id,
            station_ed25519_public_key: request.station_ed25519_public_key,
            label: request.label.clone(),
            issued_at_ms: request.issued_at_ms,
            expires_at_ms: request.expires_at_ms,
        };
        djinn_custodian::wallet::station_grant(wallet_root, &wire, issuer, self).map_err(|reason| match reason.as_str() {
            "no-wallet" => CustodyRefusal::NoWallet,
            _ => CustodyRefusal::Refused { reason },
        })
    }

    fn revoke_device(&self, wallet_root: &Path, device: uuid::Uuid) -> Result<personae::carry::RemoteAuthRevocationOutcome, CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        djinn_custodian::wallet::revoke_device(wallet_root, device, self).map_err(failed)
    }

    fn roster_device_id(&self, wallet_root: &Path) -> Result<Option<uuid::Uuid>, CustodyRefusal> {
        if PersonaeHost::is_locked(self) {
            return Err(CustodyRefusal::Locked);
        }
        if wallet_root.as_os_str().is_empty() {
            return Ok(None);
        }
        djinn_custodian::wallet::roster_device_id(wallet_root)
            .map(|device_id| device_id.map(|id| *id.as_uuid()))
            .map_err(wallet_refusal)
    }

    fn wallet_public(&self, wallet_root: &Path) -> Result<WalletPublic, CustodyRefusal> {
        Ok(WalletPublic {
            personas: sporran::wallet_store::list_personas(wallet_root).map_err(failed)?,
            roster: sporran::wallet_store::load_device_roster(wallet_root).map_err(failed)?,
        })
    }

    fn payload(&self, wallet_root: &Path, persona: PersonaId, request: PayloadRequest, scope: Vec<u8>) -> Result<PayloadResult, CustodyRefusal> {
        let (operation, sealing) = match request.operation {
            AppPayload::Seal { bytes } => (PayloadOperation::Seal { bytes: Bytes(bytes.0) }, true),
            AppPayload::Unseal { bytes, marker } => (
                PayloadOperation::Unseal {
                    bytes: Bytes(bytes.0),
                    marker: serde_json::to_value(marker).map_err(failed)?,
                },
                false,
            ),
        };
        let hash = request.content_hash;
        let (bytes, marker) = self
            .with_current_profile_authority(&request.profile, &request.master, || djinn_custodian::wallet::payload(wallet_root, persona, &hash, &scope, &operation))
            .map_err(identity)?
            .map_err(wallet_refusal)?;
        Ok(match (sealing, marker) {
            (true, Some(marker)) => PayloadResult::Sealed {
                bytes: PayloadBytes(bytes),
                marker: serde_json::from_value(marker).map_err(failed)?,
            },
            _ => PayloadResult::Clear { bytes: PayloadBytes(bytes) },
        })
    }
}
