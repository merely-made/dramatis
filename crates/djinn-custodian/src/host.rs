use std::path::{Path, PathBuf};
use std::sync::Arc;

use castellan::authority::{IdentityIntentError, PersonaeHost, VaultCommandOutput};
use castellan::custody::bootstrap::{self, PASSPHRASE_VAULT_FILE, Unlock};
use castellan::custody::{AUTO_UNLOCK_ROOT_FILE, IdentityStorage, IdentityVault, UnlockMethod};
use custody_wire::contract::{EpochKeyRequest, PayloadOperation, ReleasedEpochKey, Source};
use custody_wire::secret::Bytes;
use custody_wire::AttestationParts;
use dramatis::intents::CreateProfileIntentV1;
use dramatis::view::{CarryView, IdentitySurfaceSnapshot, VaultLockView, VaultProtectionView, VaultView};
use personae::recovery_phrase::RecoveryPhrase;
use personae::{Ed25519Keypair, IdentityProvider, InMemoryProvider, PersonaId, ProfileId};
use zeroize::Zeroizing;

use crate::Refusal;
use crate::wallet::documents;

mod device;
mod pairing;
mod publish;
mod refresh;
mod shared_data;
mod unassociated;

pub use pairing::Step as PairingMade;

pub use crate::wallet::publish::Documents;

type Host = PersonaeHost<Box<dyn IdentityStorage>>;

pub struct Released {
    pub salt: Vec<u8>,
    pub secret: Zeroizing<[u8; 32]>,
}

pub struct Signed {
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
    pub attestation: Option<AttestationParts>,
}

pub enum CommandOutput {
    Text(String),
    Enrollment { target: String, script: String, confirmation: String },
}

pub struct HostCustody {
    directory: PathBuf,
    wallet: PathBuf,
    configured: Option<ProfileId>,
    host: Option<Arc<Host>>,
    known_profile: Option<ProfileId>,
    known_master: Option<[u8; 32]>,
    old_wallets: Vec<PathBuf>,
    pairing: Option<pairing::Pairing>,
}

fn storage(_: impl std::fmt::Display) -> Refusal {
    Refusal("vault-storage")
}

fn identity(error: personae::IdentityError) -> Refusal {
    match error {
        personae::IdentityError::Locked => Refusal("locked"),
        personae::IdentityError::NoMaster => Refusal("no-master"),
        _ => Refusal("identity-refused"),
    }
}

impl HostCustody {
    pub fn locked(directory: &Path, profile: Option<&str>) -> Result<Self, Refusal> {
        if !directory.is_absolute() {
            return Err(Refusal("vault-directory-not-absolute"));
        }
        if !directory.join(PASSPHRASE_VAULT_FILE).is_file() {
            if directory.join(AUTO_UNLOCK_ROOT_FILE).exists() {
                return Err(Refusal("os-sealed-vault-needs-migration"));
            }
            return Err(Refusal("vault-missing"));
        }
        Ok(Self {
            directory: directory.to_path_buf(),
            wallet: personae::wallet_dir(directory),
            configured: profile.map(|p| ProfileId(p.to_string())),
            host: None,
            known_profile: None,
            known_master: None,
            old_wallets: Vec::new(),
            pairing: None,
        })
    }

    pub fn with_old_wallets(mut self, dirs: Vec<PathBuf>) -> Self {
        self.old_wallets = dirs;
        self
    }

    pub fn wallet_carry(&self) -> Option<String> {
        self.host.as_ref()?.carry_status()?.reason()
    }

    pub fn is_locked(&self) -> bool {
        self.host.as_ref().is_none_or(|host| host.is_locked())
    }

    pub fn profile(&self) -> Option<&str> {
        self.known_profile.as_ref().map(|p| p.0.as_str())
    }

    pub fn master_public_key(&self) -> Option<[u8; 32]> {
        self.known_master
    }

    pub fn persona_public_key(&self) -> Option<[u8; 32]> {
        let master = self.known_master?;
        let persona = self.host.as_ref()?.persona_public_key().to_bytes();
        (persona != master).then_some(persona)
    }

    pub fn protection(&self) -> String {
        format!(
            "passphrase-encrypted vault at {}, held by the custodian",
            self.directory.join(PASSPHRASE_VAULT_FILE).display()
        )
    }

    fn unlocked(&self) -> Result<&Arc<Host>, Refusal> {
        match &self.host {
            Some(host) if !host.is_locked() => Ok(host),
            _ => Err(Refusal("locked")),
        }
    }

    fn wallet(&self) -> Result<&Path, Refusal> {
        Ok(&self.wallet)
    }

    pub fn wallet_dir(&self) -> &Path {
        &self.wallet
    }

    pub fn wallet_public(&self) -> Result<(Vec<String>, Option<serde_json::Value>), Refusal> {
        crate::wallet::public_records(self.wallet()?)
    }

    pub fn roster_device_id(&self) -> Result<Option<personae::carry::DeviceId>, Refusal> {
        self.unlocked()?;
        crate::wallet::roster_device_id(self.wallet()?)
    }

    pub fn wallet_public_key(&self) -> Option<[u8; 32]> {
        self.unlocked().ok()?;
        let seed = castellan::custody::wallet::load_identity_seed(&self.wallet).ok()??;
        Some(InMemoryProvider::from_seed(seed).master_public_key().to_bytes())
    }

    pub fn unlock(&mut self, passphrase: &[u8]) -> Result<(), Refusal> {
        self.open(passphrase)?;
        self.keep_door_keys();
        self.publish_at_unlock();
        Ok(())
    }

    fn door_salts(&self) -> Option<[Vec<u8>; 2]> {
        self.known_master.as_ref().map(crate::policy::door_salts)
    }

    fn keep_door_keys(&self) {
        if let (Some(host), Some(salts)) = (&self.host, self.door_salts()) {
            let _ = host.retained_keys(&salts);
        }
    }

    pub fn keeps(&self, source: Source, profile: Option<&str>, salt: &[u8]) -> bool {
        source == Source::Persona
            && self.host.is_some()
            && profile.is_none_or(|p| Some(p) == self.profile())
            && self.door_salts().is_some_and(|salts| salts.iter().any(|s| s == salt))
    }

    fn open(&mut self, passphrase: &[u8]) -> Result<(), Refusal> {
        if let Some(host) = &self.host {
            if !host.is_locked() {
                return Err(Refusal("already-unlocked"));
            }
            return host
                .unlock_vault(UnlockMethod::Passphrase(passphrase))
                .map_err(|_| Refusal("unlock-refused"));
        }
        let mut owned = Zeroizing::new(Vec::with_capacity(passphrase.len()));
        owned.extend_from_slice(passphrase);
        let opened = bootstrap::open_storage(&self.directory, Unlock::Passphrase(owned)).map_err(|_| Refusal("unlock-refused"))?;
        let profile = self.resolve(&*opened.storage)?;
        let vault = IdentityVault::open(opened.storage, &profile).map_err(|_| Refusal("profile-unavailable"))?;
        let master = vault.master_public_key().to_bytes();
        if self.known_master.is_some_and(|known| known != master) {
            return Err(Refusal("vault-identity-changed"));
        }
        let host = Arc::new(
            PersonaeHost::new(vault, Some(self.wallet.clone()), VaultProtectionView::Passphrase)
                .with_old_wallets(self.old_wallets.clone())
                .with_vault_dir(self.directory.clone())
                .with_persisted_lock(self.directory.clone()),
        );
        if castellan::custody::clear_persisted_lock(&self.directory).is_err() {
            let _ = host.lock_vault();
            return Err(Refusal("lock-marker-not-cleared"));
        }
        host.ensure_open_persona_record();
        self.known_master = Some(master);
        self.known_profile = Some(profile);
        self.host = Some(host);
        Ok(())
    }

    fn resolve(&self, opened: &dyn IdentityStorage) -> Result<ProfileId, Refusal> {
        let summaries = opened.list_profiles().map_err(storage)?;
        let present = |id: &ProfileId| summaries.iter().any(|s| &s.id == id);
        if let Some(configured) = &self.configured {
            return present(configured).then(|| configured.clone()).ok_or(Refusal("profile-missing"));
        }
        let remembered = std::fs::read_to_string(castellan::custody::roster::choice_path(&self.directory))
            .ok()
            .map(|s| ProfileId(s.trim().to_string()))
            .filter(|id| !id.0.is_empty());
        if let Some(remembered) = remembered {
            return present(&remembered).then_some(remembered).ok_or(Refusal("profile-missing"));
        }
        match summaries.as_slice() {
            [only] => Ok(only.id.clone()),
            _ => Err(Refusal("profile-unresolved")),
        }
    }

    pub fn lock(&mut self) -> bool {
        self.pairing = None;
        match &self.host {
            Some(host) => {
                let durable = host.lock_vault().is_ok();
                durable && castellan::custody::lock_persisted(&self.directory)
            },
            None => castellan::custody::persist_lock(&self.directory).is_ok(),
        }
    }

    pub fn snapshot(&self) -> Result<IdentitySurfaceSnapshot, Refusal> {
        match &self.host {
            Some(host) => host.snapshot().map_err(storage),
            None => Ok(IdentitySurfaceSnapshot {
                vault: VaultView {
                    protection: VaultProtectionView::Passphrase,
                    lock: VaultLockView::Locked,
                    profile_mismatch: None,
                },
                profiles: Vec::new(),
                carry: CarryView::default(),
            }),
        }
    }

    fn provider(&self, source: Source, profile: Option<&str>) -> Result<Box<dyn IdentityProvider>, Refusal> {
        let host = self.unlocked()?;
        match source {
            Source::Persona => match profile {
                Some(name) if name != host.current_profile_id().0 => host
                    .profile_provider(&ProfileId(name.to_string()))
                    .map(|p| Box::new(p) as Box<dyn IdentityProvider>)
                    .map_err(identity),
                _ => Ok(Box::new(HostProvider(Arc::clone(host)))),
            },
            Source::Wallet => {
                let seed = castellan::custody::wallet::load_identity_seed(self.wallet()?)
                    .map_err(storage)?
                    .ok_or(Refusal("no-wallet"))?;
                Ok(Box::new(InMemoryProvider::from_seed(seed)))
            },
        }
    }

    pub fn public_key(&self, source: Source, profile: Option<&str>) -> Result<([u8; 32], Option<[u8; 32]>), Refusal> {
        let provider = self.provider(source, profile)?;
        let key = provider.master_public_key().to_bytes();
        let persona = provider.persona_public_key().to_bytes();
        Ok((key, (persona != key).then_some(persona)))
    }

    pub fn sign(&self, source: Source, profile: Option<&str>, salt: &[u8], message: &[u8]) -> Result<Signed, Refusal> {
        shared_data::not_reserved(salt)?;
        if self.keeps(source, profile, salt) {
            let salts = self.door_salts().ok_or(Refusal("locked"))?;
            let host = self.host.as_ref().ok_or(Refusal("locked"))?;
            let kept = host.retained_keys(&salts).map_err(identity)?;
            let (public_key, signature) = kept.sign_derived(salt, message).map_err(identity)?;
            let attestation = kept.attest_derived_key(salt).map_err(identity)?;
            return Ok(Signed { public_key, signature, attestation: Some(parts(&attestation)) });
        }
        if salt.is_empty() {
            if source != Source::Persona || profile.is_some_and(|p| Some(p) != self.profile()) {
                return Err(Refusal("root-signature-is-the-open-persona"));
            }
            let host = self.unlocked()?;
            let signed = host
                .with_profile_authority(&host.current_profile_id(), || ())
                .map_err(identity);
            signed?;
            return root_sign(host, message);
        }
        let provider = self.provider(source, profile)?;
        let key = provider.derive_keypair(salt).map_err(identity)?;
        let attestation = provider.attest_derived_key(salt).map_err(identity)?;
        Ok(Signed {
            public_key: key.public_key().to_bytes(),
            signature: key.sign(message).to_bytes(),
            attestation: Some(parts(&attestation)),
        })
    }

    pub fn release(&self, source: Source, profile: Option<&str>, salts: &[Vec<u8>]) -> Result<([u8; 32], Vec<Released>), Refusal> {
        let provider = self.provider(source, profile)?;
        let secrets = salts
            .iter()
            .map(|salt| {
                shared_data::not_reserved(salt)?;
                if salt.is_empty() {
                    return Err(Refusal("master-never-released"));
                }
                if self.keeps(source, profile, salt) {
                    return Err(Refusal("door-key-never-released"));
                }
                let secret = provider.derive_secret(salt).map_err(identity)?;
                Ok(Released { salt: salt.clone(), secret })
            })
            .collect::<Result<_, _>>()?;
        Ok((provider.master_public_key().to_bytes(), secrets))
    }

    pub fn attest(&self, source: Source, profile: Option<&str>, salt: &[u8]) -> Result<AttestationParts, Refusal> {
        if salt.is_empty() {
            return Err(Refusal("master-never-attested"));
        }
        shared_data::not_reserved(salt)?;
        let provider = self.provider(source, profile)?;
        provider.attest_derived_key(salt).map(|a| parts(&a)).map_err(identity)
    }

    pub fn intent(&mut self, intent: &str, payload: &[u8]) -> Result<(), String> {
        use dramatis::intents::VAULT_LOCK_INTENT;
        if intent == VAULT_LOCK_INTENT {
            return Err("lock through the lock operation".into());
        }
        let host = Arc::clone(self.host.as_ref().ok_or("vault is locked")?);
        host.apply_intent(intent, payload).map_err(|error| error.to_string())?;
        self.follow_profile(&host);
        Ok(())
    }

    pub fn seat_persona(&mut self, profile: &str, display_name: &str, words: &[u8]) -> Result<[u8; 32], Refusal> {
        let host = Arc::clone(self.unlocked()?);
        let words = std::str::from_utf8(words).map_err(|_| Refusal("words-refused"))?;
        let phrase = RecoveryPhrase::parse(words).map_err(|_| Refusal("words-refused"))?;
        let persona = phrase.keypair().public_key().to_bytes();
        let created = documents::next_root_time(&self.wallet, PersonaId::for_master(&persona))?;
        let named = CreateProfileIntentV1 { id: profile.into(), display_name: display_name.into() };
        host.seat_persona(named, &phrase, &created).map_err(|error| match error {
            IdentityIntentError::Identity(error) => pairing::profile(error),
            IdentityIntentError::Locked => Refusal("locked"),
            _ => Refusal("operation-or-scope"),
        })?;
        self.follow_profile(&host);
        self.publish_at_unlock();
        Ok(persona)
    }

    fn follow_profile(&mut self, host: &Host) {
        let profile = Some(host.current_profile_id());
        let master = Some(host.master_public_key().to_bytes());
        if (&profile, &master) != (&self.known_profile, &self.known_master) {
            self.pairing = None;
        }
        self.known_profile = profile;
        self.known_master = master;
        self.keep_door_keys();
    }

    pub fn has_profile(&self, profile: &str) -> Result<bool, Refusal> {
        self.unlocked()?.has_profile(&ProfileId(profile.into())).map_err(identity)
    }

    pub fn change_passphrase(&self, old: &[u8], new: &[u8]) -> Result<(), String> {
        let host = self.host.as_ref().ok_or("vault is locked")?;
        host.change_passphrase(old, new).map_err(|error| format!("{error:?}"))
    }

    pub fn mint_ssh_certificate(&self, profile: Option<&str>, public_key: &str, principals: &[String], valid_for_secs: u64) -> Result<String, &'static str> {
        let host = self.unlocked().map_err(|r| r.0)?;
        let profile = profile.map_or_else(|| host.current_profile_id(), |name| ProfileId(name.to_string()));
        host.mint_ssh_certificate(&profile, public_key, principals, valid_for_secs)
            .map_err(|refusal| refusal.code())
    }

    pub fn vault_command(&self, profile: &str, command: &str, args: &[String]) -> Result<CommandOutput, Refusal> {
        let host = self.unlocked()?;
        match host.vault_command(&ProfileId(profile.into()), command, args) {
            Ok(VaultCommandOutput::Text(text)) => Ok(CommandOutput::Text(text)),
            Ok(VaultCommandOutput::Enrollment { target, script, confirmation }) => Ok(CommandOutput::Enrollment { target, script, confirmation }),
            Err(castellan::authority::IdentityIntentError::Locked) => Err(Refusal("locked")),
            Err(_) => Err(Refusal("vault-command-refused")),
        }
    }

    pub fn epoch_keys(&self, persona: &str, device_label: Option<&str>, requests: &[EpochKeyRequest]) -> Result<Vec<ReleasedEpochKey>, Refusal> {
        self.unlocked()?;
        crate::wallet::epoch_keys(self.wallet()?, persona_id(persona)?, device_label, requests)
    }

    pub fn station_grant(&self, request: &serde_json::Value, issuer_public_key: &[u8]) -> Result<serde_json::Value, String> {
        let host = self.unlocked().map_err(|r| r.0.to_string())?;
        let root = self.wallet().map_err(|r| r.0.to_string())?;
        let wire: crate::wallet::StationGrantWire = serde_json::from_value(request.clone()).map_err(|_| "invalid station grant request")?;
        let issuer: [u8; 32] = issuer_public_key.try_into().map_err(|_| "issuer key is not 32 bytes")?;
        let grant = crate::wallet::station_grant(root, &wire, issuer, host.as_ref())?;
        serde_json::to_value(grant).map_err(|error| error.to_string())
    }

    pub fn revoke_device(&self, device_id: &str) -> Result<serde_json::Value, String> {
        let host = self.unlocked().map_err(|r| r.0.to_string())?;
        let root = self.wallet().map_err(|r| r.0.to_string())?;
        let id = uuid::Uuid::parse_str(device_id).map_err(|_| "invalid device id")?;
        let outcome = crate::wallet::revoke_device(root, id, host.as_ref())?;
        let mut value = serde_json::to_value(outcome).map_err(|error| error.to_string())?;
        value["persona_document"] = self.publish_after_revoke().into();
        Ok(value)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn payload(&self, profile: &str, persona: &str, master: &[u8], scope: &[u8], content_hash: &str, operation: &PayloadOperation) -> Result<(Vec<u8>, Option<serde_json::Value>), Refusal> {
        let host = self.unlocked()?;
        let root = self.wallet()?;
        let persona = persona_id(persona)?;
        let master: [u8; 32] = master.try_into().map_err(|_| Refusal("operation-or-scope"))?;
        let hash: eidetic::Hash = serde_json::from_value(serde_json::Value::String(content_hash.to_string())).map_err(|_| Refusal("operation-or-scope"))?;
        host.with_current_profile_authority(&ProfileId(profile.into()), &master, || crate::wallet::payload(root, persona, &hash, scope, operation))
            .map_err(|_| Refusal("profile-changed"))?
    }

    pub(crate) fn host(&self) -> Result<&Arc<Host>, Refusal> {
        self.unlocked()
    }
}

struct HostProvider(Arc<Host>);

impl IdentityProvider for HostProvider {
    fn master_public_key(&self) -> personae::Ed25519PublicKey {
        self.0.master_public_key()
    }

    fn persona_public_key(&self) -> personae::Ed25519PublicKey {
        self.0.persona_public_key()
    }

    fn derive_keypair(&self, salt: &[u8]) -> Result<Ed25519Keypair, personae::IdentityError> {
        self.0.derive_keypair(salt)
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<insigne::DerivedKeyAttestation, personae::IdentityError> {
        self.0.attest_derived_key(salt)
    }
}

fn root_sign(host: &Host, message: &[u8]) -> Result<Signed, Refusal> {
    let signed = host.sign_with_master(message).map_err(identity)?;
    Ok(Signed {
        public_key: signed.0,
        signature: signed.1,
        attestation: None,
    })
}

fn persona_id(text: &str) -> Result<PersonaId, Refusal> {
    uuid::Uuid::parse_str(text).map(PersonaId::from_uuid).map_err(|_| Refusal("operation-or-scope"))
}

pub const CATALOG_DIR: &str = "castellan";

fn parts(attestation: &insigne::DerivedKeyAttestation) -> AttestationParts {
    AttestationParts {
        master: *attestation.master(),
        derived: *attestation.derived(),
        signature: Bytes(attestation.signature().to_vec()),
    }
}
