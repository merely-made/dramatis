use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use castellan_client::custody::{
    CustodyRefusal, EpochKeyRequest, KeySource, ReleasedDeviceKey, ReleasedEpochKey,
    ReleasedSecret, StationGrantRequest,
};
use castellan_client::custody_payload::{
    PayloadBytes, PayloadOperation as AppPayload, PayloadRequest, PayloadResult,
};
use custody_wire::contract::{
    Answer, Outcome, PayloadOperation, Purpose, Source,
};
use custody_wire::secret::{Bytes, Secret};
use custody_wire::{Client, Operation};
use dramatis::authentication::PassphraseChangeFailureV1;
use dramatis::intents::{
    CreateProfileIntentV1, PROFILE_CREATE_INTENT, PROFILE_SWITCH_INTENT, SwitchProfileIntentV1,
};
use dramatis::view::{IdentitySurfaceSnapshot, VaultLockView};
use personae::{
    Ed25519Keypair, Ed25519PublicKey, IdentityError, IdentityProvider, PersonaId, ProfileId,
    RetainedKeys, RetainedSigner,
};
use zeroize::Zeroizing;

use super::{
    LockHolder, ResidentCustody, VaultOutput, WalletPublic, refusal,
};
use crate::custodian::InstalledCustodian;

const NONINTERACTIVE: Duration = Duration::from_secs(30);
const PROMPTED: Duration = Duration::from_secs(150);

struct State {
    master: [u8; 32],
    persona: [u8; 32],
    profile: ProfileId,
    locked: bool,
}

pub struct RemoteHost {
    me: std::sync::Weak<RemoteHost>,
    installed: InstalledCustodian,
    client: Mutex<Option<Arc<Client>>>,
    state: Mutex<State>,
    lock: tokio::sync::watch::Sender<VaultLockView>,
    holders: Mutex<Vec<Arc<dyn LockHolder>>>,
    retained: Mutex<Vec<Arc<RetainedKeys>>>,
    applied: Mutex<Option<(String, u64, bool, String)>>,
    wanted: wanted::Wanted,
    device_label: Mutex<Option<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn unavailable(reason: &str) -> CustodyRefusal {
    CustodyRefusal::Failed {
        reason: format!("the custodian is unavailable ({reason}); identity is pending"),
    }
}

fn pending(mismatch: &dramatis::view::ProfileMismatch) -> CustodyRefusal {
    CustodyRefusal::Failed {
        reason: format!(
            "identity is pending: the custodian holds profile {:?}, not {:?}; switch it with the profile intent",
            mismatch.held, mismatch.wanted
        ),
    }
}

fn unexpected() -> CustodyRefusal {
    CustodyRefusal::Failed {
        reason: "the custodian's answer did not check".into(),
    }
}

fn source(key: KeySource) -> Source {
    match key {
        KeySource::Persona => Source::Persona,
        KeySource::Wallet => Source::Wallet,
    }
}

impl RemoteHost {
    pub fn connect(installed: InstalledCustodian) -> Result<Arc<Self>, String> {
        Self::connect_wanting(installed, None)
    }

    pub fn connect_wanting(installed: InstalledCustodian, profile: Option<ProfileId>) -> Result<Arc<Self>, String> {
        let host = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            installed,
            client: Mutex::new(None),
            state: Mutex::new(State {
                master: [0; 32],
                persona: [0; 32],
                profile: ProfileId(String::new()),
                locked: true,
            }),
            lock: tokio::sync::watch::channel(VaultLockView::Locked).0,
            holders: Mutex::new(Vec::new()),
            retained: Mutex::new(Vec::new()),
            applied: Mutex::new(None),
            wanted: wanted::Wanted::new(profile),
            device_label: Mutex::new(None),
        });
        host.client().map_err(|r| format!("{r:?}"))?;
        host.refresh().map_err(|r| format!("{r:?}"))?;
        let follower = Arc::clone(&host);
        std::thread::Builder::new()
            .name("custody-follower".into())
            .spawn(move || follower.follow())
            .map_err(|e| e.to_string())?;
        Ok(host)
    }

    pub fn knows_identity(&self) -> bool {
        lock(&self.state).master != [0; 32]
    }

    fn client(&self) -> Result<Arc<Client>, CustodyRefusal> {
        let mut slot = lock(&self.client);
        if let Some(client) = slot.as_ref()
            && client.observed().alive
        {
            return Ok(Arc::clone(client));
        }
        #[cfg(unix)]
        let connector = custody_wire::transport::UnixSocketConnector::new(&self.installed.endpoint)
            .with_signed(self.installed.server.signed.clone());
        #[cfg(windows)]
        let connector = custody_wire::transport::NamedPipeConnector::new(&self.installed.endpoint);
        let client = Arc::new(
            Client::open(&connector, &self.installed.server)
                .map_err(|e| unavailable(&e.to_string()))?,
        );
        *slot = Some(Arc::clone(&client));
        Ok(client)
    }

    fn guard(&self) -> Result<(), CustodyRefusal> {
        let state = lock(&self.state);
        if state.locked {
            return Ok(());
        }
        self.wanted.against(&state.profile).map_or(Ok(()), |mismatch| Err(pending(&mismatch)))
    }

    fn call(&self, operation: Operation, deadline: Duration) -> Result<Answer, CustodyRefusal> {
        let exempt = match &operation {
            Operation::Intent { intent, .. } => intent != dramatis::intents::DEVICE_REVOKE_INTENT,
            Operation::Status {}
            | Operation::Snapshot {}
            | Operation::Lock {}
            | Operation::Unlock { .. }
            | Operation::SeatPersona { .. }
            | Operation::HasProfile { .. }
            | Operation::Revoke { .. } => true,
            _ => false,
        };
        if !exempt {
            self.guard()?;
        }
        let client = self.client()?;
        let seen = client.observed().generation;
        let mut outcome = client.call(operation.clone(), deadline);
        if outcome.code() == Some("stale-generation") {
            client.wait_for_change(seen, Duration::from_secs(2));
            outcome = client.call(operation, deadline);
        }
        match outcome {
            Outcome::Success { answer } => Ok(answer),
            Outcome::Refused { code } => Err(refusal(&code)),
            Outcome::Degraded { code, .. } => Err(CustodyRefusal::Failed {
                reason: format!("the custodian reported a degraded outcome: {code}"),
            }),
            Outcome::Unknown { code } => Err(unavailable(&code)),
        }
    }

    fn read_status(&self, deadline: Duration) -> Result<custody_wire::contract::Status, CustodyRefusal> {
        let Answer::Status { status } = self.call(Operation::Status {}, deadline)? else {
            return Err(unexpected());
        };
        Ok(status)
    }

    fn refresh(&self) -> Result<(), CustodyRefusal> {
        let status = self.read_status(NONINTERACTIVE)?;
        let mut state = lock(&self.state);
        state.locked = status.locked;
        if let Some(master) = status.master_public_key {
            state.master = master;
            state.persona = status.persona_public_key.unwrap_or(master);
        }
        if let Some(profile) = status.profile {
            state.profile = ProfileId(profile);
        }
        Ok(())
    }

    fn follow(self: Arc<Self>) {
        loop {
            match self.client() {
                Ok(client) if client.observed().alive => {
                    self.sync(&client);
                    let seen = client.observed().generation;
                    client.wait_for_change(seen, Duration::from_secs(5));
                },
                _ => {
                    *lock(&self.applied) = None;
                    self.apply_locked();
                    std::thread::sleep(Duration::from_secs(2));
                },
            }
        }
    }

    fn sync(&self, client: &Client) {
        let mut applied = lock(&self.applied);
        if self.refresh().is_err() {
            return;
        }
        let observed = client.observed();
        let locked = lock(&self.state).locked;
        let key = (observed.instance.clone(), observed.generation, locked, lock(&self.state).profile.0.clone());
        if applied.as_ref() == Some(&key) {
            return;
        }
        match locked {
            true => self.apply_locked(),
            false => self.apply_unlocked(),
        }
        *applied = Some(key);
    }

    fn apply_locked(&self) {
        lock(&self.state).locked = true;
        self.wanted.clear();
        for holder in lock(&self.holders).iter() {
            holder.lock();
        }
        self.lock.send_replace(VaultLockView::Locked);
    }

    fn reapply(&self) {
        *lock(&self.applied) = None;
        if let Ok(client) = self.client() {
            self.sync(&client);
        }
    }

    fn apply_unlocked(&self) {
        let held = lock(&self.state).profile.clone();
        if !self.wanted.admits(&held) {
            for holder in lock(&self.holders).iter() {
                holder.lock();
            }
            self.lock.send_replace(VaultLockView::Unlocked);
            return;
        }
        let holders: Vec<_> = lock(&self.holders).clone();
        for holder in holders {
            if let Err(error) = holder.unlock(self) {
                tracing::warn!(holder = holder.name(), %error, "holder stayed locked after the custodian unlocked");
                holder.lock();
            }
        }
        self.lock.send_replace(VaultLockView::Unlocked);
    }

    fn secrets(
        &self,
        source: Source,
        profile: Option<&ProfileId>,
        salts: &[Vec<u8>],
    ) -> Result<([u8; 32], Vec<(Vec<u8>, Zeroizing<[u8; 32]>)>), CustodyRefusal> {
        let operation = Operation::Derive {
            source,
            profile: profile.map(|p| p.0.clone()),
            salts: salts.iter().map(|s| Bytes(s.clone())).collect(),
        };
        let Answer::Secrets {
            master_public_key,
            secrets,
        } = self.call(operation, PROMPTED)?
        else {
            return Err(unexpected());
        };
        if secrets.len() != salts.len() || secrets.iter().zip(salts).any(|(k, s)| &k.salt.0 != s) {
            return Err(unexpected());
        }
        let mut out = Vec::with_capacity(secrets.len());
        for secret in secrets {
            let bytes = <[u8; 32]>::try_from(secret.secret.expose()).map_err(|_| unexpected())?;
            out.push((secret.salt.0, Zeroizing::new(bytes)));
        }
        Ok((master_public_key, out))
    }
}

struct KeptByCustodian(std::sync::Weak<RemoteHost>);

impl RetainedSigner for KeptByCustodian {
    fn sign_retained(&self, salt: &[u8], message: &[u8]) -> Result<[u8; 64], IdentityError> {
        let host = self.0.upgrade().ok_or(IdentityError::Locked)?;
        host.sign_derived(salt, message).map(|(_, signature)| signature)
    }
}

impl IdentityProvider for RemoteHost {
    fn master_public_key(&self) -> Ed25519PublicKey {
        let master = lock(&self.state).master;
        Ed25519PublicKey::from_bytes(&master)
            .expect("composed only after the custodian opened the vault")
    }

    fn persona_public_key(&self) -> Ed25519PublicKey {
        let persona = lock(&self.state).persona;
        Ed25519PublicKey::from_bytes(&persona)
            .expect("composed only after the custodian opened the vault")
    }

    fn derive_keypair(&self, _salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        Err(IdentityError::DerivationFailed(
            "custody hands out no keypair; sign in custody or declare a secret".into(),
        ))
    }

    fn derive_secret(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        let (_, mut secrets) = self
            .secrets(Source::Persona, None, &[salt.to_vec()])
            .map_err(identity_refusal)?;
        Ok(secrets.remove(0).1)
    }

    fn attest_derived_key(
        &self,
        salt: &[u8],
    ) -> Result<insigne::DerivedKeyAttestation, IdentityError> {
        self.attest(KeySource::Persona, None, salt)
            .map_err(identity_refusal)
    }

    fn derived_public_key(&self, salt: &[u8]) -> Result<Ed25519PublicKey, IdentityError> {
        use personae::AttestationKeys as _;
        self.attest_derived_key(salt)?.derived_public_key()
    }

    fn sign_derived(
        &self,
        salt: &[u8],
        message: &[u8],
    ) -> Result<([u8; 32], [u8; 64]), IdentityError> {
        let (public, signature) =
            ResidentCustody::sign(self, KeySource::Persona, None, salt, message)
                .map_err(identity_refusal)?;
        let signature: [u8; 64] = signature
            .try_into()
            .map_err(|_| IdentityError::Backend("the signature is not 64 bytes".into()))?;
        verify(&public, &signature, message)
            .map_err(|_| IdentityError::Backend("the signature does not verify".into()))?;
        Ok((public, signature))
    }
}

fn identity_refusal(refusal: CustodyRefusal) -> IdentityError {
    match refusal {
        CustodyRefusal::Locked => IdentityError::Locked,
        refusal if refusal.is_no_main_key() => IdentityError::NoMaster,
        other => IdentityError::Backend(format!("{other:?}")),
    }
}

fn verify(
    public_key: &[u8; 32],
    signature: &[u8; 64],
    message: &[u8],
) -> Result<(), CustodyRefusal> {
    let verified = Ed25519PublicKey::from_bytes(public_key)
        .map(|key| key.verify(message, &personae::Ed25519Signature::from_bytes(signature)))
        .unwrap_or(false);
    verified.then_some(()).ok_or_else(unexpected)
}

mod devices;
mod documents;
mod pairing;
mod payload;
mod persona_words;
mod resident;
pub(super) mod shared_key;
mod status;
mod unassociated;
mod wanted;
mod wallet_keys;
