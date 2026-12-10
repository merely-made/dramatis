// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! [`ResidentCustody`] over the independently launched custodian: the only
//! implementation a production build has.
//!
//! Each method is one typed custody operation. The client verified the
//! custodian's OS identity before its first byte; a refusal maps to the
//! custody route's refusal and a lost custodian to "identity pending". A
//! follower thread turns the custodian's lock facts into the lock watch and
//! the holders' lock and re-derive, and treats a lost custodian as a lock:
//! honest holders forget their keys, and nothing local replaces it.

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
/// Long enough for a consent petition the owner answers.
const PROMPTED: Duration = Duration::from_secs(150);

struct State {
    master: [u8; 32],
    profile: ProfileId,
    locked: bool,
}

/// Custody held by the custodian.
pub struct RemoteHost {
    /// This host, for the door's kept keys to sign through (D107).
    me: std::sync::Weak<RemoteHost>,
    installed: InstalledCustodian,
    client: Mutex<Option<Arc<Client>>>,
    state: Mutex<State>,
    lock: tokio::sync::watch::Sender<VaultLockView>,
    holders: Mutex<Vec<Arc<dyn LockHolder>>>,
    retained: Mutex<Vec<Arc<RetainedKeys>>>,
    /// The custodian instance, generation, lock and profile last applied to
    /// the holders.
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
    /// Connect to the installed custodian and learn its public state. The
    /// vault may be locked; `knows_identity` reports whether an identity is available.
    pub fn connect(installed: InstalledCustodian) -> Result<Arc<Self>, String> {
        Self::connect_wanting(installed, None)
    }

    /// [`connect`](Self::connect) for a resident that wants `profile`: when
    /// the custodian unlocks holding another, identity stays pending and the
    /// vault view carries the mismatch.
    pub fn connect_wanting(installed: InstalledCustodian, profile: Option<ProfileId>) -> Result<Arc<Self>, String> {
        let host = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            installed,
            client: Mutex::new(None),
            state: Mutex::new(State {
                master: [0; 32],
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

    /// Whether the custodian has opened the vault at least once, so the
    /// identity's public key is known.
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

    /// The one guard every identity path shares: an unlocked custodian that
    /// holds another profile than the wanted one answers nothing. It reads
    /// the held profile now, not the recorded mismatch.
    fn guard(&self) -> Result<(), CustodyRefusal> {
        let state = lock(&self.state);
        if state.locked {
            return Ok(());
        }
        self.wanted.against(&state.profile).map_or(Ok(()), |mismatch| Err(pending(&mismatch)))
    }

    fn call(&self, operation: Operation, deadline: Duration) -> Result<Answer, CustodyRefusal> {
        // Device revoke acts on the held profile's devices, so it waits too.
        let exempt = match &operation {
            Operation::Intent { intent, .. } => intent != dramatis::intents::DEVICE_REVOKE_INTENT,
            Operation::Status {}
            | Operation::Snapshot {}
            | Operation::Lock {}
            | Operation::Unlock { .. }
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
        // A refusal ran nothing; if the generation moved before its fact
        // reached us, wait for the fact and ask once more.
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

    /// Re-read public status: lock, profile and master.
    fn refresh(&self) -> Result<(), CustodyRefusal> {
        let status = self.read_status(NONINTERACTIVE)?;
        let mut state = lock(&self.state);
        state.locked = status.locked;
        if let Some(master) = status.master_public_key {
            state.master = master;
        }
        if let Some(profile) = status.profile {
            state.profile = ProfileId(profile);
        }
        Ok(())
    }

    /// Follow lock facts and custodian loss for the lock watch and holders.
    fn follow(self: Arc<Self>) {
        loop {
            match self.client() {
                Ok(client) if client.observed().alive => {
                    self.sync(&client);
                    let seen = client.observed().generation;
                    client.wait_for_change(seen, Duration::from_secs(5));
                },
                _ => {
                    // Custodian loss is a lock: honest holders forget keys.
                    *lock(&self.applied) = None;
                    self.apply_locked();
                    std::thread::sleep(Duration::from_secs(2));
                },
            }
        }
    }

    /// Apply the custodian's current state once: refresh status, then lock
    /// the holders or re-derive them through the custodian. The status is
    /// read every time, because an outcome can reach this client before the
    /// fact that names its generation.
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

    /// Forget what was applied and apply the custodian's state again.
    fn reapply(&self) {
        *lock(&self.applied) = None;
        if let Ok(client) = self.client() {
            self.sync(&client);
        }
    }

    fn apply_unlocked(&self) {
        let held = lock(&self.state).profile.clone();
        if !self.wanted.admits(&held) {
            // Identity stays pending; the lock fact is still the custodian's.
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

    /// The secret bytes of `salts`, in order (persona document D93).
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

/// The door's kept keys: the custodian signs with them through its lock
/// (persona document D107).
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

    /// The custodian hands out no keypair (persona document D92).
    fn derive_keypair(&self, _salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        Err(IdentityError::DerivationFailed(
            "custody hands out no keypair; sign in custody or declare a secret".into(),
        ))
    }

    /// A declared secret's bytes (D93).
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

    /// Signed by the remote custodian (persona document D92).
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
mod resident;
mod wanted;
mod wallet_keys;
