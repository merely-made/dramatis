use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use dramatis::roster::Roster;
use dramatis::view::VaultLockView;
use insigne::DerivedKeyAttestation;
use insigne::delegation::{
    DelegationCertificate, DelegationRevocation, SignedDelegationCertificate,
    SignedDelegationRevocation, delegation_signing_salt,
};
use personae::delegation::DelegationError;
use personae::{
    AttestationKeys as _, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, IdentityError,
    IdentityProvider, ProfileId,
};

use crate::custody::{CustodyAnswer, CustodyCall, KeySource, ResidentStatus};
use crate::custody_client::{BlockingCustodyClient, CustodyClient, CustodyClientError};
use ostiary::app_admission::{AppId, configured_app_endpoint};
use ostiary::app_client::AppClientError;
use ostiary::declaration::AppDeclaration;

type JobCall = Box<dyn FnOnce(Option<&mut BlockingCustodyClient>) -> bool + Send>;
struct Job {
    deadline: Option<Instant>,
    cancelled: Arc<AtomicBool>,
    call: JobCall,
}
impl Job {
    fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }
    fn expired(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
            || self
                .remaining()
                .is_some_and(|remaining| remaining.is_zero())
    }
    fn run(self, client: Option<&mut BlockingCustodyClient>) -> bool {
        if self.expired() {
            return true;
        }
        (self.call)(client)
    }
}

struct StartingActor {
    sender: Option<mpsc::Sender<Job>>,
    thread: Option<std::thread::JoinHandle<()>>,
    stop: Arc<AtomicBool>,
}
impl Drop for StartingActor {
    fn drop(&mut self) {
        if self.thread.is_none() {
            return;
        }
        self.stop.store(true, Ordering::SeqCst);
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct CustodyIdentity {
    endpoint: String,
    app: AppId,
    declaration: Option<AppDeclaration>,
    requested_profile: Option<ProfileId>,
    master: Ed25519PublicKey,
    persona: Ed25519PublicKey,
    status: ResidentStatus,
    jobs: Mutex<Option<mpsc::Sender<Job>>>,
    job_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    watch_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    call_timeout: Option<Duration>,
    held: Arc<Mutex<HashMap<Vec<u8>, DerivedKeyAttestation>>>,
    locked: Arc<AtomicBool>,
    epoch: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    device_label: Option<String>,
}

impl CustodyIdentity {
    pub fn connected_status(&self) -> &ResidentStatus {
        &self.status
    }

    pub fn profile(&self) -> Option<&ProfileId> {
        self.status.profile.as_ref()
    }

    pub fn protection(&self) -> String {
        format!("{:?} (held by djinn)", self.status.protection)
    }

    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::SeqCst)
    }

    pub fn custody_epoch(&self) -> Option<u64> {
        let epoch = self.epoch.load(Ordering::SeqCst);
        (!self.is_locked() && epoch != 0 && self.epoch.load(Ordering::SeqCst) == epoch)
            .then_some(epoch)
    }

    pub fn status(&self) -> Result<ResidentStatus, CustodyClientError> {
        self.ask(|client| client.status())
    }

    pub fn status_timeout(&self, timeout: Duration) -> Result<ResidentStatus, CustodyClientError> {
        let endpoint = self.endpoint.clone();
        let app = self.app.clone();
        let declaration = self.declaration.clone();
        let profile = self.requested_profile.clone();
        let result = bounded_worker(move || {
            BlockingCustodyClient::status_at_timeout_with(
                &endpoint,
                app,
                declaration,
                profile,
                timeout,
            )
        });
        if self.status.custody_epoch.is_some()
            && !result
                .as_ref()
                .is_ok_and(|status| self.status_matches_binding(status))
        {
            self.invalidate_binding();
        }
        result
    }

    pub fn roster(&self) -> Result<Roster, CustodyClientError> {
        self.ask(|client| client.roster())
    }

    pub fn choose_profile(&self, profile: ProfileId) -> Result<(), CustodyClientError> {
        self.forget();
        self.ask(move |client| done(client.call(CustodyCall::ChooseProfile { profile })?))
    }

    pub fn create_profile(
        &self,
        profile: ProfileId,
        display_name: impl Into<String>,
    ) -> Result<(), CustodyClientError> {
        let display_name = display_name.into();
        self.forget();
        self.ask(move |client| {
            done(client.call(CustodyCall::CreateProfile {
                profile,
                display_name,
            })?)
        })
    }

    pub fn create_persona_with_words(
        &self,
        profile: ProfileId,
        display_name: impl Into<String>,
    ) -> Result<[u8; 32], CustodyClientError> {
        let display_name = display_name.into();
        self.forget();
        self.ask(move |client| client.create_persona_with_words(profile, display_name))
    }

    pub fn restore_persona_from_words(
        &self,
        profile: ProfileId,
        display_name: impl Into<String>,
    ) -> Result<[u8; 32], CustodyClientError> {
        let display_name = display_name.into();
        self.forget();
        self.ask(move |client| client.restore_persona_from_words(profile, display_name))
    }

    pub fn sign(&self, salt: &[u8], message: &[u8]) -> Result<([u8; 32], Vec<u8>), IdentityError> {
        self.pending()?;
        let (salt, message) = (salt.to_vec(), message.to_vec());
        self.ask(move |client| client.sign(KeySource::Persona, salt, message))
            .map_err(identity_error)
    }

    pub fn issue_certificate(
        &self,
        certificate: DelegationCertificate,
    ) -> Result<SignedDelegationCertificate, DelegationError> {
        if !certificate.is_well_formed() {
            return Err(DelegationError::MalformedCertificate);
        }
        if certificate.issuer != self.master.to_bytes() {
            return Err(DelegationError::WrongIssuer);
        }
        let (signer, signature) = self.sign_scoped(
            &delegation_signing_salt(&certificate.scope),
            &certificate.signing_bytes(),
        )?;
        Ok(SignedDelegationCertificate::from_parts(
            certificate,
            signer,
            signature,
        ))
    }

    pub fn issue_revocation(
        &self,
        revocation: DelegationRevocation,
    ) -> Result<SignedDelegationRevocation, DelegationError> {
        if !revocation.is_well_formed() {
            return Err(DelegationError::MalformedRevocation);
        }
        if revocation.issuer != self.master.to_bytes() {
            return Err(DelegationError::WrongIssuer);
        }
        let (signer, signature) = self.sign_scoped(
            &delegation_signing_salt(&revocation.scope),
            &revocation.signing_bytes(),
        )?;
        Ok(SignedDelegationRevocation::from_parts(
            revocation, signer, signature,
        ))
    }

    pub fn forget(&self) {
        advance_epoch(&self.epoch);
        self.held.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn sign_scoped(
        &self,
        salt: &[u8],
        message: &[u8],
    ) -> Result<(DerivedKeyAttestation, Vec<u8>), DelegationError> {
        let signer = self
            .attest_derived_key(salt)
            .map_err(|_| DelegationError::Identity)?;
        let (public_key, signature) = self
            .sign(salt, message)
            .map_err(|_| DelegationError::Identity)?;
        match signer.check(salt) {
            Ok(checked) if checked.derived() == &public_key => Ok((signer, signature)),
            _ => Err(DelegationError::Identity),
        }
    }

    fn pending(&self) -> Result<(), IdentityError> {
        match self.is_locked() {
            true => Err(IdentityError::Locked),
            false => Ok(()),
        }
    }

    fn ask<T: Send + 'static>(
        &self,
        call: impl FnOnce(&mut BlockingCustodyClient) -> Result<T, CustodyClientError> + Send + 'static,
    ) -> Result<T, CustodyClientError> {
        let jobs = self
            .jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
            .ok_or_else(closed)?;
        ask_on_bounded(&jobs, self.call_timeout, call)
    }
}

fn advance_epoch(epoch: &AtomicU64) {
    let _ = epoch.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
        Some(if value == 0 {
            0
        } else {
            value.checked_add(1).unwrap_or(0)
        })
    });
}

async fn wait_stopped(stop: &AtomicBool) {
    while !stop.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn timed_out() -> CustodyClientError {
    CustodyClientError::Transport(AppClientError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "custody provider deadline elapsed",
    )))
}

fn invalidate_epoch(locked: &AtomicBool, epoch: &AtomicU64) {
    if !locked.swap(true, Ordering::SeqCst) {
        advance_epoch(epoch);
    }
}

#[cfg(test)]
mod epoch_tests;
#[cfg(test)]
mod device_tests;

impl Drop for CustodyIdentity {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.forget();
        if let Some(thread) = self
            .watch_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = thread.join();
        }
        self.jobs.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(thread) = self
            .job_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = thread.join();
        }
    }
}

impl std::fmt::Debug for CustodyIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyIdentity")
            .field("profile", &self.status.profile)
            .field("locked", &self.is_locked())
            .finish_non_exhaustive()
    }
}

impl IdentityProvider for CustodyIdentity {
    fn master_public_key(&self) -> Ed25519PublicKey {
        self.master
    }

    fn persona_public_key(&self) -> Ed25519PublicKey {
        self.persona
    }

    fn derive_keypair(&self, _salt: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        Err(IdentityError::DerivationFailed(
            "custody hands out no keypair; sign in custody or declare a secret".into(),
        ))
    }

    fn derive_secret(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
        self.pending()?;
        let asked = salt.to_vec();
        let mut released = self
            .ask(move |client| client.release(KeySource::Persona, vec![asked]))
            .map_err(identity_error)?;
        if released.master != self.master {
            return Err(IdentityError::DerivationFailed(
                "djinn now speaks as a different persona; reconnect".into(),
            ));
        }
        let secret = released
            .take(salt)
            .ok_or_else(|| IdentityError::DerivationFailed("djinn released another salt".into()))?;
        if self.is_locked() {
            return Err(IdentityError::Locked);
        }
        Ok(secret)
    }

    fn attest_derived_key(&self, salt: &[u8]) -> Result<DerivedKeyAttestation, IdentityError> {
        self.pending()?;
        if let Some(attestation) = self
            .held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(salt)
        {
            return Ok(attestation.clone());
        }
        let asked = salt.to_vec();
        let attestation = self
            .ask(move |client| client.attest(KeySource::Persona, asked))
            .map_err(identity_error)?;
        match attestation.check(salt) {
            Ok(checked) if checked.master() == &self.master.to_bytes() => {
                let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
                held.insert(salt.to_vec(), attestation.clone());
                if self.is_locked() {
                    held.clear();
                }
                Ok(attestation)
            },
            _ => Err(IdentityError::DerivationFailed(
                "djinn's attestation does not name this persona".into(),
            )),
        }
    }

    fn derived_public_key(&self, salt: &[u8]) -> Result<Ed25519PublicKey, IdentityError> {
        match personae::shared_key::is_shared_salt(salt) {
            true => self.shared_public_key(salt),
            false => self.attest_derived_key(salt)?.derived_public_key(),
        }
    }

    fn sign_derived(
        &self,
        salt: &[u8],
        message: &[u8],
    ) -> Result<([u8; 32], [u8; 64]), IdentityError> {
        let (public, signature) = self.sign(salt, message)?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| {
            IdentityError::DerivationFailed("djinn's signature is not 64 bytes".into())
        })?;
        let verifies = Ed25519PublicKey::from_bytes(&public)?
            .verify(message, &Ed25519Signature::from_bytes(&signature));
        if !verifies {
            return Err(IdentityError::DerivationFailed(
                "djinn's signature does not verify".into(),
            ));
        }
        Ok((public, signature))
    }
}

fn done(answer: CustodyAnswer) -> Result<(), CustodyClientError> {
    match answer {
        CustodyAnswer::Done => Ok(()),
        _ => Err(CustodyClientError::UnexpectedAnswer {
            asked: "profile",
            got: "another answer",
        }),
    }
}

fn closed() -> CustodyClientError {
    CustodyClientError::Transport(AppClientError::Closed)
}

fn bounded_worker<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, CustodyClientError> + Send + 'static,
) -> Result<T, CustodyClientError> {
    let thread = std::thread::Builder::new()
        .name("custody-bounded-call".into())
        .spawn(operation)
        .map_err(|error| CustodyClientError::Absent(AppClientError::Io(error)))?;
    thread.join().map_err(|_| closed())?
}

fn identity_error(error: CustodyClientError) -> IdentityError {
    match error {
        error if error.is_pending() => IdentityError::Locked,
        CustodyClientError::Release(error) => error,
        CustodyClientError::Refused(refusal) if refusal.is_no_main_key() => IdentityError::NoMaster,
        other => IdentityError::Backend(other.to_string()),
    }
}

fn ask_on_bounded<T: Send + 'static>(
    jobs: &mpsc::Sender<Job>,
    timeout: Option<Duration>,
    call: impl FnOnce(&mut BlockingCustodyClient) -> Result<T, CustodyClientError> + Send + 'static,
) -> Result<T, CustodyClientError> {
    let (reply, answer) = mpsc::channel();
    let deadline = timeout
        .map(|duration| Instant::now().checked_add(duration).ok_or_else(timed_out))
        .transpose()?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let check = cancelled.clone();
    let job = Job {
        deadline,
        cancelled: check.clone(),
        call: Box::new(move |client| {
            if check.load(Ordering::SeqCst) || deadline.is_some_and(|end| Instant::now() >= end) {
                return true;
            }
            match client {
                Some(client) => {
                    let result = call(client);
                    let healthy = !matches!(
                        result,
                        Err(CustodyClientError::Transport(_) | CustodyClientError::Absent(_))
                    );
                    let _ = reply.send(result);
                    healthy
                },
                None => {
                    let _ = reply.send(Err(CustodyClientError::Absent(AppClientError::Closed)));
                    false
                },
            }
        }),
    };
    jobs.send(job).map_err(|_| closed())?;
    let result = match deadline {
        Some(deadline) => answer
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => timed_out(),
                mpsc::RecvTimeoutError::Disconnected => closed(),
            }),
        None => answer.recv().map_err(|_| closed()),
    };
    cancelled.store(true, Ordering::SeqCst);
    result?
}

mod connection;

mod device;
pub use device::CustodyDeviceKeys;

mod payload;
mod unassociated;
mod shared_key;

mod watcher;
