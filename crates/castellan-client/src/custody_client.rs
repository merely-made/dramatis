// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The application side of the custody route: how an app reaches identity
//! and secrets by calling djinn (dramatis repo plan, D5).
//!
//! [`CustodyClient`] is async, for an app that already runs tokio;
//! [`BlockingCustodyClient`] owns a current-thread runtime, for a CLI or a
//! synchronous seam, and must not be used from inside a runtime.
//!
//! **Pending (D12).** When djinn is absent or Locked an app shows the identity
//! as pending: it never falls back to a key of its own and never writes
//! unsealed, and it may still read already-public state.
//! [`CustodyClientError::is_pending`] is the one test for that.
//!
//! **Releases (D11).** [`CustodyClient::release`] returns a
//! [`RetainedKeys`] that answers exactly the salts asked for, every other salt
//! being Locked, with each attestation checked against the released master.
//! An app holding one watches [`CustodyClient::watch_lock`] and drops it
//! when the vault locks.

use dramatis::roster::Roster;
use dramatis::view::VaultLockView;
use insigne::DerivedKeyAttestation;
use personae::carry::{DeviceGrantSet, DeviceId, RemoteAuthRevocationOutcome};
use personae::{Ed25519Keypair, Ed25519PublicKey, IdentityError, ProfileId, RetainedKeys};

use crate::custody::{
    CUSTODY_ROUTE, CustodyAnswer, CustodyCall, CustodyRefusal, EpochKeyRequest, KeySource,
    ReleasedDeviceKey, ReleasedEpochKey, ResidentStatus, StationGrantRequest,
};
use ostiary::app_admission::{AppId, AppRouteId, configured_app_endpoint};
use ostiary::app_client::{AppClientError, AppConnection};
use ostiary::declaration::AppDeclaration;

/// Why a custody call did not answer.
#[derive(Debug, thiserror::Error)]
pub enum CustodyClientError {
    /// djinn's door could not be reached: the resident is not running, or
    /// this app is not admitted to the custody route.
    #[error("djinn is not reachable: {0}")]
    Absent(AppClientError),
    /// djinn answered with a refusal.
    #[error(transparent)]
    Refused(#[from] CustodyRefusal),
    /// The conversation broke after it opened.
    #[error(transparent)]
    Transport(#[from] AppClientError),
    /// djinn answered a different question.
    #[error("djinn answered {got} to a {asked} call")]
    UnexpectedAnswer {
        asked: &'static str,
        got: &'static str,
    },
    /// A release did not check out against its own attestations.
    #[error("the released keys did not verify: {0}")]
    Release(IdentityError),
}

impl CustodyClientError {
    /// Whether the app must show its identity as pending (D12): djinn is
    /// absent, or the vault is Locked. Every other error is a real failure.
    pub fn is_pending(&self) -> bool {
        matches!(
            self,
            Self::Absent(_) | Self::Refused(CustodyRefusal::Locked)
        )
    }
}

/// An open custody session against djinn, as one application.
pub struct CustodyClient {
    inner: AppConnection,
    profile: Option<ProfileId>,
}

impl CustodyClient {
    /// Connect to the configured first-party endpoint as `app`.
    pub async fn open(app: AppId) -> Result<Self, CustodyClientError> {
        Self::open_at(&configured_app_endpoint(), app).await
    }

    /// The same, at an explicit endpoint. Tests and receipts use this.
    pub async fn open_at(endpoint: &str, app: AppId) -> Result<Self, CustodyClientError> {
        let route = AppRouteId::new(CUSTODY_ROUTE).expect("the custody route id is valid");
        let inner = AppConnection::open_route_at(endpoint, app, route)
            .await
            .map_err(CustodyClientError::Absent)?;
        Ok(Self {
            inner,
            profile: None,
        })
    }

    /// Connect to the configured endpoint as `app`, carrying its declaration.
    /// Djinn then answers only the custody the declaration names and the
    /// owner grants.
    pub async fn open_declared(
        app: AppId,
        declaration: AppDeclaration,
    ) -> Result<Self, CustodyClientError> {
        Self::open_declared_at(&configured_app_endpoint(), app, declaration).await
    }

    /// The same, at an explicit endpoint.
    pub async fn open_declared_at(
        endpoint: &str,
        app: AppId,
        declaration: AppDeclaration,
    ) -> Result<Self, CustodyClientError> {
        Self::open_at_with(endpoint, app, Some(declaration)).await
    }

    /// Connect at `endpoint` as `app`, carrying `declaration` when there is one.
    pub async fn open_at_with(
        endpoint: &str,
        app: AppId,
        declaration: Option<AppDeclaration>,
    ) -> Result<Self, CustodyClientError> {
        let Some(declaration) = declaration else {
            return Self::open_at(endpoint, app).await;
        };
        let route = AppRouteId::new(CUSTODY_ROUTE).expect("the custody route id is valid");
        let inner = AppConnection::open_declared_route_at(endpoint, app, route, declaration)
            .await
            .map_err(CustodyClientError::Absent)?;
        Ok(Self {
            inner,
            profile: None,
        })
    }

    /// One raw call. The typed calls below are what an app normally uses.
    pub async fn call(&mut self, call: CustodyCall) -> Result<CustodyAnswer, CustodyClientError> {
        let call = match &self.profile {
            Some(profile) if call.answers_as_profile() => CustodyCall::AsProfile {
                profile: profile.clone(),
                inner: Box::new(call),
            },
            _ => call,
        };
        Ok(self
            .inner
            .call::<_, Result<CustodyAnswer, CustodyRefusal>>(call)
            .await??)
    }

    /// Speak as persona `profile` from now on, without switching djinn to
    /// it: status, releases, attestations and signatures answer for that
    /// persona (D13). `None` returns to the persona in use.
    pub fn speak_as(&mut self, profile: Option<ProfileId>) {
        self.profile = profile;
    }

    /// The lock, the protection and the public roots.
    pub async fn status(&mut self) -> Result<ResidentStatus, CustodyClientError> {
        expect_status(self.call(CustodyCall::Status).await?)
    }

    pub async fn unlock_native(&mut self) -> Result<(), CustodyClientError> {
        expect_done(self.call(CustodyCall::UnlockNative).await?)
    }
    pub async fn change_passphrase_native(
        &mut self,
    ) -> Result<dramatis::authentication::PassphraseChangeReceiptV1, CustodyClientError> {
        match self
            .call(CustodyCall::ChangePassphraseNative(Default::default()))
            .await?
        {
            CustodyAnswer::PassphraseChange { receipt } => Ok(receipt),
            other => Err(mismatch("passphrase change", &other)),
        }
    }
    pub async fn lock_vault(&mut self) -> Result<(), CustodyClientError> {
        expect_done(self.call(CustodyCall::LockVault).await?)
    }
    /// The vault's personas, for a picker.
    pub async fn roster(&mut self) -> Result<Roster, CustodyClientError> {
        expect_roster(self.call(CustodyCall::Roster).await?)
    }

    /// Switch the persona in use.
    pub async fn choose_profile(&mut self, profile: ProfileId) -> Result<(), CustodyClientError> {
        expect_done(self.call(CustodyCall::ChooseProfile { profile }).await?)
    }

    /// Mint a persona and switch to it.
    pub async fn create_profile(
        &mut self,
        profile: ProfileId,
        display_name: impl Into<String>,
    ) -> Result<(), CustodyClientError> {
        let display_name = display_name.into();
        expect_done(
            self.call(CustodyCall::CreateProfile {
                profile,
                display_name,
            })
            .await?,
        )
    }

    /// The derived keys for `salts`, released under djinn's policy (D11).
    pub async fn release(
        &mut self,
        source: KeySource,
        salts: Vec<Vec<u8>>,
    ) -> Result<Released, CustodyClientError> {
        expect_released(self.call(CustodyCall::Release { source, salts }).await?)
    }

    /// The master's attestation for the key `salt` derives.
    pub async fn attest(
        &mut self,
        source: KeySource,
        salt: Vec<u8>,
    ) -> Result<DerivedKeyAttestation, CustodyClientError> {
        expect_attestation(self.call(CustodyCall::Attest { source, salt }).await?)
    }

    /// Sign `message` inside djinn with the key `salt` derives: the signing
    /// key's public half and the signature.
    pub async fn sign(
        &mut self,
        source: KeySource,
        salt: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<([u8; 32], Vec<u8>), CustodyClientError> {
        expect_signature(
            self.call(CustodyCall::Sign {
                source,
                salt,
                message,
            })
            .await?,
        )
    }

    /// Issue a sited station's grant with the wallet (D17).
    pub async fn issue_station_grant(
        &mut self,
        request: StationGrantRequest,
        issuer_public_key: [u8; 32],
    ) -> Result<DeviceGrantSet, CustodyClientError> {
        expect_grant(
            self.call(CustodyCall::IssueStationGrant {
                request,
                issuer_public_key,
            })
            .await?,
        )
    }

    /// Revoke one delegated device in the wallet.
    pub async fn revoke_device(
        &mut self,
        device_id: DeviceId,
    ) -> Result<RemoteAuthRevocationOutcome, CustodyClientError> {
        expect_revoked(
            self.call(CustodyCall::RevokeDevice {
                device_id: *device_id.as_uuid(),
            })
            .await?,
        )
    }

    /// Keys derived from `persona`'s current private epoch, released under
    /// djinn's policy (D11), in request order.
    pub async fn release_epoch_keys(
        &mut self,
        persona: uuid::Uuid,
        device_label: Option<String>,
        keys: Vec<EpochKeyRequest>,
    ) -> Result<Vec<ReleasedEpochKey>, CustodyClientError> {
        expect_epoch_keys(
            self.call(CustodyCall::ReleaseEpochKeys {
                persona,
                device_label,
                keys,
            })
            .await?,
        )
    }

    /// This machine's carrier key for wallet `persona` under `label`.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal, or a transport error.
    pub async fn device_carrier_key(
        &mut self,
        persona: uuid::Uuid,
        device_label: Option<String>,
        label: Vec<u8>,
    ) -> Result<ReleasedDeviceKey, CustodyClientError> {
        let call = CustodyCall::DeviceCarrierKey {
            persona,
            device_label,
            label,
        };
        expect_device_carrier(self.call(call).await?)
    }

    /// This machine's X25519 key-agreement key for `persona` under `label`.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal, or a transport error.
    pub async fn device_agreement_key(
        &mut self,
        persona: uuid::Uuid,
        device_label: Option<String>,
        label: Vec<u8>,
    ) -> Result<ReleasedDeviceKey, CustodyClientError> {
        let call = CustodyCall::DeviceAgreementKey {
            persona,
            device_label,
            label,
        };
        expect_device_agreement(self.call(call).await?)
    }

    /// The public key of this machine's author key under `label`.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal, or a transport error.
    pub async fn device_author_key(
        &mut self,
        persona: uuid::Uuid,
        device_label: Option<String>,
        label: Vec<u8>,
    ) -> Result<[u8; 32], CustodyClientError> {
        let call = CustodyCall::DeviceAuthorKey {
            persona,
            device_label,
            label,
        };
        expect_device_author(self.call(call).await?)
    }

    /// Sign `message` in djinn with this machine's author key under `label`:
    /// the author's public key and the signature.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal, or a transport error.
    pub async fn device_author_sign(
        &mut self,
        persona: uuid::Uuid,
        device_label: Option<String>,
        label: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<([u8; 32], Vec<u8>), CustodyClientError> {
        let call = CustodyCall::DeviceAuthorSign {
            persona,
            device_label,
            label,
            message,
        };
        expect_signature(self.call(call).await?)
    }

    /// Wait until the lock leaves `seen`; the new state.
    pub async fn watch_lock(
        &mut self,
        seen: VaultLockView,
    ) -> Result<VaultLockView, CustodyClientError> {
        expect_lock(self.call(CustodyCall::WatchLock { seen }).await?)
    }
}

fn answer_name(answer: &CustodyAnswer) -> &'static str {
    match answer {
        CustodyAnswer::PassphraseChange { .. } => "a passphrase change receipt",
        CustodyAnswer::Payload { .. } => "a retained payload",
        CustodyAnswer::VaultOutput { .. } => "vault output",
        CustodyAnswer::VaultEnrollment { .. } => "vault enrollment",
        CustodyAnswer::Status(_) => "a status",
        CustodyAnswer::Roster(_) => "a roster",
        CustodyAnswer::Done => "done",
        CustodyAnswer::Released { .. } => "a release",
        CustodyAnswer::Attestation(_) => "an attestation",
        CustodyAnswer::Signature { .. } => "a signature",
        CustodyAnswer::StationGrant(_) => "a station grant",
        CustodyAnswer::Revoked(_) => "a revocation",
        CustodyAnswer::Lock(_) => "a lock state",
        CustodyAnswer::EpochKeys { .. } => "epoch keys",
        CustodyAnswer::DeviceCarrierKey(_) => "a device carrier key",
        CustodyAnswer::DeviceAgreementKey(_) => "a device key-agreement key",
        CustodyAnswer::DeviceAuthorKey { .. } => "a device author key",
        CustodyAnswer::Documents(_) => "a persona's documents",
        CustodyAnswer::Pairing(_) => "a pairing step",
        CustodyAnswer::DocumentTaken(_) => "a taken document",
        CustodyAnswer::Refresh { .. } => "a refresh message",
        CustodyAnswer::Refreshed(_) => "an installed refresh",
    }
}

fn mismatch(asked: &'static str, got: &CustodyAnswer) -> CustodyClientError {
    CustodyClientError::UnexpectedAnswer {
        asked,
        got: answer_name(got),
    }
}

fn expect_status(answer: CustodyAnswer) -> Result<ResidentStatus, CustodyClientError> {
    match answer {
        CustodyAnswer::Status(status) => Ok(status),
        other => Err(mismatch("status", &other)),
    }
}

fn expect_roster(answer: CustodyAnswer) -> Result<Roster, CustodyClientError> {
    match answer {
        CustodyAnswer::Roster(roster) => Ok(roster),
        other => Err(mismatch("roster", &other)),
    }
}

fn expect_done(answer: CustodyAnswer) -> Result<(), CustodyClientError> {
    match answer {
        CustodyAnswer::Done => Ok(()),
        other => Err(mismatch("profile", &other)),
    }
}

/// Keys custody released (D11), each checked against its attestation and
/// the master. P5 ends this release for every keypair; it carries the
/// callers not yet moved to signing inside custody.
pub struct Released {
    /// The master the keys derive from.
    pub master: Ed25519PublicKey,
    /// Each salt with its keypair and the master's attestation.
    pub keys: Vec<(Vec<u8>, Ed25519Keypair, DerivedKeyAttestation)>,
}

/// Names the salts; never prints a key.
impl std::fmt::Debug for Released {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let salts: Vec<_> = self.keys.iter().map(|(salt, _, _)| salt).collect();
        f.debug_struct("Released")
            .field("salts", &salts)
            .finish_non_exhaustive()
    }
}

impl Released {
    /// As a retained set, which signs and never hands its keys on (persona
    /// document D95).
    pub fn into_retained(self) -> Result<RetainedKeys, IdentityError> {
        RetainedKeys::from_released(self.master, self.keys)
    }
}

fn expect_released(answer: CustodyAnswer) -> Result<Released, CustodyClientError> {
    let (master, keys) = match answer {
        CustodyAnswer::Released { master, keys } => (master, keys),
        other => return Err(mismatch("release", &other)),
    };
    let master = Ed25519PublicKey::from_bytes(&master).map_err(CustodyClientError::Release)?;
    let keys: Vec<_> = keys
        .iter()
        .map(|key| {
            (
                key.salt.clone(),
                Ed25519Keypair::from_seed(key.seed),
                key.attestation.clone(),
            )
        })
        .collect();
    // The checks a retained set makes: each attestation checks under its
    // salt and names this master and the key it came with.
    RetainedKeys::from_released(master, keys.iter().cloned())
        .map_err(CustodyClientError::Release)?;
    Ok(Released { master, keys })
}

fn expect_attestation(answer: CustodyAnswer) -> Result<DerivedKeyAttestation, CustodyClientError> {
    match answer {
        CustodyAnswer::Attestation(attestation) => Ok(attestation),
        other => Err(mismatch("attest", &other)),
    }
}

fn expect_signature(answer: CustodyAnswer) -> Result<([u8; 32], Vec<u8>), CustodyClientError> {
    match answer {
        CustodyAnswer::Signature {
            public_key,
            signature,
        } => Ok((public_key, signature)),
        other => Err(mismatch("sign", &other)),
    }
}

fn expect_grant(answer: CustodyAnswer) -> Result<DeviceGrantSet, CustodyClientError> {
    match answer {
        CustodyAnswer::StationGrant(grant) => Ok(grant),
        other => Err(mismatch("station grant", &other)),
    }
}

fn expect_revoked(
    answer: CustodyAnswer,
) -> Result<RemoteAuthRevocationOutcome, CustodyClientError> {
    match answer {
        CustodyAnswer::Revoked(outcome) => Ok(outcome),
        other => Err(mismatch("revoke", &other)),
    }
}

fn expect_epoch_keys(answer: CustodyAnswer) -> Result<Vec<ReleasedEpochKey>, CustodyClientError> {
    match answer {
        CustodyAnswer::EpochKeys { keys } => Ok(keys),
        other => Err(mismatch("release epoch keys", &other)),
    }
}

fn expect_device_carrier(answer: CustodyAnswer) -> Result<ReleasedDeviceKey, CustodyClientError> {
    match answer {
        CustodyAnswer::DeviceCarrierKey(key) => Ok(key),
        other => Err(mismatch("device carrier key", &other)),
    }
}

fn expect_device_agreement(answer: CustodyAnswer) -> Result<ReleasedDeviceKey, CustodyClientError> {
    match answer {
        CustodyAnswer::DeviceAgreementKey(key) => Ok(key),
        other => Err(mismatch("device key-agreement key", &other)),
    }
}

fn expect_device_author(answer: CustodyAnswer) -> Result<[u8; 32], CustodyClientError> {
    match answer {
        CustodyAnswer::DeviceAuthorKey { public_key } => Ok(public_key),
        other => Err(mismatch("device author key", &other)),
    }
}

fn expect_lock(answer: CustodyAnswer) -> Result<VaultLockView, CustodyClientError> {
    match answer {
        CustodyAnswer::Lock(lock) => Ok(lock),
        other => Err(mismatch("watch lock", &other)),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod connection_tests;

mod blocking;
mod documents;
mod pairing;
mod refresh;

pub use blocking::BlockingCustodyClient;
