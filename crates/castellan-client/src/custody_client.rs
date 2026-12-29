use dramatis::roster::Roster;
use dramatis::view::VaultLockView;
use insigne::DerivedKeyAttestation;
use personae::carry::{DeviceGrantSet, DeviceId, RemoteAuthRevocationOutcome};
use personae::{Ed25519PublicKey, IdentityError, ProfileId};
use zeroize::Zeroizing;

use crate::custody::{
    CUSTODY_ROUTE, CustodyAnswer, CustodyCall, CustodyRefusal, EpochKeyRequest, KeySource,
    ReleasedDeviceKey, ReleasedEpochKey, ResidentStatus, StationGrantRequest,
};
use ostiary::app_admission::{AppId, AppRouteId, configured_app_endpoint};
use ostiary::app_client::{AppClientError, AppConnection};
use ostiary::declaration::AppDeclaration;

#[derive(Debug, thiserror::Error)]
pub enum CustodyClientError {
    #[error("djinn is not reachable: {0}")]
    Absent(AppClientError),
    #[error(transparent)]
    Refused(#[from] CustodyRefusal),
    #[error(transparent)]
    Transport(#[from] AppClientError),
    #[error("djinn answered {got} to a {asked} call")]
    UnexpectedAnswer {
        asked: &'static str,
        got: &'static str,
    },
    #[error("the released keys did not verify: {0}")]
    Release(IdentityError),
}

impl CustodyClientError {
    pub fn is_pending(&self) -> bool {
        matches!(
            self,
            Self::Absent(_) | Self::Refused(CustodyRefusal::Locked)
        )
    }
}

pub struct CustodyClient {
    inner: AppConnection,
    profile: Option<ProfileId>,
}

impl CustodyClient {
    pub async fn open(app: AppId) -> Result<Self, CustodyClientError> {
        Self::open_at(&configured_app_endpoint(), app).await
    }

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

    pub async fn open_declared(
        app: AppId,
        declaration: AppDeclaration,
    ) -> Result<Self, CustodyClientError> {
        Self::open_declared_at(&configured_app_endpoint(), app, declaration).await
    }

    pub async fn open_declared_at(
        endpoint: &str,
        app: AppId,
        declaration: AppDeclaration,
    ) -> Result<Self, CustodyClientError> {
        Self::open_at_with(endpoint, app, Some(declaration)).await
    }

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

    pub fn speak_as(&mut self, profile: Option<ProfileId>) {
        self.profile = profile;
    }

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
    pub async fn roster(&mut self) -> Result<Roster, CustodyClientError> {
        expect_roster(self.call(CustodyCall::Roster).await?)
    }

    pub async fn choose_profile(&mut self, profile: ProfileId) -> Result<(), CustodyClientError> {
        expect_done(self.call(CustodyCall::ChooseProfile { profile }).await?)
    }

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

    pub async fn release(
        &mut self,
        source: KeySource,
        salts: Vec<Vec<u8>>,
    ) -> Result<Secrets, CustodyClientError> {
        expect_secrets(self.call(CustodyCall::Release { source, salts }).await?)
    }

    pub async fn attest(
        &mut self,
        source: KeySource,
        salt: Vec<u8>,
    ) -> Result<DerivedKeyAttestation, CustodyClientError> {
        expect_attestation(self.call(CustodyCall::Attest { source, salt }).await?)
    }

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

    pub async fn release_epoch_keys(
        &mut self,
        persona: uuid::Uuid,
        device_label: Option<String>,
        keys: Vec<EpochKeyRequest>,
    ) -> Result<Vec<ReleasedEpochKey>, CustodyClientError> {
        expect_epoch_keys(
            &keys,
            self.call(CustodyCall::ReleaseEpochKeys {
                persona,
                device_label,
                keys: keys.clone(),
            })
            .await?,
        )
    }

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
        CustodyAnswer::Secrets { .. } => "secrets",
        CustodyAnswer::Attestation(_) => "an attestation",
        CustodyAnswer::Signature { .. } => "a signature",
        CustodyAnswer::StationGrant(_) => "a station grant",
        CustodyAnswer::Revoked(_) => "a revocation",
        CustodyAnswer::Lock(_) => "a lock state",
        CustodyAnswer::EpochKeys { .. } => "epoch keys",
        CustodyAnswer::SharedKey(_) => "a shared key",
        CustodyAnswer::DeviceCarrierKey(_) => "a device carrier key",
        CustodyAnswer::DeviceAgreementKey(_) => "a device key-agreement key",
        CustodyAnswer::DeviceAuthorKey { .. } => "a device author key",
        CustodyAnswer::UnassociatedKey { .. } => "an unassociated key",
        CustodyAnswer::Documents(_) => "a persona's documents",
        CustodyAnswer::RosterDeviceId { .. } => "a roster device id",
        CustodyAnswer::Pairing(_) => "a pairing step",
        CustodyAnswer::DocumentTaken(_) => "a taken document",
        CustodyAnswer::Refresh { .. } => "a refresh message",
        CustodyAnswer::Refreshed(_) => "an installed refresh",
        CustodyAnswer::PersonaSeated { .. } => "a persona made or restored",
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

pub struct Secrets {
    pub master: Ed25519PublicKey,
    pub secrets: Vec<(Vec<u8>, Zeroizing<[u8; 32]>)>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let salts: Vec<_> = self.secrets.iter().map(|(salt, _)| salt).collect();
        f.debug_struct("Secrets")
            .field("salts", &salts)
            .finish_non_exhaustive()
    }
}

impl Secrets {
    pub fn take(&mut self, salt: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let at = self.secrets.iter().position(|(asked, _)| asked == salt)?;
        Some(self.secrets.swap_remove(at).1)
    }
}

fn expect_secrets(answer: CustodyAnswer) -> Result<Secrets, CustodyClientError> {
    let (master, released) = match answer {
        CustodyAnswer::Secrets { master, secrets } => (master, secrets),
        other => return Err(mismatch("release", &other)),
    };
    let master = Ed25519PublicKey::from_bytes(&master).map_err(CustodyClientError::Release)?;
    let secrets = released
        .iter()
        .map(|secret| (secret.salt.clone(), Zeroizing::new(secret.secret)))
        .collect();
    Ok(Secrets { master, secrets })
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

fn expect_epoch_keys(
    requested: &[EpochKeyRequest],
    answer: CustodyAnswer,
) -> Result<Vec<ReleasedEpochKey>, CustodyClientError> {
    match answer {
        CustodyAnswer::EpochKeys { keys }
            if keys.len() == requested.len() && keys.iter().zip(requested).all(|(key, req)| {
                req.receipt().as_ref() == Some(&key.request) && req.generation.is_none_or(|id| id == key.generation)
            }) => Ok(keys),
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
mod roster;
mod unassociated;
mod pairing;
mod persona_words;
mod refresh;
mod shared_key;

pub use blocking::BlockingCustodyClient;
