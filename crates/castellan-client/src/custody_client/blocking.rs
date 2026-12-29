use super::*;

pub struct BlockingCustodyClient {
    runtime: tokio::runtime::Runtime,
    client: CustodyClient,
    timeout: Option<std::time::Duration>,
}

fn deadline_error() -> CustodyClientError {
    CustodyClientError::Transport(AppClientError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "custody operation deadline elapsed",
    )))
}

impl BlockingCustodyClient {
    pub fn status_at_timeout(
        endpoint: &str,
        app: AppId,
        profile: Option<ProfileId>,
        timeout: std::time::Duration,
    ) -> Result<ResidentStatus, CustodyClientError> {
        Self::status_at_timeout_with(endpoint, app, None, profile, timeout)
    }

    pub fn status_at_timeout_with(
        endpoint: &str,
        app: AppId,
        declaration: Option<AppDeclaration>,
        profile: Option<ProfileId>,
        timeout: std::time::Duration,
    ) -> Result<ResidentStatus, CustodyClientError> {
        expect_status(Self::call_at_timeout_with(
            endpoint,
            app,
            declaration,
            profile,
            CustodyCall::Status,
            timeout,
        )?)
    }

    pub fn call_at_timeout(
        endpoint: &str,
        app: AppId,
        profile: Option<ProfileId>,
        call: CustodyCall,
        timeout: std::time::Duration,
    ) -> Result<CustodyAnswer, CustodyClientError> {
        Self::call_at_timeout_with(endpoint, app, None, profile, call, timeout)
    }

    pub fn call_at_timeout_with(
        endpoint: &str,
        app: AppId,
        declaration: Option<AppDeclaration>,
        profile: Option<ProfileId>,
        call: CustodyCall,
        timeout: std::time::Duration,
    ) -> Result<CustodyAnswer, CustodyClientError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| CustodyClientError::Absent(AppClientError::Io(error)))?;
        runtime.block_on(async {
            tokio::time::timeout(timeout, async {
                let mut client = CustodyClient::open_at_with(endpoint, app, declaration).await?;
                client.speak_as(profile);
                client.call(call).await
            })
            .await
            .map_err(|_| {
                CustodyClientError::Transport(AppClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "custody status deadline elapsed",
                )))
            })?
        })
    }

    pub fn open(app: AppId) -> Result<Self, CustodyClientError> {
        Self::open_at(&configured_app_endpoint(), app)
    }

    pub fn open_at(endpoint: &str, app: AppId) -> Result<Self, CustodyClientError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| CustodyClientError::Absent(AppClientError::Io(error)))?;
        let client = runtime.block_on(CustodyClient::open_at(endpoint, app))?;
        Ok(Self {
            runtime,
            client,
            timeout: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn over_stream(stream: tokio::io::DuplexStream, app: AppId) -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let hello = ostiary::app_admission::AppHello::new(app);
        let inner = runtime
            .block_on(AppConnection::open_over(Box::new(stream), hello))
            .unwrap();
        Self {
            runtime,
            client: CustodyClient {
                inner,
                profile: None,
            },
            timeout: None,
        }
    }

    pub fn open_declared(
        app: AppId,
        declaration: AppDeclaration,
    ) -> Result<Self, CustodyClientError> {
        Self::open_declared_at(&configured_app_endpoint(), app, declaration)
    }

    pub fn open_declared_at(
        endpoint: &str,
        app: AppId,
        declaration: AppDeclaration,
    ) -> Result<Self, CustodyClientError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| CustodyClientError::Absent(AppClientError::Io(error)))?;
        let client = runtime.block_on(CustodyClient::open_at_with(
            endpoint,
            app,
            Some(declaration),
        ))?;
        Ok(Self {
            runtime,
            client,
            timeout: None,
        })
    }

    pub fn open_at_timeout(
        endpoint: &str,
        app: AppId,
        timeout: std::time::Duration,
    ) -> Result<Self, CustodyClientError> {
        Self::open_at_timeout_with(endpoint, app, None, timeout)
    }

    pub fn open_at_timeout_with(
        endpoint: &str,
        app: AppId,
        declaration: Option<AppDeclaration>,
        timeout: std::time::Duration,
    ) -> Result<Self, CustodyClientError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| CustodyClientError::Absent(AppClientError::Io(error)))?;
        let client = runtime.block_on(async {
            tokio::time::timeout(
                timeout,
                CustodyClient::open_at_with(endpoint, app, declaration),
            )
            .await
            .map_err(|_| deadline_error())?
        })?;
        Ok(Self {
            runtime,
            client,
            timeout: Some(timeout),
        })
    }

    pub(crate) fn set_call_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.timeout = timeout;
    }

    pub fn speak_as(&mut self, profile: Option<ProfileId>) {
        self.client.speak_as(profile);
    }

    pub fn call(&mut self, call: CustodyCall) -> Result<CustodyAnswer, CustodyClientError> {
        match self.timeout {
            Some(timeout) => self.runtime.block_on(async {
                tokio::time::timeout(timeout, self.client.call(call))
                    .await
                    .map_err(|_| deadline_error())?
            }),
            None => self.runtime.block_on(self.client.call(call)),
        }
    }

    pub fn status(&mut self) -> Result<ResidentStatus, CustodyClientError> {
        expect_status(self.call(CustodyCall::Status)?)
    }

    pub fn roster(&mut self) -> Result<Roster, CustodyClientError> {
        expect_roster(self.call(CustodyCall::Roster)?)
    }

    pub fn release(
        &mut self,
        source: KeySource,
        salts: Vec<Vec<u8>>,
    ) -> Result<Secrets, CustodyClientError> {
        expect_secrets(self.call(CustodyCall::Release { source, salts })?)
    }

    pub fn attest(
        &mut self,
        source: KeySource,
        salt: Vec<u8>,
    ) -> Result<DerivedKeyAttestation, CustodyClientError> {
        expect_attestation(self.call(CustodyCall::Attest { source, salt })?)
    }

    pub fn sign(
        &mut self,
        source: KeySource,
        salt: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<([u8; 32], Vec<u8>), CustodyClientError> {
        expect_signature(self.call(CustodyCall::Sign {
            source,
            salt,
            message,
        })?)
    }

    pub fn issue_station_grant(
        &mut self,
        request: StationGrantRequest,
        issuer_public_key: [u8; 32],
    ) -> Result<DeviceGrantSet, CustodyClientError> {
        expect_grant(self.call(CustodyCall::IssueStationGrant {
            request,
            issuer_public_key,
        })?)
    }

    pub fn release_epoch_keys(
        &mut self,
        persona: uuid::Uuid,
        device_label: Option<String>,
        keys: Vec<EpochKeyRequest>,
    ) -> Result<Vec<ReleasedEpochKey>, CustodyClientError> {
        expect_epoch_keys(&keys, self.call(CustodyCall::ReleaseEpochKeys {
            persona,
            device_label,
            keys: keys.clone(),
        })?)
    }

    pub fn device_carrier_key(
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
        expect_device_carrier(self.call(call)?)
    }

    pub fn device_agreement_key(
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
        expect_device_agreement(self.call(call)?)
    }

    pub fn device_author_key(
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
        expect_device_author(self.call(call)?)
    }

    pub fn device_author_sign(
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
        expect_signature(self.call(call)?)
    }

    pub fn revoke_device(
        &mut self,
        device_id: DeviceId,
    ) -> Result<RemoteAuthRevocationOutcome, CustodyClientError> {
        expect_revoked(self.call(CustodyCall::RevokeDevice {
            device_id: *device_id.as_uuid(),
        })?)
    }
}
