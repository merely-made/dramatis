use std::path::{Path, PathBuf};
use std::sync::Arc;

use castellan_client::custody::CustodyRefusal;
use personae::{
    DeviceAgreement, DeviceKeyProvider, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature,
    IdentityError, PersonaId,
};

use super::ResidentCustody;

#[derive(Clone)]
pub struct ResidentDeviceKeys {
    host: Arc<dyn ResidentCustody>,
    wallet: PathBuf,
    device_label: Option<String>,
}

impl ResidentDeviceKeys {
    pub fn new(host: Arc<dyn ResidentCustody>, wallet: PathBuf, device_label: Option<String>) -> Self {
        Self { host, wallet, device_label }
    }

    pub fn host(&self) -> &Arc<dyn ResidentCustody> {
        &self.host
    }

    pub fn wallet(&self) -> &Path {
        &self.wallet
    }

    pub fn device_label(&self) -> Option<&str> {
        self.device_label.as_deref()
    }

    fn key_error(&self, persona: PersonaId, refusal: CustodyRefusal) -> IdentityError {
        if matches!(refusal, CustodyRefusal::NoPersona)
            && let Ok(status) = self.host.application_status(Some(self.wallet()))
            && status.persona_public_key.as_ref().map(PersonaId::for_master) == Some(persona)
            && let Some(reason) = status.wallet_carry
        {
            return IdentityError::Backend(format!("{refusal}: {reason}"));
        }
        identity_error(refusal)
    }
}

impl DeviceKeyProvider for ResidentDeviceKeys {
    fn carrier_keypair(&self, persona: PersonaId, label: &[u8]) -> Result<Ed25519Keypair, IdentityError> {
        let released = self
            .host
            .device_carrier_key(&self.wallet, persona, self.device_label(), label)
            .map_err(|error| self.key_error(persona, error))?;
        let keypair = Ed25519Keypair::from_seed(released.seed);
        if keypair.public_key().to_bytes() != released.public_key {
            return Err(IdentityError::DerivationFailed(
                "custody's carrier key does not match its public key".into(),
            ));
        }
        Ok(keypair)
    }

    fn agreement_key(&self, persona: PersonaId, label: &[u8]) -> Result<DeviceAgreement, IdentityError> {
        let released = self
            .host
            .device_agreement_key(&self.wallet, persona, self.device_label(), label)
            .map_err(|error| self.key_error(persona, error))?;
        let key = DeviceAgreement::from_secret(released.seed);
        if key.public_key() != released.public_key {
            return Err(IdentityError::DerivationFailed(
                "custody's key-agreement key does not match its public key".into(),
            ));
        }
        Ok(key)
    }

    fn author_public_key(&self, persona: PersonaId, label: &[u8]) -> Result<Ed25519PublicKey, IdentityError> {
        let key = self
            .host
            .device_author_key(&self.wallet, persona, self.device_label(), label)
            .map_err(|error| self.key_error(persona, error))?;
        Ed25519PublicKey::from_bytes(&key)
    }

    fn author_sign(&self, persona: PersonaId, label: &[u8], message: &[u8]) -> Result<Ed25519Signature, IdentityError> {
        let (_, signature) = self
            .host
            .device_author_sign(&self.wallet, persona, self.device_label(), label, message)
            .map_err(|error| self.key_error(persona, error))?;
        let signature: [u8; 64] = signature
            .try_into()
            .map_err(|_| IdentityError::DerivationFailed("custody's signature is not 64 bytes".into()))?;
        Ok(Ed25519Signature::from_bytes(&signature))
    }
}

fn identity_error(refusal: CustodyRefusal) -> IdentityError {
    match refusal {
        CustodyRefusal::Locked => IdentityError::Locked,
        other => IdentityError::Backend(other.to_string()),
    }
}
