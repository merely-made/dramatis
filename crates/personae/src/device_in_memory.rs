use crate::carry::{DeviceId, LocalDeviceIdentity};
use crate::{
    DeviceAgreement, DeviceAuthor, DeviceKeyProvider, DeviceKeypair, Ed25519Keypair,
    Ed25519PublicKey, Ed25519Signature, IdentityError, PersonaId,
};

pub struct InMemoryDeviceKeys {
    device: LocalDeviceIdentity,
}

impl InMemoryDeviceKeys {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            device: LocalDeviceIdentity::new(DeviceId::new(), seed, "in memory".into()),
        }
    }

    pub fn device(&self) -> &LocalDeviceIdentity {
        &self.device
    }
}

impl DeviceKeyProvider for InMemoryDeviceKeys {
    fn carrier_keypair(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Ed25519Keypair, IdentityError> {
        DeviceKeypair::carrier(&self.device, persona, label).map(DeviceKeypair::into_keypair)
    }

    fn agreement_key(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<DeviceAgreement, IdentityError> {
        DeviceAgreement::new(&self.device, persona, label)
    }

    fn author_public_key(
        &self,
        persona: PersonaId,
        label: &[u8],
    ) -> Result<Ed25519PublicKey, IdentityError> {
        DeviceAuthor::new(&self.device, persona, label).map(|author| author.public_key())
    }

    fn author_sign(
        &self,
        persona: PersonaId,
        label: &[u8],
        message: &[u8],
    ) -> Result<Ed25519Signature, IdentityError> {
        DeviceAuthor::new(&self.device, persona, label).map(|author| author.sign(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_answers_what_the_device_derivations_give() {
        let keys = InMemoryDeviceKeys::from_seed([5; 32]);
        let persona = PersonaId::new();
        let carrier = DeviceKeypair::carrier(keys.device(), persona, b"place").unwrap();
        assert_eq!(
            keys.carrier_keypair(persona, b"place").unwrap().to_seed(),
            carrier.into_keypair().to_seed()
        );
        let author = DeviceAuthor::new(keys.device(), persona, b"place").unwrap();
        assert_eq!(keys.author_public_key(persona, b"place").unwrap(), author.public_key());
        let signature = keys.author_sign(persona, b"place", b"m").unwrap();
        assert!(author.public_key().verify(b"m", &signature));
        assert_ne!(
            keys.carrier_keypair(persona, b"other").unwrap().to_seed(),
            keys.carrier_keypair(persona, b"place").unwrap().to_seed()
        );
    }
}
