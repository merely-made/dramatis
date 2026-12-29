use super::*;
use notochord::permits::{Access, Permit};

impl RemoteHost {
    pub(super) fn wallet_epoch_keys(
        &self,
        persona: PersonaId,
        device_label: Option<&str>,
        requests: &[EpochKeyRequest],
    ) -> Result<Vec<ReleasedEpochKey>, CustodyRefusal> {
        let operation = Operation::EpochKeys {
            persona: persona.as_uuid().to_string(),
            device_label: device_label.map(str::to_string),
            keys: crate::custody::generations::wire(requests),
        };
        let Answer::EpochKeys { keys } = self.call(operation, PROMPTED)? else {
            return Err(unexpected());
        };
        crate::custody::generations::checked(requests, keys)
    }

    pub(super) fn wallet_device_carrier(
        &self,
        persona: PersonaId,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<ReleasedDeviceKey, CustodyRefusal> {
        let operation = Operation::DeviceCarrierKey {
            persona: persona.as_uuid().to_string(),
            device_label: device_label.map(str::to_string),
            label: Bytes(label.to_vec()),
        };
        let Answer::Seed { public_key, seed } = self.call(operation, PROMPTED)? else {
            return Err(unexpected());
        };
        let seed = <[u8; 32]>::try_from(seed.expose()).map_err(|_| unexpected())?;
        let released = ReleasedDeviceKey { public_key, seed };
        match Ed25519Keypair::from_seed(released.seed)
            .public_key()
            .to_bytes()
            == public_key
        {
            true => Ok(released),
            false => Err(unexpected()),
        }
    }

    pub(super) fn wallet_device_agreement(
        &self,
        persona: PersonaId,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<ReleasedDeviceKey, CustodyRefusal> {
        let operation = Operation::DeviceAgreementKey {
            persona: persona.as_uuid().to_string(),
            device_label: device_label.map(str::to_string),
            label: Bytes(label.to_vec()),
        };
        let Answer::Seed { public_key, seed } = self.call(operation, PROMPTED)? else {
            return Err(unexpected());
        };
        let seed = <[u8; 32]>::try_from(seed.expose()).map_err(|_| unexpected())?;
        let released = ReleasedDeviceKey { public_key, seed };
        match personae::DeviceAgreement::from_secret(released.seed).public_key() == public_key {
            true => Ok(released),
            false => Err(unexpected()),
        }
    }

    pub(super) fn wallet_device_author(
        &self,
        persona: PersonaId,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<[u8; 32], CustodyRefusal> {
        let operation = Operation::DeviceAuthorKey {
            persona: persona.as_uuid().to_string(),
            device_label: device_label.map(str::to_string),
            label: Bytes(label.to_vec()),
        };
        let Answer::PublicKey { key, .. } = self.call(operation, PROMPTED)? else {
            return Err(unexpected());
        };
        Ok(key)
    }

    pub(super) fn wallet_device_sign(
        &self,
        persona: PersonaId,
        device_label: Option<&str>,
        label: &[u8],
        message: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), CustodyRefusal> {
        let operation = Operation::DeviceAuthorSign {
            persona: persona.as_uuid().to_string(),
            device_label: device_label.map(str::to_string),
            label: Bytes(label.to_vec()),
            message: Bytes(message.to_vec()),
        };
        let Answer::Signature {
            public_key,
            signature,
            ..
        } = self.call(operation, PROMPTED)?
        else {
            return Err(unexpected());
        };
        verify(&public_key, &signature, message)?;
        Ok((public_key, signature.to_vec()))
    }

    pub(super) fn wallet_shared_data_permit(
        &self,
        persona: PersonaId,
        device_label: Option<&str>,
        label: &[u8],
        access: Access,
    ) -> Result<Permit, CustodyRefusal> {
        let operation = Operation::SharedDataPermit {
            persona: persona.as_uuid().to_string(),
            device_label: device_label.map(str::to_string),
            label: Bytes(label.to_vec()),
            write: access == Access::Write,
        };
        let Answer::Permit { bytes } = self.call(operation, PROMPTED)? else {
            return Err(unexpected());
        };
        Permit::from_bytes(&bytes.0)
            .ok()
            .filter(|permit| permit.access() == access)
            .ok_or_else(unexpected)
    }
}
