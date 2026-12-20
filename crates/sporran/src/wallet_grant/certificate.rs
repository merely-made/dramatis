use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use insigne::delegation::{DelegationId, SignedDelegationCertificate};
use personae::PersonaId;
use personae::carry::ACTION_PRIVATE_READ;
use personae::carry::{DeviceGrantSet, WALLET_SCHEMA_VERSION};
use serde::{Deserialize, Serialize};

use crate::wallet_store::{identity_grants_dir, save_bytes_atomic};

use super::{
    CarryRef, DeviceGrantError, DeviceId, KeyEpochId, WrappedEpochMaterial, blinded_epoch_index,
    decode_cbor, encode_cbor,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedEpochRecord {
    pub schema_version: u32,
    pub certificate: DelegationId,
    pub epochs: Vec<WrappedEpochMaterial>,
}

impl WrappedEpochRecord {
    pub fn new(certificate: DelegationId) -> Self {
        Self {
            schema_version: WALLET_SCHEMA_VERSION,
            certificate,
            epochs: Vec::new(),
        }
    }

    pub fn covers(&self, persona: PersonaId, epoch: KeyEpochId, wrapping_key: [u8; 32]) -> bool {
        let index = blinded_epoch_index(persona, epoch, wrapping_key);
        self.epochs.iter().any(|entry| entry.index == index)
    }

    pub fn content_ref(&self) -> Result<CarryRef, DeviceGrantError> {
        Ok(CarryRef::of(encode_epoch_record(self)?.as_slice()))
    }
}

pub fn requires_epoch_material(certificate: &SignedDelegationCertificate) -> bool {
    certificate
        .certificate
        .scope
        .actions
        .iter()
        .any(|action| action == ACTION_PRIVATE_READ)
}

pub fn device_certificate_path(data_root: &Path, device: DeviceId, persona: PersonaId) -> PathBuf {
    identity_grants_dir(data_root)
        .join(device.as_uuid().to_string())
        .join(format!("{}.cert", persona.as_uuid()))
}

pub fn wrapped_epoch_record_path(data_root: &Path, certificate: DelegationId) -> PathBuf {
    identity_grants_dir(data_root)
        .join("epochs")
        .join(format!("{}.cbor", hex::encode(certificate.0)))
}

pub fn encode_certificate(
    certificate: &SignedDelegationCertificate,
) -> Result<Vec<u8>, DeviceGrantError> {
    encode_cbor(certificate).map_err(|_| DeviceGrantError::Encode)
}

pub fn decode_certificate(bytes: &[u8]) -> Result<SignedDelegationCertificate, DeviceGrantError> {
    decode_cbor(bytes).map_err(|_| DeviceGrantError::Decode)
}

pub fn encode_epoch_record(record: &WrappedEpochRecord) -> Result<Vec<u8>, DeviceGrantError> {
    encode_cbor(record).map_err(|_| DeviceGrantError::Encode)
}

pub fn decode_epoch_record(bytes: &[u8]) -> Result<WrappedEpochRecord, DeviceGrantError> {
    decode_cbor(bytes).map_err(|_| DeviceGrantError::Decode)
}

fn invalid_data(e: DeviceGrantError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

pub fn save_device_certificate(
    data_root: &Path,
    device: DeviceId,
    persona: PersonaId,
    certificate: &SignedDelegationCertificate,
) -> io::Result<CarryRef> {
    let bytes = encode_certificate(certificate).map_err(invalid_data)?;
    let path = device_certificate_path(data_root, device, persona);
    save_bytes_atomic(&path, &bytes)?;
    Ok(CarryRef::of(bytes.as_slice()))
}

pub fn load_device_certificate(
    data_root: &Path,
    device: DeviceId,
    persona: PersonaId,
) -> io::Result<Option<SignedDelegationCertificate>> {
    let path = device_certificate_path(data_root, device, persona);
    match std::fs::read(&path) {
        Ok(bytes) => decode_certificate(&bytes).map(Some).map_err(invalid_data),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn save_wrapped_epoch_record(
    data_root: &Path,
    record: &WrappedEpochRecord,
) -> io::Result<CarryRef> {
    let bytes = encode_epoch_record(record).map_err(invalid_data)?;
    let path = wrapped_epoch_record_path(data_root, record.certificate);
    save_bytes_atomic(&path, &bytes)?;
    Ok(CarryRef::of(bytes.as_slice()))
}

pub fn load_wrapped_epoch_record(
    data_root: &Path,
    certificate: DelegationId,
) -> io::Result<Option<WrappedEpochRecord>> {
    let path = wrapped_epoch_record_path(data_root, certificate);
    match std::fs::read(&path) {
        Ok(bytes) => decode_epoch_record(&bytes).map(Some).map_err(invalid_data),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn device_scope_certificate_path(data_root: &Path, device: DeviceId) -> PathBuf {
    identity_grants_dir(data_root)
        .join(device.as_uuid().to_string())
        .join("device.cert")
}

pub fn device_grant_set_ref(set: &DeviceGrantSet) -> CarryRef {
    let mut bytes = Vec::new();
    match &set.device {
        Some(certificate) => {
            bytes.push(1);
            bytes.extend_from_slice(&certificate.certificate.id().0);
        },
        None => bytes.push(0),
    }
    for (persona, certificate) in &set.personas {
        bytes.extend_from_slice(persona.as_uuid().as_bytes());
        bytes.extend_from_slice(&certificate.certificate.id().0);
    }
    CarryRef::of(bytes.as_slice())
}

pub fn save_device_grant_set(
    data_root: &Path,
    device: DeviceId,
    set: &DeviceGrantSet,
) -> io::Result<CarryRef> {
    if let Some(certificate) = &set.device {
        let bytes = encode_certificate(certificate).map_err(invalid_data)?;
        let path = device_scope_certificate_path(data_root, device);
        save_bytes_atomic(&path, &bytes)?;
    }
    for (&persona, certificate) in &set.personas {
        save_device_certificate(data_root, device, persona, certificate)?;
    }
    let dir = identity_grants_dir(data_root).join(device.as_uuid().to_string());
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => Some(entries),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    for entry in entries.into_iter().flatten() {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("cert") {
            continue;
        }
        let keep = match path.file_stem().and_then(|s| s.to_str()) {
            Some("device") => set.device.is_some(),
            Some(stem) => match stem.parse::<uuid::Uuid>() {
                Ok(id) => set.personas.contains_key(&PersonaId(id)),
                Err(_) => continue,
            },
            None => continue,
        };
        if !keep {
            std::fs::remove_file(path)?;
        }
    }
    Ok(device_grant_set_ref(set))
}

pub fn load_device_grant_set(data_root: &Path, device: DeviceId) -> io::Result<DeviceGrantSet> {
    let mut set = DeviceGrantSet {
        device: None,
        personas: BTreeMap::new(),
    };

    match std::fs::read(device_scope_certificate_path(data_root, device)) {
        Ok(bytes) => set.device = Some(decode_certificate(&bytes).map_err(invalid_data)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {},
        Err(e) => return Err(e),
    }

    let dir = identity_grants_dir(data_root).join(device.as_uuid().to_string());
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(set),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("cert") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(uuid) = stem.parse::<uuid::Uuid>() else {
            continue;
        };
        let bytes = std::fs::read(&path)?;
        set.personas.insert(
            PersonaId(uuid),
            decode_certificate(&bytes).map_err(invalid_data)?,
        );
    }
    Ok(set)
}

pub fn encode_device_grant_set(set: &DeviceGrantSet) -> Result<Vec<u8>, DeviceGrantError> {
    encode_cbor(set).map_err(|_| DeviceGrantError::Encode)
}

pub fn decode_device_grant_set(bytes: &[u8]) -> Result<DeviceGrantSet, DeviceGrantError> {
    decode_cbor(bytes).map_err(|_| DeviceGrantError::Decode)
}

pub fn remove_wrapped_epoch_record(
    data_root: &Path,
    certificate: DelegationId,
) -> io::Result<bool> {
    match std::fs::remove_file(wrapped_epoch_record_path(data_root, certificate)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn certificate_device_id(certificate: &SignedDelegationCertificate) -> Option<DeviceId> {
    let bytes: [u8; 16] = certificate
        .certificate
        .scope
        .resource
        .as_slice()
        .try_into()
        .ok()?;
    Some(DeviceId::from_uuid(uuid::Uuid::from_bytes(bytes)))
}

pub fn check_epoch_carriage(
    data_root: &Path,
    certificate: &SignedDelegationCertificate,
    persona: PersonaId,
    epoch: KeyEpochId,
    wrapping_key: [u8; 32],
) -> io::Result<()> {
    if !requires_epoch_material(certificate) {
        return Ok(());
    }
    let record = load_wrapped_epoch_record(data_root, certificate.certificate.id())?;
    match record {
        Some(record) if record.covers(persona, epoch, wrapping_key) => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "certificate carries {ACTION_PRIVATE_READ} but no wrapped epoch material \
                 is stored for persona {}",
                persona.as_uuid()
            ),
        )),
    }
}

#[cfg(test)]
mod tests;
