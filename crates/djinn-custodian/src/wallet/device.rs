use std::path::Path;

use personae::{DeviceAgreement, DeviceAuthor, DeviceKeypair, PersonaId};
use zeroize::Zeroize;

use super::{local_device, storage};
use crate::Refusal;

fn with_device<T>(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
    make: impl FnOnce(&personae::carry::LocalDeviceIdentity) -> Result<T, personae::IdentityError>,
) -> Result<T, Refusal> {
    if label.is_empty() {
        return Err(Refusal("operation-or-scope"));
    }
    if sporran::wallet_store::load_persona_wallet(root, persona)
        .map_err(storage)?
        .is_none()
    {
        return Err(Refusal("no-persona"));
    }
    let mut device = local_device(root, device_label)?;
    let made = make(&device).map_err(|_| Refusal("operation-or-scope"));
    device.device_seed.zeroize();
    made
}

pub fn device_carrier_key(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
) -> Result<DeviceKeypair, Refusal> {
    with_device(root, persona, device_label, label, |device| {
        DeviceKeypair::carrier(device, persona, label)
    })
}

pub fn device_agreement(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
) -> Result<DeviceAgreement, Refusal> {
    with_device(root, persona, device_label, label, |device| {
        DeviceAgreement::new(device, persona, label)
    })
}

pub fn device_author(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
) -> Result<DeviceAuthor, Refusal> {
    with_device(root, persona, device_label, label, |device| {
        DeviceAuthor::new(device, persona, label)
    })
}
