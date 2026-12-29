use std::path::Path;

mod adopt;
mod adopt_sealed;
mod adopt_split;
mod device;
mod unmarked;
pub mod documents;
pub mod pairing;
pub mod publish;
pub mod refresh;
mod roster;
pub mod root_admin;
pub mod shared_data;
pub mod shared_keys;
pub use adopt::{Adopted, adopt_files, carry_files, retire_files, wallet_files};
pub use adopt_sealed::{PASSPHRASE_FLAG, adopt_wallet};
pub use adopt_split::adopt_split;
pub use device::{device_agreement, device_author, device_carrier_key};
pub use roster::roster_device_id;

use castellan::custody::wallet::PersonaMasters;
use custody_wire::contract::{EpochKeyRequest, PayloadOperation, ReleasedEpochKey};
use custody_wire::secret::Secret;
use personae::{Ed25519Keypair, IdentityProvider, InMemoryProvider, PersonaId};
use zeroize::Zeroizing;

use crate::Refusal;

fn storage(_: impl std::fmt::Display) -> Refusal {
    Refusal("vault-storage")
}

pub fn public_records(root: &Path) -> Result<(Vec<String>, Option<serde_json::Value>), Refusal> {
    let personas = sporran::wallet_store::list_personas(root).map_err(storage)?;
    let roster = sporran::wallet_store::load_device_roster(root).map_err(storage)?;
    Ok((
        personas.iter().map(|persona| persona.as_uuid().to_string()).collect(),
        roster.map(|roster| serde_json::to_value(roster)).transpose().map_err(storage)?,
    ))
}

pub fn epoch_keys(root: &Path, persona: PersonaId, device_label: Option<&str>, requests: &[EpochKeyRequest]) -> Result<Vec<ReleasedEpochKey>, Refusal> {
    if requests.is_empty() || requests.iter().any(|r| r.context.is_empty()) {
        return Err(Refusal("operation-or-scope"));
    }
    let wallet = sporran::wallet_store::load_persona_wallet(root, persona)
        .map_err(storage)?
        .ok_or(Refusal("no-persona"))?;
    let bridge = castellan::custody::wallet::load_persona_epoch_bridge(root, persona)
        .map_err(storage)?
        .ok_or(Refusal("locked"))?;
    let epochs: Vec<_> = bridge.epochs.into_iter()
        .map(|e| (e.epoch_id.0.into_bytes(), Zeroizing::new(e.epoch_secret)))
        .collect();
    let head = wallet.private_epoch_head.0.into_bytes();
    if bridge.persona_id != persona || !epochs.iter().any(|(id, _)| *id == head) {
        return Err(Refusal("locked"));
    }
    if requests.iter().any(|r| r.unmarked.is_some()) {
        let [request] = requests else { return Err(Refusal("operation-or-scope")) };
        return unmarked::release(request, &epochs).map(|key| vec![key]);
    }
    let device_root = match requests.iter().any(|r| r.device_bound) {
        true => Some(device_root(root, device_label)?),
        false => None,
    };
    requests
        .iter()
        .map(|request| {
            let generation = request.generation.unwrap_or(head);
            let (_, epoch) = epochs.iter().find(|(id, _)| *id == generation)
                .ok_or(Refusal("operation-or-scope"))?;
            let mut material = Zeroizing::new(Vec::with_capacity(64));
            material.extend_from_slice(epoch);
            if let (true, Some(device_root)) = (request.device_bound, device_root.as_ref()) {
                material.extend_from_slice(device_root);
            }
            let derived = Zeroizing::new(blake3::derive_key(&request.context, &material));
            let key = match request.public_only {
                true => Ed25519Keypair::from_seed(*derived).public_key().to_bytes(),
                false => *derived,
            };
            Ok(ReleasedEpochKey {
                request: request.clone(),
                generation,
                key: Secret::copy_from(&key),
            })
        })
        .collect()
}

fn device_root(root: &Path, label: Option<&str>) -> Result<[u8; 32], Refusal> {
    Ok(local_device(root, label)?.public_key().0)
}

fn local_device(root: &Path, label: Option<&str>) -> Result<personae::carry::LocalDeviceIdentity, Refusal> {
    let identity = match label {
        Some(label) => castellan::custody::wallet::ensure_local_device_identity(root, label).map(Some).map_err(storage)?,
        None => castellan::custody::wallet::load_local_device_identity(root).map_err(storage)?,
    };
    match identity {
        Some(identity) => Ok(identity),
        None if sporran::wallet_store::local_device_identity_path(root).is_file() => Err(Refusal("locked")),
        None => Err(Refusal("no-device-identity")),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct StationGrantWire {
    pub device_id: uuid::Uuid,
    pub station_ed25519_public_key: [u8; 32],
    pub label: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

pub fn station_grant<M: PersonaMasters + ?Sized>(root: &Path, request: &StationGrantWire, issuer: [u8; 32], masters: &M) -> Result<personae::carry::DeviceGrantSet, String> {
    use sporran::station_grant::{SitedStationGrant, SitedStationGrantRequest};
    let seed = castellan::custody::wallet::load_identity_seed(root)
        .map_err(|e| e.to_string())?
        .ok_or("no-wallet")?;
    let wallet_public_key = InMemoryProvider::from_seed(seed).master_public_key().to_bytes();
    let request = SitedStationGrantRequest::new(
        personae::carry::DeviceId::from_uuid(request.device_id),
        request.station_ed25519_public_key,
        request.label.clone(),
        request.issued_at_ms,
        request.expires_at_ms,
    )
    .map_err(|error| error.to_string())?;
    let grant = SitedStationGrant::issue_with(root, issuer, wallet_public_key, request, |spec| {
        castellan::custody::wallet::issue_remote_auth_device_grant(root, spec, masters)
    })
    .map_err(|error| error.to_string())?;
    Ok(grant.signed().clone())
}

pub fn revoke_device<M: PersonaMasters + ?Sized>(root: &Path, device: uuid::Uuid, masters: &M) -> Result<personae::carry::RemoteAuthRevocationOutcome, String> {
    castellan::custody::wallet::revoke_remote_auth_device(root, personae::carry::DeviceId::from_uuid(device), masters).map_err(|error| error.to_string())
}

pub fn payload(root: &Path, persona: PersonaId, hash: &eidetic::Hash, scope: &[u8], operation: &PayloadOperation) -> Result<(Vec<u8>, Option<serde_json::Value>), Refusal> {
    use eidetic::PayloadSealer;
    match operation {
        PayloadOperation::Seal { bytes } => {
            let sealer = castellan::custody::wallet::epoch_sealer_for_persona(root, persona)
                .map_err(storage)?
                .ok_or(Refusal("locked"))?
                .with_scope(scope.to_vec());
            let (sealed, marker) = sealer.seal(hash, &bytes.0).map_err(storage)?;
            Ok((sealed, Some(serde_json::to_value(marker).map_err(storage)?)))
        },
        PayloadOperation::Unseal { bytes, marker } => {
            let marker: eidetic::SealedBlobRef = serde_json::from_value(marker.clone()).map_err(|_| Refusal("operation-or-scope"))?;
            let clear = castellan::custody::wallet::unseal_persona_payload(root, persona, hash, scope, &marker, &bytes.0)
                .map_err(storage)?
                .ok_or(Refusal("locked"))?;
            if eidetic::Hash::of(&clear) != *hash {
                return Err(Refusal("payload-hash-differs"));
            }
            Ok((clear, None))
        },
    }
}
