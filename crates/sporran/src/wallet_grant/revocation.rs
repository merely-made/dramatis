use std::io;
use std::path::{Path, PathBuf};

use personae::carry::{DeviceGrantSet, revoke_device_grant_set};
use personae::delegation::DelegationError;
use personae::{IdentityProvider, PersonaId};
use insigne::delegation::SignedDelegationRevocation;
use notochord::RevocationLedger;

use crate::wallet_store::identity_grants_dir;

use super::{
    CarryRef, DeviceGrantError, DeviceId, decode_cbor, encode_cbor, load_device_grant_set,
};

pub fn revocation_ledger_path(data_root: &Path) -> PathBuf {
    identity_grants_dir(data_root).join("revocations.cbor")
}

pub fn load_revocation_ledger(data_root: &Path) -> io::Result<RevocationLedger> {
    match std::fs::read(revocation_ledger_path(data_root)) {
        Ok(bytes) => decode_cbor(bytes.as_slice())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, DeviceGrantError::Decode)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RevocationLedger::new()),
        Err(e) => Err(e),
    }
}

pub fn save_revocation_ledger(data_root: &Path, ledger: &RevocationLedger) -> io::Result<CarryRef> {
    let bytes = encode_cbor(ledger)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, DeviceGrantError::Encode))?;
    let path = revocation_ledger_path(data_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, &bytes)?;
    Ok(CarryRef::of(bytes.as_slice()))
}

pub fn fold_revocations(
    data_root: &Path,
    statements: &[SignedDelegationRevocation],
) -> io::Result<usize> {
    let mut ledger = load_revocation_ledger(data_root)?;
    let mut accepted = 0;
    for checked in statements
        .iter()
        .filter_map(|statement| statement.check().ok())
    {
        ledger.fold(checked);
        accepted += 1;
    }
    if accepted > 0 {
        save_revocation_ledger(data_root, &ledger)?;
    }
    Ok(accepted)
}

pub fn revoke_device_certificates<D: IdentityProvider, P: IdentityProvider>(
    data_root: &Path,
    device_authority: &D,
    persona_masters: impl FnMut(PersonaId) -> Result<P, DelegationError>,
    device_id: DeviceId,
    at_ms: u64,
) -> io::Result<Vec<SignedDelegationRevocation>> {
    let set = load_device_grant_set(data_root, device_id)?;
    if set.is_empty() {
        return Ok(Vec::new());
    }
    let statements = revoke_device_grant_set(device_authority, persona_masters, &set, at_ms)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fold_revocations(data_root, &statements)?;
    Ok(statements)
}

pub fn device_is_fully_revoked(data_root: &Path, device_id: DeviceId) -> io::Result<bool> {
    let set = load_device_grant_set(data_root, device_id)?;
    if set.is_empty() {
        return Ok(false);
    }
    let ledger = load_revocation_ledger(data_root)?;
    Ok(set
        .certificates()
        .all(|certificate| ledger.revokes(&certificate.certificate)))
}

pub fn revoked_certificate_count(data_root: &Path, set: &DeviceGrantSet) -> io::Result<usize> {
    let ledger = load_revocation_ledger(data_root)?;
    Ok(set
        .certificates()
        .filter(|certificate| ledger.revokes(&certificate.certificate))
        .count())
}
