use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use personae::PersonaId;
use personae::carry::DevicePublicKey;
use notochord::{ChainFault, TrustedRoot, validate_chain};

use crate::wallet_store::{load_identity_wallet, load_persona_wallet, load_root_record};

use super::{DeviceId, load_device_grant_set, load_revocation_ledger};

const DEVICE_GRANT_DEPTH: u16 = 1;

pub fn wallet_trusted_roots(
    data_root: &Path,
    master_public_key: [u8; 32],
) -> io::Result<Vec<TrustedRoot>> {
    let mut roots = vec![TrustedRoot {
        authority: master_public_key,
        issuer: master_public_key,
    }];
    let Some(wallet) = load_identity_wallet(data_root)? else {
        return Ok(roots);
    };
    for persona in &wallet.personas {
        let Some(manifest) = load_persona_wallet(data_root, persona.persona_id)? else {
            continue;
        };
        let root = load_root_record(data_root, persona.persona_id)?
            .map_or(manifest.chain_root.0, |root| *root.record().root());
        roots.push(TrustedRoot {
            authority: root,
            issuer: root,
        });
    }
    Ok(roots)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantStanding {
    pub device: Option<Result<(), ChainFault>>,
    pub personas: BTreeMap<PersonaId, Result<(), ChainFault>>,
}

impl GrantStanding {
    pub fn holds_any_authority(&self) -> bool {
        self.device.as_ref().is_some_and(|v| v.is_ok())
            || self.personas.values().any(|verdict| verdict.is_ok())
    }

    pub fn is_wholly_valid(&self) -> bool {
        !self.is_empty()
            && self.device.as_ref().is_none_or(|v| v.is_ok())
            && self.personas.values().all(|verdict| verdict.is_ok())
    }

    pub fn is_empty(&self) -> bool {
        self.device.is_none() && self.personas.is_empty()
    }

    pub fn standing_faults(&self) -> Vec<ChainFault> {
        let mut faults: Vec<ChainFault> = self
            .device
            .iter()
            .chain(self.personas.values())
            .filter_map(|verdict| verdict.as_ref().err().copied())
            .collect();
        faults.sort_by_key(|fault| format!("{fault:?}"));
        faults.dedup();
        faults
    }
}

pub fn assess_device_grant(
    data_root: &Path,
    device_id: DeviceId,
    holder: DevicePublicKey,
    master_public_key: [u8; 32],
    now_ms: u64,
) -> io::Result<GrantStanding> {
    let set = load_device_grant_set(data_root, device_id)?;
    let roots = wallet_trusted_roots(data_root, master_public_key)?;
    let ledger = load_revocation_ledger(data_root)?;

    let assess = |certificate: &insigne::delegation::SignedDelegationCertificate| {
        validate_chain(
            std::slice::from_ref(certificate),
            holder.0,
            &roots,
            &ledger,
            DEVICE_GRANT_DEPTH,
            now_ms,
        )
        .map(|_| ())
    };

    Ok(GrantStanding {
        device: set.device.as_ref().map(assess),
        personas: set
            .personas
            .iter()
            .map(|(&persona, certificate)| (persona, assess(certificate)))
            .collect(),
    })
}
