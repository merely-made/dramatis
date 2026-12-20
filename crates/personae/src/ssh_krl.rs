use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ssh_ca::{device_serial, key_id_for};
use crate::vault::ProtocolKey;
use insigne::delegation::{DelegationId, SignedDelegationRevocation};

pub const REVOCATION_MOD_ID: &str = "ssh-revocations";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedDevice {
    pub serial: u64,
    pub label: String,
    pub at_ms: u64,
    pub grants: Vec<DelegationId>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationLedger {
    devices: BTreeMap<u64, RevokedDevice>,
    #[serde(default)]
    host_cert_days: Option<u64>,
}

pub const DEFAULT_HOST_CERT_DAYS: u64 = 365;

impl RevocationLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fold(&mut self, revocation: &SignedDelegationRevocation, label: &str) -> bool {
        let Ok(checked) = revocation.check() else {
            return false;
        };
        let statement = checked.revocation();
        let serial = device_serial(&statement.scope.resource);
        let entry = self.devices.entry(serial).or_insert_with(|| RevokedDevice {
            serial,
            label: label.to_string(),
            at_ms: statement.at_ms,
            grants: Vec::new(),
        });
        if !entry.grants.contains(&statement.certificate) {
            entry.grants.push(statement.certificate);
        }
        entry.at_ms = entry.at_ms.min(statement.at_ms);
        true
    }

    pub fn host_cert_days(&self) -> u64 {
        self.host_cert_days.unwrap_or(DEFAULT_HOST_CERT_DAYS)
    }

    pub fn set_host_cert_days(&mut self, days: u64) -> bool {
        if days == 0 {
            return false;
        }
        self.host_cert_days = Some(days);
        true
    }

    pub fn is_revoked(&self, serial: u64) -> bool {
        self.devices.contains_key(&serial)
    }

    pub fn devices(&self) -> impl Iterator<Item = &RevokedDevice> {
        self.devices.values()
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    pub fn krl_spec(&self) -> String {
        let mut out = String::from("# personae revocation list\n");
        for device in self.devices.values() {
            out.push_str(&format!(
                "# {} revoked at {}ms\n",
                device.label, device.at_ms
            ));
            out.push_str(&format!("serial: {}\n", device.serial));
            for grant in &device.grants {
                out.push_str(&format!("id: {}\n", key_id_for(grant)));
            }
        }
        out
    }
}

pub fn ledger_key() -> ProtocolKey {
    ProtocolKey::new(REVOCATION_MOD_ID, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carry::{ACTION_SSH_LOGIN, DeviceId, device_capability_scope};
    use crate::delegation::Issue;
    use crate::ssh_ca::{self, serial_for_device};
    use crate::{IdentityProvider, InMemoryProvider};
    use insigne::delegation::{DelegationRevocation, SignedDelegationCertificate};

    const NOW_MS: u64 = 1_760_000_000_000;

    fn device(n: u128) -> DeviceId {
        DeviceId::from_uuid(uuid::Uuid::from_u128(n))
    }

    fn revocation(
        provider: &InMemoryProvider,
        device: DeviceId,
        grant: DelegationId,
    ) -> SignedDelegationRevocation {
        SignedDelegationRevocation::issue(
            provider,
            DelegationRevocation::new(
                grant,
                provider.master_public_key().to_bytes(),
                device_capability_scope(device, [ACTION_SSH_LOGIN]),
                NOW_MS,
                [1; 32],
            ),
        )
        .unwrap()
    }

    #[test]
    fn folding_records_the_device_serial_not_just_the_grant() {
        let provider = InMemoryProvider::from_seed([1; 32]);
        let mut ledger = RevocationLedger::new();
        assert!(ledger.fold(
            &revocation(&provider, device(1), DelegationId([9; 32])),
            "laptop"
        ));
        assert!(ledger.is_revoked(serial_for_device(device(1))));
        assert!(!ledger.is_revoked(serial_for_device(device(2))));
    }

    #[test]
    fn two_grants_from_one_device_share_one_serial() {
        let provider = InMemoryProvider::from_seed([1; 32]);
        let first =
            ssh_ca::self_grant(&provider, device(1), &[ACTION_SSH_LOGIN], 60_000, NOW_MS).unwrap();
        let second = ssh_ca::self_grant(
            &provider,
            device(1),
            &[ACTION_SSH_LOGIN],
            60_000,
            NOW_MS + 1,
        )
        .unwrap();
        assert_ne!(
            first.certificate.id(),
            second.certificate.id(),
            "each mint issues its own grant"
        );

        let mut ledger = RevocationLedger::new();
        ledger.fold(
            &revocation(&provider, device(1), first.certificate.id()),
            "laptop",
        );
        assert!(ledger.is_revoked(device_serial(&second.certificate.scope.resource)));
    }

    #[test]
    fn host_days_default_set_and_old_state_parses() {
        let mut ledger = RevocationLedger::new();
        assert_eq!(ledger.host_cert_days(), DEFAULT_HOST_CERT_DAYS);
        assert!(!ledger.set_host_cert_days(0));
        assert!(ledger.set_host_cert_days(90));
        assert_eq!(ledger.host_cert_days(), 90);
        let old: RevocationLedger = serde_json::from_str(r#"{"devices":{}}"#).unwrap();
        assert_eq!(old.host_cert_days(), DEFAULT_HOST_CERT_DAYS);
    }

    #[test]
    fn an_unverified_revocation_is_refused() {
        let provider = InMemoryProvider::from_seed([1; 32]);
        let mut tampered = revocation(&provider, device(1), DelegationId([9; 32]));
        tampered.revocation.certificate = DelegationId([8; 32]);
        let mut ledger = RevocationLedger::new();
        assert!(!ledger.fold(&tampered, "forged"));
        assert!(ledger.is_empty());
    }

    #[test]
    fn the_spec_is_what_ssh_keygen_reads() {
        let provider = InMemoryProvider::from_seed([1; 32]);
        let mut ledger = RevocationLedger::new();
        ledger.fold(
            &revocation(&provider, device(1), DelegationId([9; 32])),
            "thinkpad",
        );
        let spec = ledger.krl_spec();
        assert!(spec.contains(&format!("serial: {}", serial_for_device(device(1)))));
        assert!(spec.contains(&format!("id: {}", key_id_for(&DelegationId([9; 32])))));
        assert!(spec.contains("# thinkpad revoked at"));
    }
}
