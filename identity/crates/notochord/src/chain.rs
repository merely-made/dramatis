use std::collections::BTreeMap;

use insigne::delegation::{
    DelegationCertificate, DelegationId, DelegationParent, SignedDelegationCertificate,
};
use insigne::{CheckedCertificate, CheckedRevocation};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::types::ChainFault;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedRoot {
    pub authority: [u8; 32],
    pub issuer: [u8; 32],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationLedger {
    revoked: BTreeMap<DelegationId, [u8; 32]>,
}

#[derive(Serialize, Deserialize)]
struct RevocationRecord {
    certificate: DelegationId,
    issuer: [u8; 32],
}

impl Serialize for RevocationLedger {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.revoked
            .iter()
            .map(|(certificate, issuer)| RevocationRecord {
                certificate: *certificate,
                issuer: *issuer,
            })
            .collect::<Vec<_>>()
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RevocationLedger {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let records = Vec::<RevocationRecord>::deserialize(deserializer)?;
        Ok(Self {
            revoked: records
                .into_iter()
                .map(|record| (record.certificate, record.issuer))
                .collect(),
        })
    }
}

impl RevocationLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fold(&mut self, revocation: CheckedRevocation<'_>) {
        let statement = revocation.revocation();
        self.revoked.insert(statement.certificate, statement.issuer);
    }

    pub fn revokes(&self, certificate: &DelegationCertificate) -> bool {
        self.revoked.get(&certificate.id()) == Some(&certificate.issuer)
    }

    pub fn len(&self) -> usize {
        self.revoked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.revoked.is_empty()
    }
}

pub fn validate_chain<'a>(
    chain: &'a [SignedDelegationCertificate],
    subject: [u8; 32],
    trusted_roots: &[TrustedRoot],
    ledger: &RevocationLedger,
    max_depth: u16,
    now_ms: u64,
) -> Result<CheckedCertificate<'a>, ChainFault> {
    check_links(
        chain,
        subject,
        trusted_roots,
        ledger,
        max_depth,
        now_ms,
        None,
    )
}

pub(crate) fn check_links<'a>(
    chain: &'a [SignedDelegationCertificate],
    subject: [u8; 32],
    trusted_roots: &[TrustedRoot],
    ledger: &RevocationLedger,
    max_depth: u16,
    now_ms: u64,
    place: Option<insigne::delegation::PlaceLink<'_>>,
) -> Result<CheckedCertificate<'a>, ChainFault> {
    if chain.is_empty() {
        return Err(ChainFault::Empty);
    }
    if chain.len() > usize::from(max_depth) {
        return Err(ChainFault::DepthExceeded);
    }
    let checked = chain
        .iter()
        .map(SignedDelegationCertificate::check)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ChainFault::BadSignature)?;

    let first = checked[0].certificate();
    let anchored = match first.parent {
        DelegationParent::Root(authority) => trusted_roots
            .iter()
            .any(|root| root.authority == authority && root.issuer == first.issuer),
        DelegationParent::Certificate(_) => false,
    };
    if !anchored {
        return Err(ChainFault::UntrustedRoot);
    }

    if let Some(link) = place {
        let [grant, leaf] = checked.as_slice() else {
            return Err(ChainFault::BrokenLink);
        };
        if !leaf
            .certificate()
            .attenuates_in_place(grant.certificate(), link)
        {
            return Err(ChainFault::NotAttenuated);
        }
    } else {
        for pair in checked.windows(2) {
            let parent = pair[0].certificate();
            let child = pair[1].certificate();
            if child.parent != DelegationParent::Certificate(parent.id())
                || child.issuer != parent.subject
            {
                return Err(ChainFault::BrokenLink);
            }
            if !child.attenuates(parent) {
                return Err(ChainFault::NotAttenuated);
            }
        }
    }

    for link in &checked {
        let certificate = link.certificate();
        if ledger.revokes(certificate) {
            return Err(ChainFault::Revoked);
        }
        if now_ms < certificate.not_before_ms {
            return Err(ChainFault::NotYetValid);
        }
        if certificate
            .expires_at_ms
            .is_some_and(|expires| now_ms > expires)
        {
            return Err(ChainFault::Expired);
        }
    }

    let leaf = checked[checked.len() - 1];
    if leaf.certificate().subject != subject {
        return Err(ChainFault::SubjectMismatch);
    }
    Ok(leaf)
}

#[cfg(test)]
mod tests {
    use insigne::delegation::{CapabilityScope, DelegationRevocation, SignedDelegationRevocation};
    use personae::delegation::Issue;
    use personae::{IdentityProvider, InMemoryProvider};

    use super::*;

    fn scope() -> CapabilityScope {
        CapabilityScope {
            domain: "mere.network".into(),
            resource: vec![3; 32],
            path_prefix: "/services/murm".into(),
            actions: ["connect".to_string()].into_iter().collect(),
        }
    }

    #[test]
    fn only_a_checked_revocation_folds() {
        let issuer = InMemoryProvider::from_seed([1; 32]);
        let signed = SignedDelegationRevocation::issue(
            &issuer,
            DelegationRevocation::new(
                DelegationId([8; 32]),
                issuer.master_public_key().to_bytes(),
                scope(),
                50,
                [5; 32],
            ),
        )
        .unwrap();

        let mut tampered = signed.clone();
        tampered.revocation.at_ms = 51;
        assert_eq!(tampered.check(), Err(insigne::CheckFault::BadSignature));

        let mut ledger = RevocationLedger::new();
        ledger.fold(signed.check().expect("an issued revocation checks"));
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn a_revocation_by_a_different_issuer_does_not_count() {
        let issuer = InMemoryProvider::from_seed([1; 32]);
        let stranger = InMemoryProvider::from_seed([2; 32]);
        let certificate = DelegationCertificate::new(
            DelegationParent::Root([7; 32]),
            issuer.master_public_key().to_bytes(),
            [9; 32],
            scope(),
            5,
            10,
            Some(100),
            1,
            [1; 32],
        );
        let signed = SignedDelegationRevocation::issue(
            &stranger,
            DelegationRevocation::new(
                certificate.id(),
                stranger.master_public_key().to_bytes(),
                scope(),
                50,
                [5; 32],
            ),
        )
        .unwrap();

        let mut ledger = RevocationLedger::new();
        ledger.fold(signed.check().expect("a stranger's own revocation checks"));
        assert!(
            !ledger.revokes(&certificate),
            "a stranger cannot withdraw authority they did not grant"
        );
    }
}
