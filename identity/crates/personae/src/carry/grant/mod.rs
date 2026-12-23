use crate::delegation::Issue;
use std::collections::BTreeMap;

use crate::delegation::DelegationError;
use crate::{IdentityProvider, PersonaId};
use insigne::delegation::{DelegationCertificate, DelegationParent, SignedDelegationCertificate};

use super::{DeviceId, DevicePublicKey, device_capability_scope};

mod revoke;

pub use revoke::revoke_device_grant_set;

pub fn device_grant_nonce(device: DeviceId, subject: [u8; 32], now_ms: u64) -> [u8; 32] {
    *blake3::hash(
        &[
            device.as_uuid().as_bytes().as_slice(),
            &subject,
            &now_ms.to_le_bytes(),
        ]
        .concat(),
    )
    .as_bytes()
}

pub fn issue_device_grant<P: IdentityProvider>(
    provider: &P,
    device: DeviceId,
    subject: [u8; 32],
    actions: &[&str],
    valid_for_ms: u64,
    now_ms: u64,
) -> Result<SignedDelegationCertificate, DelegationError> {
    let master = provider.master_public_key().to_bytes();
    SignedDelegationCertificate::issue(
        provider,
        DelegationCertificate::new(
            DelegationParent::Root(master),
            master,
            subject,
            device_capability_scope(device, actions.iter().copied()),
            now_ms,
            now_ms,
            Some(now_ms.saturating_add(valid_for_ms)),
            0,
            device_grant_nonce(device, subject, now_ms),
        ),
    )
}

pub fn issue_self_grant<P: IdentityProvider>(
    provider: &P,
    device: DeviceId,
    actions: &[&str],
    valid_for_ms: u64,
    now_ms: u64,
) -> Result<SignedDelegationCertificate, DelegationError> {
    let master = provider.master_public_key().to_bytes();
    issue_device_grant(provider, device, master, actions, valid_for_ms, now_ms)
}

pub fn issue_remote_auth_grant<P: IdentityProvider>(
    provider: &P,
    device: DeviceId,
    holder: DevicePublicKey,
    actions: &[&str],
    valid_for_ms: u64,
    now_ms: u64,
) -> Result<SignedDelegationCertificate, DelegationError> {
    issue_device_grant(provider, device, holder.0, actions, valid_for_ms, now_ms)
}

pub fn issue_persona_device_grant<P: IdentityProvider>(
    persona_master: &P,
    device: DeviceId,
    holder: DevicePublicKey,
    actions: &[&str],
    valid_for_ms: u64,
    now_ms: u64,
) -> Result<SignedDelegationCertificate, DelegationError> {
    issue_remote_auth_grant(
        persona_master,
        device,
        holder,
        actions,
        valid_for_ms,
        now_ms,
    )
}

pub(crate) fn persona_master<P: IdentityProvider>(
    lookup: &mut impl FnMut(PersonaId) -> Result<P, DelegationError>,
    persona: PersonaId,
) -> Result<P, DelegationError> {
    let master = lookup(persona)?;
    if PersonaId::for_master(&master.persona_public_key().to_bytes()) != persona {
        return Err(DelegationError::WrongIssuer);
    }
    Ok(master)
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceGrantSet {
    pub device: Option<SignedDelegationCertificate>,
    pub personas: BTreeMap<PersonaId, SignedDelegationCertificate>,
}

impl DeviceGrantSet {
    pub fn certificates(&self) -> impl Iterator<Item = &SignedDelegationCertificate> {
        self.device.iter().chain(self.personas.values())
    }

    pub fn is_empty(&self) -> bool {
        self.device.is_none() && self.personas.is_empty()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn issue_device_grant_set<D: IdentityProvider, P: IdentityProvider>(
    device_authority: &D,
    mut persona_masters: impl FnMut(PersonaId) -> Result<P, DelegationError>,
    device: DeviceId,
    holder: DevicePublicKey,
    actions: &[&str],
    personas: &[PersonaId],
    valid_for_ms: u64,
    now_ms: u64,
) -> Result<DeviceGrantSet, DelegationError> {
    let (device_actions, persona_actions) = super::partition_actions(actions.iter().copied());
    if !persona_actions.is_empty() && personas.is_empty() {
        return Err(DelegationError::MalformedCertificate);
    }

    let device_certificate = if device_actions.is_empty() {
        None
    } else {
        Some(issue_remote_auth_grant(
            device_authority,
            device,
            holder,
            &device_actions,
            valid_for_ms,
            now_ms,
        )?)
    };

    let mut persona_certificates = BTreeMap::new();
    if !persona_actions.is_empty() {
        for &persona in personas {
            let master = persona_master(&mut persona_masters, persona)?;
            persona_certificates.insert(
                persona,
                issue_persona_device_grant(
                    &master,
                    device,
                    holder,
                    &persona_actions,
                    valid_for_ms,
                    now_ms,
                )?,
            );
        }
    }

    Ok(DeviceGrantSet {
        device: device_certificate,
        personas: persona_certificates,
    })
}

#[cfg(test)]
mod tests {
    use crate::InMemoryProvider;
    use crate::carry::ACTION_TRANSPORT_EGRESS;

    use super::*;

    const NOW_MS: u64 = 1_770_000_000_000;

    fn provider() -> InMemoryProvider {
        InMemoryProvider::from_seed([0x4d; 32])
    }

    fn device() -> DeviceId {
        DeviceId::from_uuid(uuid::Uuid::from_u128(0x2026_0812_0002))
    }

    fn holder() -> DevicePublicKey {
        DevicePublicKey([0x5a; 32])
    }

    #[test]
    fn a_self_grant_names_the_persona_as_its_own_subject() {
        let provider = provider();
        let master = provider.master_public_key().to_bytes();
        let grant = issue_self_grant(
            &provider,
            device(),
            &[ACTION_TRANSPORT_EGRESS],
            60_000,
            NOW_MS,
        )
        .unwrap();

        assert_eq!(grant.certificate.issuer, master);
        assert_eq!(grant.certificate.subject, master);
        grant.check().expect("the issued grant checks");
    }

    #[test]
    fn a_remote_auth_grant_names_the_holder_as_subject() {
        let provider = provider();
        let master = provider.master_public_key().to_bytes();
        let grant = issue_remote_auth_grant(
            &provider,
            device(),
            holder(),
            &[ACTION_TRANSPORT_EGRESS],
            60_000,
            NOW_MS,
        )
        .unwrap();

        assert_eq!(grant.certificate.issuer, master);
        assert_eq!(grant.certificate.subject, holder().0);
        assert_ne!(grant.certificate.subject, master);
        grant.check().expect("the issued grant checks");
    }

    #[test]
    fn a_device_grant_forbids_subdelegation() {
        let grant = issue_remote_auth_grant(
            &provider(),
            device(),
            holder(),
            &[ACTION_TRANSPORT_EGRESS],
            60_000,
            NOW_MS,
        )
        .unwrap();

        assert_eq!(grant.certificate.remaining_delegation_depth, 0);
    }

    #[test]
    fn a_device_grant_always_expires() {
        let grant = issue_self_grant(
            &provider(),
            device(),
            &[ACTION_TRANSPORT_EGRESS],
            60_000,
            NOW_MS,
        )
        .unwrap();

        assert_eq!(grant.certificate.expires_at_ms, Some(NOW_MS + 60_000));
    }

    #[test]
    fn two_holders_in_the_same_millisecond_get_distinct_certificates() {
        let provider = provider();
        let first = issue_remote_auth_grant(
            &provider,
            device(),
            DevicePublicKey([0x01; 32]),
            &[ACTION_TRANSPORT_EGRESS],
            60_000,
            NOW_MS,
        )
        .unwrap();
        let second = issue_remote_auth_grant(
            &provider,
            device(),
            DevicePublicKey([0x02; 32]),
            &[ACTION_TRANSPORT_EGRESS],
            60_000,
            NOW_MS,
        )
        .unwrap();

        assert_ne!(first.certificate.id(), second.certificate.id());
    }

    const WALLET_SEED: [u8; 32] = [0x4d; 32];

    fn master(n: u8) -> InMemoryProvider {
        InMemoryProvider::from_seed([n; 32])
    }

    fn persona(n: u8) -> PersonaId {
        PersonaId::for_master(&master(n).master_public_key().to_bytes())
    }

    pub(crate) fn masters(id: PersonaId) -> Result<InMemoryProvider, DelegationError> {
        (1..=2)
            .map(master)
            .find(|m| PersonaId::for_master(&m.master_public_key().to_bytes()) == id)
            .ok_or(DelegationError::Identity)
    }

    #[test]
    fn a_persona_grant_is_issued_by_the_profile_master() {
        let set = set(&[crate::carry::ACTION_IDENTITY_ACT], &[persona(1)]);
        let grant = &set.personas[&persona(1)];

        assert_eq!(
            grant.certificate.issuer,
            master(1).master_public_key().to_bytes()
        );
        assert_ne!(
            grant.certificate.issuer,
            InMemoryProvider::from_seed(WALLET_SEED)
                .master_public_key()
                .to_bytes()
        );
        assert_eq!(grant.certificate.subject, holder().0);
        grant.check().expect("the issued grant checks");
    }

    #[test]
    fn a_master_that_is_not_the_personas_is_refused() {
        let error = issue_device_grant_set(
            &InMemoryProvider::from_seed(WALLET_SEED),
            |_| Ok(master(2)),
            device(),
            holder(),
            &[crate::carry::ACTION_IDENTITY_ACT],
            &[persona(1)],
            60_000,
            NOW_MS,
        )
        .unwrap_err();
        assert!(matches!(error, DelegationError::WrongIssuer));
    }

    #[test]
    fn two_personas_granting_one_device_are_independent_certificates() {
        let set = set(
            &[crate::carry::ACTION_IDENTITY_ACT],
            &[persona(1), persona(2)],
        );
        let (first, second) = (&set.personas[&persona(1)], &set.personas[&persona(2)]);

        assert_ne!(first.certificate.issuer, second.certificate.issuer);
        assert_ne!(first.certificate.id(), second.certificate.id());
        first.check().expect("the first persona's grant checks");
        second.check().expect("the second persona's grant checks");
    }

    fn set(actions: &[&str], personas: &[PersonaId]) -> DeviceGrantSet {
        issue_device_grant_set(
            &InMemoryProvider::from_seed(WALLET_SEED),
            masters,
            device(),
            holder(),
            actions,
            personas,
            60_000,
            NOW_MS,
        )
        .expect("issuing the grant set")
    }

    #[test]
    fn a_station_grant_is_one_device_certificate_and_nothing_else() {
        let set = set(&[ACTION_TRANSPORT_EGRESS], &[]);

        let device_certificate = set.device.as_ref().expect("a device certificate");
        assert!(set.personas.is_empty());
        device_certificate
            .check()
            .expect("the device certificate checks");
        assert!(
            device_certificate
                .certificate
                .scope
                .actions
                .contains(ACTION_TRANSPORT_EGRESS)
        );
    }

    #[test]
    fn actions_land_on_the_certificate_whose_authority_covers_them() {
        let set = set(
            &[ACTION_TRANSPORT_EGRESS, crate::carry::ACTION_IDENTITY_ACT],
            &[persona(1)],
        );

        let device_actions = &set.device.as_ref().unwrap().certificate.scope.actions;
        assert!(device_actions.contains(ACTION_TRANSPORT_EGRESS));
        assert!(!device_actions.contains(crate::carry::ACTION_IDENTITY_ACT));

        let persona_actions = &set.personas[&persona(1)].certificate.scope.actions;
        assert!(persona_actions.contains(crate::carry::ACTION_IDENTITY_ACT));
        assert!(!persona_actions.contains(ACTION_TRANSPORT_EGRESS));
    }

    #[test]
    fn persona_actions_with_no_persona_named_are_refused() {
        let error = issue_device_grant_set(
            &InMemoryProvider::from_seed(WALLET_SEED),
            masters,
            device(),
            holder(),
            &[crate::carry::ACTION_IDENTITY_ACT],
            &[],
            60_000,
            NOW_MS,
        )
        .unwrap_err();

        assert!(matches!(error, DelegationError::MalformedCertificate));
    }

    #[test]
    fn each_persona_in_the_set_is_issued_by_its_own_authority() {
        let set = set(
            &[crate::carry::ACTION_IDENTITY_ACT],
            &[persona(1), persona(2)],
        );

        assert!(set.device.is_none());
        assert_eq!(set.personas.len(), 2);
        assert_ne!(
            set.personas[&persona(1)].certificate.issuer,
            set.personas[&persona(2)].certificate.issuer
        );
        for certificate in set.certificates() {
            certificate
                .check()
                .expect("every certificate in the set checks");
        }
    }
}
