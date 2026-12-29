use super::*;
use insigne::delegation::{DelegationRevocation, PlaceLink, SignedDelegationRevocation};
use insigne::document::{
    Role, device::DeviceDocument, directory::Directory, persona::PersonaDocument,
};
use std::convert::Infallible;

fn directory(person: &InMemoryProvider, writer: [u8; 32], carrier: [u8; 32]) -> Directory {
    const WHEN: &str = "2026-12-29T00:00:00Z";
    const TAG: &str = "aaaaaaaaaaaaaaaa";
    let device = InMemoryProvider::from_seed([38; 32]);
    let list = PersonaDocument::new(person.master_public_key().to_bytes())
        .with_device(TAG, device.master_public_key().to_bytes())
        .unwrap();
    let label = PlaceLink::label(NETWORK.0);
    let machine = DeviceDocument::new(&list, TAG)
        .unwrap()
        .with_key(Role::Author, &label, writer)
        .unwrap()
        .with_key(Role::Carrier, &label, carrier)
        .unwrap()
        .sign(WHEN, |msg| {
            Ok::<_, Infallible>(device.master_keypair().sign(msg).to_bytes())
        })
        .unwrap();
    let list = list
        .sign(WHEN, |msg| {
            Ok::<_, Infallible>(person.master_keypair().sign(msg).to_bytes())
        })
        .unwrap();
    let mut held = Directory::new();
    held.take_persona(&serde_json::Value::Object(list).to_string())
        .unwrap();
    held.take_device(&serde_json::Value::Object(machine).to_string())
        .unwrap();
    held
}

#[test]
fn a_place_leaf_requires_its_members_listed_writer_and_authenticated_carrier() {
    let service = policy(ServiceAccess::MemberOnly);
    let writer = InMemoryProvider::from_seed([8; 32]);
    let writer_id = writer.master_public_key().to_bytes();
    let peer = InMemoryProvider::from_seed([9; 32]);
    let carrier = peer.master_public_key().to_bytes();
    let facts = carrier_authenticating(carrier);
    let parent = member_grant_to(member_key());
    let child = DelegationCertificate::new(
        DelegationParent::Certificate(parent.certificate.id()),
        writer_id,
        carrier,
        parent.certificate.scope.clone(),
        10,
        10,
        Some(95),
        0,
        [6; 32],
    );
    let encode = |leaf| {
        let signed = SignedDelegationCertificate::issue(&writer, leaf).unwrap();
        hello_from(
            &peer,
            &initiator_binding(carrier),
            vec![parent.clone(), signed],
        )
        .encode(&service.limits)
        .unwrap()
    };
    let good = encode(child.clone());
    let ledger = RevocationLedger::new();
    let held = directory(&member(), writer_id, carrier);
    let listed = held.author(&writer_id).unwrap();
    let proof = PlaceLink::listed(NETWORK.0, listed).unwrap();
    assert!(PlaceLink::listed([99; 32], listed).is_none());
    let admit = |bytes: &[u8],
                 facts: &SessionFacts,
                 time,
                 link: PlaceLink<'_>,
                 ledger: &RevocationLedger| {
        let (reply, result) = notochord::admit_place(&service, ledger, bytes, facts, time, 0, link);
        assert_eq!(
            SessionReply::decode(&reply, &service.limits)
                .unwrap()
                .is_accept(),
            result.is_ok()
        );
        result
    };
    assert_eq!(
        admit(&good, &facts, NOW_MS, proof, &ledger)
            .unwrap()
            .subject,
        carrier
    );
    let mut tampered = parent.clone();
    tampered.certificate.subject = [77; 32];
    let tampered = hello_from(
        &peer,
        &initiator_binding(carrier),
        vec![
            tampered,
            SignedDelegationCertificate::issue(&writer, child.clone()).unwrap(),
        ],
    )
    .encode(&service.limits)
    .unwrap();
    assert_eq!(
        admit(&tampered, &facts, NOW_MS, proof, &ledger),
        Err(DenyReason::Delegation(ChainFault::BadSignature))
    );
    assert!(!child.attenuates(&parent.certificate));
    assert_eq!(
        notochord::admit(&service, &ledger, &good, &facts, NOW_MS, 0).1,
        Err(DenyReason::Delegation(ChainFault::BrokenLink))
    );
    assert!(
        admit(
            &good,
            &carrier_authenticating(member_key()),
            NOW_MS,
            proof,
            &ledger
        )
        .is_err()
    );
    for other in [
        directory(&stranger(), writer_id, carrier),
        directory(&member(), writer_id, [85; 32]),
    ] {
        let wrong = PlaceLink::listed(NETWORK.0, other.author(&writer_id).unwrap()).unwrap();
        assert!(admit(&good, &facts, NOW_MS, wrong, &ledger).is_err());
    }
    for case in 0..5 {
        let mut invalid = child.clone();
        match case {
            0 => invalid.parent = DelegationParent::Root(ROOT_AUTHORITY),
            1 => invalid.remaining_delegation_depth = 1,
            2 => invalid.expires_at_ms = None,
            3 => invalid.scope.path_prefix = "/".into(),
            _ => invalid.scope.resource = vec![55; 32],
        }
        assert!(admit(&encode(invalid), &facts, NOW_MS, proof, &ledger).is_err());
    }
    assert_eq!(
        admit(&good, &facts, 96, proof, &ledger),
        Err(DenyReason::Delegation(ChainFault::Expired))
    );
    let withdrawal = SignedDelegationRevocation::issue(
        &root(),
        DelegationRevocation::new(
            parent.certificate.id(),
            parent.certificate.issuer,
            parent.certificate.scope.clone(),
            30,
            [33; 32],
        ),
    )
    .unwrap();
    let mut revoked = ledger.clone();
    revoked.fold(withdrawal.check().unwrap());
    assert_eq!(
        admit(&good, &facts, NOW_MS, proof, &revoked),
        Err(DenyReason::Delegation(ChainFault::Revoked))
    );
}
