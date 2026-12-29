use personae::delegation::Issue;
use std::collections::BTreeMap;

use insigne::delegation::{
    CapabilityScope, DelegationCertificate, DelegationParent, SignedDelegationCertificate,
};
use notochord::{
    CarrierKind, ChainFault, DenyReason, HandshakeLimits, LocalNetworkPolicy, NetworkId,
    ProfileRef, ProofBinding, RequestedAction, RevocationLedger, ServiceAccess, ServiceRule,
    SessionDecision, SessionFacts, SessionHello, SessionReply, TrafficClass, TrustedRoot, respond,
};
use personae::{IdentityProvider, InMemoryProvider};

#[path = "handshake/place.rs"]
mod place;

const NETWORK: NetworkId = NetworkId([3; 32]);
const ROOT_AUTHORITY: [u8; 32] = [7; 32];
const MURM: &str = "/services/murm";
const PROTOCOL: &[u8] = b"mere/murm/v1";
const NOW_MS: u64 = 50;

fn root() -> InMemoryProvider {
    InMemoryProvider::from_seed([1; 32])
}

fn member() -> InMemoryProvider {
    InMemoryProvider::from_seed([4; 32])
}

fn stranger() -> InMemoryProvider {
    InMemoryProvider::from_seed([11; 32])
}

fn member_grant_to(subject: [u8; 32]) -> SignedDelegationCertificate {
    SignedDelegationCertificate::issue(
        &root(),
        DelegationCertificate::new(
            DelegationParent::Root(ROOT_AUTHORITY),
            root().master_public_key().to_bytes(),
            subject,
            CapabilityScope {
                domain: "mere.network".into(),
                resource: NETWORK.0.to_vec(),
                path_prefix: MURM.into(),
                actions: ["connect".to_string()].into_iter().collect(),
            },
            5,
            10,
            Some(100),
            1,
            [1; 32],
        ),
    )
    .expect("issue certificate")
}

fn policy(access: ServiceAccess) -> LocalNetworkPolicy {
    let mut policy = LocalNetworkPolicy::closed(NETWORK);
    policy.accepted_profiles = vec![ProfileRef {
        id: "mere.base".into(),
        revision: 1,
    }];
    policy.trusted_roots = vec![TrustedRoot {
        authority: ROOT_AUTHORITY,
        issuer: root().master_public_key().to_bytes(),
    }];
    policy.services = BTreeMap::from([(
        MURM.to_string(),
        ServiceRule::new(access, "mere.network", ["connect"], false, None),
    )]);
    policy
}

fn action() -> RequestedAction {
    RequestedAction {
        domain: "mere.network".into(),
        path: MURM.into(),
        action: "connect".into(),
    }
}

fn hello_from(
    provider: &InMemoryProvider,
    binding: &ProofBinding,
    delegations: Vec<SignedDelegationCertificate>,
) -> SessionHello {
    SessionHello::issue(
        provider,
        NETWORK,
        ProfileRef {
            id: "mere.base".into(),
            revision: 2,
        },
        action(),
        TrafficClass::Interactive,
        [42; 32],
        binding,
        delegations,
    )
    .expect("issue hello")
}

fn carrier_authenticating(initiator: [u8; 32]) -> SessionFacts {
    SessionFacts::authenticated(PROTOCOL, CarrierKind::Iroh, initiator)
}

fn initiator_binding(own_identity: [u8; 32]) -> ProofBinding {
    ProofBinding::initiator(PROTOCOL, Some(own_identity), None)
}

fn reticulum_facts(link: [u8; 16]) -> SessionFacts {
    SessionFacts::new(PROTOCOL, CarrierKind::Reticulum).with_ingress(Some(3), Some(link))
}

fn reticulum_binding(link: [u8; 16]) -> ProofBinding {
    ProofBinding::initiator(PROTOCOL, None, Some(link))
}

fn member_key() -> [u8; 32] {
    member().master_public_key().to_bytes()
}

fn reason(decision: &SessionDecision) -> DenyReason {
    match decision {
        SessionDecision::Deny { reason } => reason.clone(),
        SessionDecision::Accept { .. } => panic!("expected a denial"),
    }
}

#[test]
fn an_authorized_hello_is_admitted_and_the_reply_decodes() {
    let policy = policy(ServiceAccess::MemberOnly);
    let ledger = RevocationLedger::new();
    let binding = initiator_binding(member_key());
    let facts = carrier_authenticating(member_key());
    let hello = hello_from(&member(), &binding, vec![member_grant_to(member_key())]);
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (reply_bytes, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert!(decision.is_accept(), "a valid member hello is admitted");

    let reply = SessionReply::decode(&reply_bytes, &policy.limits).expect("decode reply");
    match reply {
        SessionReply::Accept {
            session_id,
            class,
            profile_revision,
            ..
        } => {
            assert_eq!(class, TrafficClass::Interactive);
            assert_eq!(
                profile_revision, 1,
                "the responder answers with its own revision"
            );
            assert_eq!(
                session_id,
                hello.session_id(&binding),
                "both sides derive the same session id from the bound transcript"
            );
        },
        SessionReply::Reject { reason } => panic!("unexpected rejection: {reason}"),
    }
}

#[test]
fn a_valid_certificate_presented_by_the_wrong_carrier_peer_is_rejected() {
    let policy = policy(ServiceAccess::MemberOnly);
    let ledger = RevocationLedger::new();
    let stranger_key = stranger().master_public_key().to_bytes();

    let facts = carrier_authenticating(stranger_key);
    let binding = initiator_binding(stranger_key);
    let hello = hello_from(&stranger(), &binding, vec![member_grant_to(member_key())]);
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert_eq!(
        reason(&decision),
        DenyReason::Delegation(ChainFault::SubjectMismatch),
        "the presented chain does not name the connecting subject"
    );
}

#[test]
fn a_claimed_subject_cannot_overwrite_a_carrier_authenticated_peer() {
    let policy = policy(ServiceAccess::Public);
    let ledger = RevocationLedger::new();
    let stranger_key = stranger().master_public_key().to_bytes();
    let facts = carrier_authenticating(stranger_key);
    let binding = initiator_binding(stranger_key);

    let mut hello = hello_from(&stranger(), &binding, Vec::new());
    hello.subject = member_key();
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert_eq!(reason(&decision), DenyReason::SessionProofInvalid);
}

#[test]
fn a_hello_claiming_another_identity_fails_its_proof() {
    let policy = policy(ServiceAccess::MemberOnly);
    let ledger = RevocationLedger::new();
    let binding = initiator_binding(member_key());
    let facts = carrier_authenticating(member_key());
    let mut hello = hello_from(&stranger(), &binding, vec![member_grant_to(member_key())]);
    hello.subject = member_key();
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert_eq!(reason(&decision), DenyReason::SessionProofInvalid);
}

#[test]
fn reticulum_admits_a_proved_subject_with_no_carrier_identity() {
    let policy = policy(ServiceAccess::MemberOnly);
    let ledger = RevocationLedger::new();
    let link = [0xaa; 16];
    let facts = reticulum_facts(link);
    assert!(facts.authenticated_initiator.is_none());

    let hello = hello_from(
        &member(),
        &reticulum_binding(link),
        vec![member_grant_to(member_key())],
    );
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert!(decision.is_accept());
}

#[test]
fn a_proof_replayed_on_a_different_link_is_rejected() {
    let policy = policy(ServiceAccess::MemberOnly);
    let ledger = RevocationLedger::new();
    let link = [0xaa; 16];
    let hello = hello_from(
        &member(),
        &reticulum_binding(link),
        vec![member_grant_to(member_key())],
    );
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (_, admitted) = respond(&policy, &ledger, &bytes, &reticulum_facts(link), NOW_MS, 0);
    assert!(
        admitted.is_accept(),
        "it is good on the link it was minted for"
    );

    let (_, decision) = respond(
        &policy,
        &ledger,
        &bytes,
        &reticulum_facts([0xbb; 16]),
        NOW_MS,
        0,
    );
    assert_eq!(reason(&decision), DenyReason::SessionProofInvalid);
}

#[test]
fn a_differing_local_interface_does_not_break_the_proof() {
    let policy = policy(ServiceAccess::MemberOnly);
    let ledger = RevocationLedger::new();
    let link = [0xaa; 16];
    let hello = hello_from(
        &member(),
        &reticulum_binding(link),
        vec![member_grant_to(member_key())],
    );
    let bytes = hello.encode(&policy.limits).expect("encode");

    let responder_facts =
        SessionFacts::new(PROTOCOL, CarrierKind::Reticulum).with_ingress(Some(9_999), Some(link));
    let (_, decision) = respond(&policy, &ledger, &bytes, &responder_facts, NOW_MS, 0);
    assert!(
        decision.is_accept(),
        "the two ends need not agree on a purely local interface number"
    );
}

#[test]
fn a_tampered_hello_field_fails_its_proof() {
    let policy = policy(ServiceAccess::MemberOnly);
    let ledger = RevocationLedger::new();
    let binding = initiator_binding(member_key());
    let facts = carrier_authenticating(member_key());
    let mut hello = hello_from(&member(), &binding, vec![member_grant_to(member_key())]);
    hello.action.path = "/services/secret".into();
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert_eq!(reason(&decision), DenyReason::SessionProofInvalid);
}

#[test]
fn an_oversized_hello_is_refused_without_being_parsed() {
    let mut policy = policy(ServiceAccess::MemberOnly);
    policy.limits = HandshakeLimits {
        max_hello_bytes: 32,
        ..HandshakeLimits::default()
    };
    let ledger = RevocationLedger::new();
    let binding = initiator_binding(member_key());
    let facts = carrier_authenticating(member_key());
    let hello = hello_from(&member(), &binding, vec![member_grant_to(member_key())]);
    let bytes = hello
        .encode(&HandshakeLimits::default())
        .expect("encode at the default bound");
    assert!(
        bytes.len() > 32,
        "the fixture must exceed the tightened bound"
    );

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert_eq!(reason(&decision), DenyReason::MalformedHello);
}

#[test]
fn too_many_certificates_are_refused_by_both_sides() {
    let mut policy = policy(ServiceAccess::MemberOnly);
    policy.limits = HandshakeLimits {
        max_hello_bytes: 8_192,
        max_certificates: 4,
        ..HandshakeLimits::default()
    };
    let ledger = RevocationLedger::new();
    let binding = initiator_binding(member_key());
    let facts = carrier_authenticating(member_key());
    let chain = vec![member_grant_to(member_key()); 6];
    let hello = hello_from(&member(), &binding, chain);

    assert!(
        hello.encode(&policy.limits).is_err(),
        "the initiator refuses to send it"
    );

    let bytes = hello
        .encode(&HandshakeLimits {
            max_hello_bytes: 8_192,
            max_certificates: 8,
            ..HandshakeLimits::default()
        })
        .expect("encode with room");
    assert!(
        bytes.len() <= policy.limits.max_hello_bytes as usize,
        "the frame must fit the responder byte budget so only the count can fail"
    );

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert_eq!(
        reason(&decision),
        DenyReason::MalformedHello,
        "and the responder refuses to read it"
    );
}

#[test]
fn garbage_bytes_are_refused_cleanly() {
    let policy = policy(ServiceAccess::MemberOnly);
    let ledger = RevocationLedger::new();
    let (reply_bytes, decision) = respond(
        &policy,
        &ledger,
        &[0xff; 64],
        &carrier_authenticating(member_key()),
        NOW_MS,
        0,
    );
    assert_eq!(reason(&decision), DenyReason::MalformedHello);
    assert!(
        SessionReply::decode(&reply_bytes, &policy.limits).is_ok(),
        "a refusal is still a well-formed reply the caller can write"
    );
}

#[test]
fn a_public_service_admits_a_hello_carrying_no_authority() {
    let policy = policy(ServiceAccess::Public);
    let ledger = RevocationLedger::new();
    let binding = initiator_binding(member_key());
    let facts = carrier_authenticating(member_key());
    let hello = hello_from(&member(), &binding, Vec::new());
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert!(decision.is_accept());
}

#[test]
fn a_good_proof_does_not_open_a_service_the_owner_has_not_offered() {
    let policy = policy(ServiceAccess::Disabled);
    let ledger = RevocationLedger::new();
    let binding = initiator_binding(member_key());
    let facts = carrier_authenticating(member_key());
    let hello = hello_from(&member(), &binding, vec![member_grant_to(member_key())]);
    let bytes = hello.encode(&policy.limits).expect("encode");

    let (_, decision) = respond(&policy, &ledger, &bytes, &facts, NOW_MS, 0);
    assert_eq!(reason(&decision), DenyReason::ServiceNotOffered);
}

const OTHER_NETWORK: NetworkId = NetworkId([9; 32]);

fn bound_hello_from<P: IdentityProvider>(
    provider: &P,
    binding: &ProofBinding,
    delegations: Vec<SignedDelegationCertificate>,
) -> Result<SessionHello, notochord::HandshakeError> {
    SessionHello::issue_network_bound(
        provider,
        NETWORK,
        ProfileRef {
            id: "mere.base".into(),
            revision: 2,
        },
        action(),
        TrafficClass::Interactive,
        [42; 32],
        binding,
        delegations,
    )
}

fn admitted(hello: &SessionHello) -> bool {
    let policy = policy(ServiceAccess::MemberOnly);
    let bytes = hello.encode(&policy.limits).expect("encode");
    let facts = carrier_authenticating(member_key());
    respond(&policy, &RevocationLedger::new(), &bytes, &facts, NOW_MS, 0)
        .1
        .is_accept()
}

#[test]
fn both_signer_salts_are_accepted_for_their_own_network() {
    let binding = initiator_binding(member_key());
    let grant = || vec![member_grant_to(member_key())];
    let global = hello_from(&member(), &binding, grant());
    assert!(admitted(&global), "global");
    let bound = bound_hello_from(&member(), &binding, grant()).unwrap();
    assert!(admitted(&bound), "network-bound");
    assert_ne!(bound.session_signer, global.session_signer);
}

struct Rebound(InMemoryProvider);

impl Rebound {
    fn swap(&self, salt: &[u8]) -> Vec<u8> {
        if salt == notochord::network_session_signing_salt(&NETWORK) {
            notochord::network_session_signing_salt(&OTHER_NETWORK)
        } else {
            salt.to_vec()
        }
    }
}

impl IdentityProvider for Rebound {
    fn master_public_key(&self) -> personae::Ed25519PublicKey {
        self.0.master_public_key()
    }

    fn derive_keypair(
        &self,
        salt: &[u8],
    ) -> Result<personae::Ed25519Keypair, personae::IdentityError> {
        self.0.derive_keypair(&self.swap(salt))
    }

    fn attest_derived_key(
        &self,
        salt: &[u8],
    ) -> Result<insigne::DerivedKeyAttestation, personae::IdentityError> {
        self.0.attest_derived_key(&self.swap(salt))
    }
}

#[test]
fn a_signer_bound_to_another_network_is_refused() {
    let binding = initiator_binding(member_key());
    let grant = vec![member_grant_to(member_key())];
    let hello = bound_hello_from(&Rebound(member()), &binding, grant).unwrap();
    assert!(!hello.verify_proof(&binding));
    assert!(!admitted(&hello));
}

#[test]
fn a_retained_bound_signer_cannot_make_a_global_hello() {
    let binding = initiator_binding(member_key());
    let retained = personae::RetainedKeys::capture(
        &member(),
        &[notochord::network_session_signing_salt(&NETWORK)],
    )
    .unwrap();
    let grant = vec![member_grant_to(member_key())];
    let bound = bound_hello_from(&retained, &binding, grant).unwrap();
    assert!(admitted(&bound));
    let global = SessionHello::issue(
        &retained,
        NETWORK,
        ProfileRef {
            id: "mere.base".into(),
            revision: 2,
        },
        action(),
        TrafficClass::Interactive,
        [42; 32],
        &binding,
        Vec::new(),
    );
    assert!(matches!(global, Err(notochord::HandshakeError::Identity)));
}
