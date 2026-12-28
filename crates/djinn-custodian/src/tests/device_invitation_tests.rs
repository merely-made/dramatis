//! A machine without the main key signs invitations with its own (machine joining D27).

use custody_wire::Operation;
use custody_wire::contract::{Answer, Outcome};
use custody_wire::secret::Bytes;
use insigne::DerivedKeyAttestation;
use insigne::delegation::{
    DelegationRevocation, SignedDelegationCertificate, SignedDelegationRevocation,
    delegation_signing_salt,
};
use personae::{Ed25519Keypair, PersonaId};

use super::h2_tests::{WORK, answer, config, vault};
use super::{Harness, certificate, code, djinn, outcome_for, prompt_in};
use crate::core::{Decider, SessionId};

const AUDIENCE: &str = "mere.graphshell";

struct Machine {
    h: Harness,
    session: SessionId,
    _dir: tempfile::TempDir,
}

impl Machine {
    /// Under Djinn's installed permissions, unlocked by Djinn.
    fn new() -> Self {
        let dir = vault();
        let grants = crate::policy::djinn_grants("per-generation", "per-operation");
        let mut h = Harness::new(config(&dir, "prompt", grants));
        let session = h.open(djinn());
        h.unlock(session);
        Self { h, session, _dir: dir }
    }

    fn persona() -> String {
        let key = Ed25519Keypair::from_seed(WORK).public_key().to_bytes();
        PersonaId::for_master(&key).as_uuid().to_string()
    }

    fn key(&mut self) -> [u8; 32] {
        let operation = Operation::DeviceAuthorKey {
            persona: Self::persona(),
            device_label: Some("this device".into()),
            label: Bytes(b"coop-signing".to_vec()),
        };
        match answer(self.h.outcome(self.session, operation)) {
            Answer::PublicKey { key, .. } => key,
            other => panic!("not a key: {other:?}"),
        }
    }

    fn sign(message: Vec<u8>) -> Operation {
        Operation::DeviceAuthorSign {
            persona: Self::persona(),
            device_label: Some("this device".into()),
            label: Bytes(b"coop-signing".to_vec()),
            message: Bytes(message),
        }
    }

    /// The signature given without asking.
    fn signed(&mut self, message: Vec<u8>) -> [u8; 64] {
        let (id, effects) = self.h.request(self.session, Self::sign(message));
        assert!(prompt_in(&effects).is_none(), "nothing to ask about");
        signature(outcome_for(&effects, self.session, id).unwrap())
    }

    fn asked(&mut self, message: Vec<u8>, yes: bool) -> Outcome {
        let (id, effects) = self.h.request(self.session, Self::sign(message));
        assert!(outcome_for(&effects, self.session, id).is_none(), "waits for an answer");
        let petition = prompt_in(&effects).expect("a question");
        assert_eq!((&*petition.operation, &*petition.profile), ("sign", "work"));
        assert_eq!(petition.namespace, format!("delegation:{AUDIENCE}"));
        let (heard, effects) = self.h.core.decide(
            Decider::Mechanism, id, &petition.digest, petition.generation, yes, self.h.now,
        );
        heard.unwrap();
        outcome_for(&effects, self.session, id).unwrap()
    }
}

fn signature(outcome: Outcome) -> [u8; 64] {
    match answer(outcome) {
        Answer::Signature { signature, .. } => signature,
        other => panic!("not a signature: {other:?}"),
    }
}

#[test]
fn each_new_invitation_and_each_coop_withdrawal_asks_once() {
    let mut machine = Machine::new();
    let own = machine.key();
    for _ in 0..2 {
        let mut statement = certificate(own, AUDIENCE);
        statement.scope.path_prefix = "/services/projection/coop/a-graph".into();
        let salt = delegation_signing_salt(&statement.scope);
        let itself = machine.signed(DerivedKeyAttestation::message(&own, &own, &salt).to_vec());
        let signed = signature(machine.asked(statement.signing_bytes(), true));
        let signer = DerivedKeyAttestation::from_parts(own, own, itself.to_vec());
        SignedDelegationCertificate::from_parts(statement.clone(), signer, signed.to_vec())
            .check()
            .expect("an invitation others accept");

        let ended = DelegationRevocation::new(statement.id(), own, statement.scope, 1_500, [4; 32]);
        assert_eq!(code(&machine.asked(ended.signing_bytes(), false)), "consent-denied");
        let mut longer = ended.signing_bytes();
        longer.push(0);
        let refused = machine.h.outcome(machine.session, Machine::sign(longer));
        assert_eq!(code(&refused), "statement-not-canonical");
        let signed = signature(machine.asked(ended.signing_bytes(), true));
        let signer = DerivedKeyAttestation::from_parts(own, own, itself.to_vec());
        SignedDelegationRevocation::from_parts(ended, signer, signed.to_vec())
            .check()
            .expect("a withdrawal others accept");
    }
}

#[test]
fn a_no_signs_nothing_and_the_next_one_asks_again() {
    let mut machine = Machine::new();
    let own = machine.key();
    let statement = certificate(own, AUDIENCE);
    assert_eq!(code(&machine.asked(statement.signing_bytes(), false)), "consent-denied");
    assert_eq!(code(&machine.asked(statement.signing_bytes(), false)), "consent-denied");
}

#[test]
fn an_altered_certificate_is_refused_and_other_audiences_are_left_alone() {
    let mut machine = Machine::new();
    let own = machine.key();
    let mut longer = certificate(own, AUDIENCE).signing_bytes();
    longer.push(0);
    let refused = machine.h.outcome(machine.session, Machine::sign(longer));
    assert_eq!(code(&refused), "statement-not-canonical");
    machine.signed(certificate(own, "mere.denizen").signing_bytes());
    let other = certificate(own, AUDIENCE);
    let ended = DelegationRevocation::new(other.id(), own, other.scope, 1_500, [4; 32]);
    machine.signed(ended.signing_bytes());
}
