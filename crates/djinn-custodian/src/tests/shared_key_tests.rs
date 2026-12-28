use custody_wire::Operation;
use custody_wire::contract::{Answer, SharedKeyAct, SharedKeyEntry, SharedKeyOutcome, Source};
use custody_wire::secret::{Bytes, Secret};
use personae::{Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, PersonaId};
use serde_json::json;

use super::h2_tests::{WORK, answer, vault};
use super::pairing_tests::{custodian, second_machine};
use super::refresh_tests::enrol;
use super::{Harness, code};
use crate::core::SessionId;

const SITE: &[u8] = b"personae/gemini-client-identity/v1/gemini://example.org";
const PLACE: &[u8] = b"turnstone.place.founding.v1/a-place";

struct Machine {
    harness: Harness,
    session: SessionId,
}

impl Machine {
    fn ask(&mut self, operation: Operation) -> Answer {
        answer(self.harness.outcome(self.session, operation))
    }

    fn refused(&mut self, operation: Operation) -> String {
        code(&self.harness.outcome(self.session, operation)).to_owned()
    }

    fn login(&mut self) -> Vec<u8> {
        match self.ask(login()) {
            Answer::Secrets { mut secrets, .. } => secrets.remove(0).secret.expose().to_vec(),
            other => panic!("not a login: {other:?}"),
        }
    }

    fn act(&mut self, salt: &[u8], act: SharedKeyAct) -> (Option<[u8; 32]>, Vec<[u8; 32]>) {
        match self.ask(shared(salt, act)) {
            Answer::SharedKey { public_key, rivals, login: None } => (public_key, rivals),
            other => panic!("not a shared key: {other:?}"),
        }
    }

    fn held(&mut self) -> Vec<SharedKeyEntry> {
        match self.ask(Operation::SharedKeys { persona: persona() }) {
            Answer::SharedKeys { keys } => keys,
            other => panic!("not the shared keys: {other:?}"),
        }
    }

    fn take(&mut self, copy: Bytes) -> SharedKeyOutcome {
        match self.ask(Operation::TakeSharedKey { persona: persona(), copy }) {
            Answer::SharedKeyTaken { outcome } => outcome,
            other => panic!("not taken: {other:?}"),
        }
    }

    fn founding_signer(&mut self) -> [u8; 32] {
        let Answer::Signature { public_key, signature, .. } = self.ask(found()) else {
            panic!("no founding signature")
        };
        let key = Ed25519PublicKey::from_bytes(&public_key).unwrap();
        assert!(key.verify(b"founded", &Ed25519Signature::from_bytes(&signature)));
        public_key
    }
}

fn persona() -> String {
    let master = Ed25519Keypair::from_seed(WORK).public_key().to_bytes();
    PersonaId::for_master(&master).as_uuid().to_string()
}

fn login() -> Operation {
    let salts = vec![Bytes(SITE.to_vec())];
    Operation::Derive { source: Source::Persona, profile: None, salts }
}

fn found() -> Operation {
    let (salt, message) = (Bytes(PLACE.to_vec()), Bytes(b"founded".to_vec()));
    Operation::SignDerived { source: Source::Persona, profile: None, salt, message }
}

fn shared(salt: &[u8], act: SharedKeyAct) -> Operation {
    Operation::SharedKey { profile: None, salt: Bytes(salt.to_vec()), act }
}

fn public(secret: &[u8]) -> [u8; 32] {
    Ed25519Keypair::from_seed(secret.try_into().unwrap()).public_key().to_bytes()
}

/// The main machine, one that joined it, and the joined one's name for a removal.
fn joined(dirs: &(tempfile::TempDir, tempfile::TempDir)) -> (Machine, Machine, String) {
    let (mut first, a) = custodian(&dirs.0);
    let (mut second, b, device) = enrol(&mut first, a, &dirs.1);
    let payload = dramatis::intents::encode_payload(&json!({"profile": "studio"})).unwrap();
    let switch = Operation::Intent {
        intent: dramatis::intents::PROFILE_SWITCH_INTENT.into(),
        payload: Bytes(payload),
    };
    assert!(matches!(answer(second.outcome(b, switch)), Answer::Done {}));
    let first = Machine { harness: first, session: a };
    (first, Machine { harness: second, session: b }, device)
}

#[test]
fn a_joined_machine_uses_the_login_and_founding_key_it_is_passed() {
    let dirs = (vault(), second_machine());
    let (mut first, mut second, _) = joined(&dirs);
    let derived = Ed25519Keypair::from_seed(WORK).derive_child(SITE).to_seed();
    let login_key = first.login();
    assert_eq!(login_key, derived, "a login the main machine already had stays as it was");
    let founder = first.founding_signer();

    assert_eq!(second.refused(login()), "shared-key-missing");
    assert_eq!(second.refused(found()), "shared-key-missing");
    assert_eq!(second.act(SITE, SharedKeyAct::Look {}), (None, Vec::new()));
    let held = first.held();
    assert_eq!(held.len(), 2);
    for entry in held {
        assert_eq!(second.take(entry.copy), SharedKeyOutcome::Used);
    }
    assert_eq!(second.login(), login_key);
    assert_eq!(second.founding_signer(), founder);
}

#[test]
fn logins_made_apart_wait_for_a_choice_and_one_brought_in_reaches_both() {
    let dirs = (vault(), second_machine());
    let (mut first, mut second, _) = joined(&dirs);
    let ours = public(&first.login());
    let (theirs, none) = second.act(SITE, SharedKeyAct::Make {});
    let theirs = theirs.unwrap();
    assert!(none.is_empty() && theirs != ours);
    let copy = second.held().remove(0).copy;
    assert_eq!(first.take(copy), SharedKeyOutcome::Rival);
    assert_eq!(first.act(SITE, SharedKeyAct::Look {}), (Some(ours), vec![theirs]));

    let choose = SharedKeyAct::Choose { public_key: Bytes(theirs.to_vec()) };
    assert_eq!(first.act(SITE, choose), (Some(theirs), Vec::new()));
    assert_eq!(second.take(first.held().remove(0).copy), SharedKeyOutcome::Used);
    assert_eq!((public(&first.login()), public(&second.login())), (theirs, theirs));

    let secret = Secret::copy_from(&[0x77; 32]);
    second.act(SITE, SharedKeyAct::Bring { secret });
    assert_eq!(first.take(second.held().remove(0).copy), SharedKeyOutcome::Used);
    assert_eq!(first.login(), [0x77; 32]);
    let short = SharedKeyAct::Bring { secret: Secret::copy_from(&[1; 31]) };
    assert_eq!(second.refused(shared(SITE, short)), "shared-key-invalid");
}

#[test]
fn a_removed_machine_opens_no_key_made_after_it_left() {
    let dirs = (vault(), second_machine());
    let (mut first, mut second, device) = joined(&dirs);
    first.ask(Operation::RevokeDevice { device_id: device });
    first.login();
    let copy = first.held().remove(0).copy;
    let take = Operation::TakeSharedKey { persona: persona(), copy };
    assert_eq!(second.refused(take), "shared-key-no-epoch");
}

#[test]
fn a_shared_key_needs_a_grant_for_its_salt_and_an_open_vault() {
    let dir = vault();
    let (harness, session) = custodian(&dir);
    let mut only = Machine { harness, session };
    assert_eq!(only.refused(shared(b"app/x", SharedKeyAct::Make {})), "operation-or-scope");
    let catalogue = b"turnstone.place.protected-catalogue-id.v1/x";
    assert_eq!(only.refused(shared(catalogue, SharedKeyAct::Make {})), "operation-or-scope");
    only.ask(Operation::Lock {});
    assert_eq!(only.refused(shared(SITE, SharedKeyAct::Look {})), "locked");
    assert_eq!(only.refused(Operation::SharedKeys { persona: persona() }), "locked");
}

#[test]
fn imported_login_keeps_the_original_certificate_and_key_and_needs_release() {
    let dirs = (vault(), second_machine());
    let (mut first, mut second, device) = joined(&dirs);
    let imported = rcgen::generate_simple_self_signed(vec!["elsewhere.test".into()]).unwrap();
    let cert = imported.cert.der().to_vec();
    let key = zeroize::Zeroizing::new(imported.signing_key.serialize_der());
    let bring = |bytes: &[u8]| SharedKeyAct::BringLogin {
        certificate: Secret::copy_from(&cert), pkcs8: Secret::copy_from(bytes),
    };
    let wrong = rcgen::generate_simple_self_signed(vec!["other.test".into()]).unwrap();
    let wrong = zeroize::Zeroizing::new(wrong.signing_key.serialize_der());
    assert_eq!(second.refused(shared(SITE, bring(&wrong))), "shared-key-invalid");
    assert!(second.held().is_empty());
    second.act(SITE, bring(&key));
    let held = second.held().remove(0);
    let bytes = &held.copy.0;
    assert!(!bytes.windows(cert.len()).any(|window| window == cert));
    assert!(!bytes.windows(key.len()).any(|window| window == key.as_slice()));
    assert_eq!(first.take(held.copy), SharedKeyOutcome::Used);
    let open = || SharedKeyAct::OpenLogin {};
    for machine in [&mut first, &mut second] {
        assert_eq!(machine.act(SITE, SharedKeyAct::Make {}).0, Some(held.public_key));
        assert_eq!(machine.act(SITE, SharedKeyAct::Look {}).0, Some(held.public_key));
        let Answer::SharedKey { login: Some((certificate, pkcs8)), .. } = machine.ask(shared(SITE, open())) else {
            panic!("no imported login");
        };
        assert!(certificate.expose() == cert && pkcs8.expose() == key.as_slice());
        assert_eq!(machine.refused(shared(PLACE, open())), "operation-or-scope");
        assert_eq!(machine.refused(shared(PLACE, bring(&key))), "operation-or-scope");
    }
    first.ask(Operation::RevokeDevice { device_id: device });
    first.act(SITE, bring(&key));
    let copy = first.held().remove(0).copy;
    assert_eq!(second.refused(Operation::TakeSharedKey { persona: persona(), copy }), "shared-key-no-epoch");
    second.ask(Operation::Lock {});
    assert_eq!(second.refused(shared(SITE, open())), "locked");
}
