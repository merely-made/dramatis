// Copyright 2026 Mark Alan Boykin
// SPDX-License-Identifier: MPL-2.0

//! The custodian mints SSH user certificates with the persona's authority
//! key, inside custody (custody D20): limits, the face's principals, grants.

use ssh_key::certificate::Certificate;
use ssh_key::private::{Ed25519Keypair, PrivateKey};
use ssh_key::public::PublicKey;

use super::*;

const TWELVE_HOURS: u64 = 12 * 60 * 60;

fn policy(dir: &std::path::Path) -> Config {
    let json = serde_json::json!({
        "vault": {"directory": dir}, "owner": {"unix_uid": DJINN_UID}, "consent": "deny",
        "principals": [
            {"name": "djinn", "match": {"unix-uid": DJINN_UID}, "grants": [
                {"operation": "status"}, {"operation": "unlock"},
                {"operation": "ssh-certificate", "consent": "per-generation"}
            ]},
            {"name": "other", "match": {"unix-uid": 1001}, "grants": [{"operation": "status"}]}
        ]
    });
    Config::parse(&serde_json::to_vec(&json).unwrap()).unwrap()
}

fn subject() -> String {
    let private = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
    PublicKey::from(&private).to_openssh().unwrap()
}

fn mint(principals: &[&str], valid_for_secs: u64) -> Operation {
    Operation::MintSshCertificate {
        public_key: subject(),
        principals: principals.iter().map(|p| p.to_string()).collect(),
        valid_for_secs,
    }
}

#[test]
fn the_certificate_validates_against_the_persona_authority_and_holds_its_limits() {
    let (dir, _) = vault();
    let mut h = Harness::new(policy(dir.path()));
    let session = h.open(djinn());
    h.unlock(session);
    let Outcome::Success { answer: Answer::SshCertificate { certificate } } = h.outcome(session, mint(&["work"], 3600)) else {
        panic!("no certificate")
    };
    let cert = Certificate::from_openssh(&certificate).unwrap();
    let opened = bootstrap::open_storage(dir.path(), Unlock::passphrase(PASSPHRASE)).unwrap();
    let direct = castellan::custody::IdentityVault::open(opened.storage, &ProfileId("work".into())).unwrap();
    let ca = personae::ssh_ca::SshCertAuthority::derive(&direct).unwrap();
    cert.validate([&ca.fingerprint()]).expect("signed by the persona's authority");
    assert_eq!(cert.valid_principals(), ["work".to_string()]);
    assert_eq!(cert.public_key(), PublicKey::from_openssh(&subject()).unwrap().key_data());
    assert!(cert.valid_before() - cert.valid_after() <= TWELVE_HOURS);

    let Outcome::Success { answer: Answer::SshCertificate { certificate } } = h.outcome(session, mint(&["work"], TWELVE_HOURS)) else {
        panic!("twelve hours is allowed")
    };
    let cert = Certificate::from_openssh(&certificate).unwrap();
    assert!(cert.valid_before() - cert.valid_after() <= TWELVE_HOURS);
}

#[test]
fn over_twelve_hours_and_principals_the_face_does_not_carry_are_refused() {
    let (dir, _) = vault();
    let mut h = Harness::new(policy(dir.path()));
    let session = h.open(djinn());
    h.unlock(session);
    assert_eq!(code(&h.outcome(session, mint(&["work"], TWELVE_HOURS + 1))), "certificate-lifetime");
    assert_eq!(code(&h.outcome(session, mint(&["work"], 0))), "certificate-lifetime");
    assert_eq!(code(&h.outcome(session, mint(&["root"], 60))), "certificate-principals");
    assert_eq!(code(&h.outcome(session, mint(&["work", "root"], 60))), "certificate-principals");
    assert_eq!(code(&h.outcome(session, mint(&[], 60))), "certificate-principals");
    let bad_key = Operation::MintSshCertificate { public_key: "not a key".into(), principals: vec!["work".into()], valid_for_secs: 60 };
    assert_eq!(code(&h.outcome(session, bad_key)), "certificate-public-key");
}

#[test]
fn a_principal_without_the_grant_is_refused() {
    let (dir, _) = vault();
    let mut h = Harness::new(policy(dir.path()));
    let session = h.open(djinn());
    let other = h.open(Peer::Unix { uid: 1001, gid: 1001, pid: Some(5) });
    h.unlock(session);
    assert_eq!(code(&h.outcome(other, mint(&["work"], 60))), "operation-denied");
}
