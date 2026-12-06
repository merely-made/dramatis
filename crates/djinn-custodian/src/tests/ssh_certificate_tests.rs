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
    scoped(dir, "current")
}

fn scoped(dir: &std::path::Path, scope: &str) -> Config {
    let json = serde_json::json!({
        "vault": {"directory": dir, "profile": "work"}, "owner": {"unix_uid": DJINN_UID}, "consent": "deny",
        "principals": [
            {"name": "djinn", "match": {"unix-uid": DJINN_UID}, "grants": [
                {"operation": "status"}, {"operation": "unlock"},
                {"operation": "ssh-certificate", "profile": scope, "consent": "per-generation"}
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
    mint_for(None, principals, valid_for_secs)
}

fn mint_for(profile: Option<&str>, principals: &[&str], valid_for_secs: u64) -> Operation {
    Operation::MintSshCertificate {
        profile: profile.map(Into::into),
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
    let bad_key = Operation::MintSshCertificate { profile: None, public_key: "not a key".into(), principals: vec!["work".into()], valid_for_secs: 60 };
    assert_eq!(code(&h.outcome(session, bad_key)), "certificate-public-key");
}

#[test]
fn a_principal_without_the_grant_is_refused() {
    let (dir, _) = vault();
    let mut h = Harness::new(policy(dir.path()));
    let session = h.open(djinn());
    let other = h.open(Peer::Unix { uid: 1001, gid: 1001, pid: Some(5) });
    h.unlock(session);
    assert_eq!(code(&h.outcome(other, mint(&["work"], 60))), "operation-or-scope");
}

/// A vault with `work` (opened) and `home`.
fn two_profiles() -> tempfile::TempDir {
    let dir = protected_directory();
    let opened = bootstrap::open_storage(dir.path(), Unlock::passphrase(PASSPHRASE)).unwrap();
    for name in ["work", "home"] {
        bootstrap::load_or_create_profile(&*opened.storage, &ProfileId(name.into())).unwrap();
    }
    dir
}

fn authority_of(dir: &std::path::Path, name: &str) -> personae::ssh_ca::SshCertAuthority {
    let opened = bootstrap::open_storage(dir, Unlock::passphrase(PASSPHRASE)).unwrap();
    let direct = castellan::custody::IdentityVault::open(opened.storage, &ProfileId(name.into())).unwrap();
    personae::ssh_ca::SshCertAuthority::derive(&direct).unwrap()
}

#[test]
fn a_named_profile_is_certified_by_its_own_authority_under_its_own_faces() {
    let dir = two_profiles();
    let mut h = Harness::new(scoped(dir.path(), "any"));
    let session = h.open(djinn());
    h.unlock(session);
    let Outcome::Success { answer: Answer::SshCertificate { certificate } } = h.outcome(session, mint_for(Some("home"), &["home"], 60)) else {
        panic!("no certificate")
    };
    let cert = Certificate::from_openssh(&certificate).unwrap();
    cert.validate([&authority_of(dir.path(), "home").fingerprint()]).expect("home's authority signed it");
    assert!(cert.validate([&authority_of(dir.path(), "work").fingerprint()]).is_err(), "not the open persona's");
    assert_eq!(code(&h.outcome(session, mint_for(Some("home"), &["work"], 60))), "certificate-principals", "home's faces, not work's");
    assert!(matches!(h.outcome(session, mint_for(Some("work"), &["work"], 60)), Outcome::Success { .. }));
}

#[test]
fn a_grant_scoped_to_current_refuses_another_profile() {
    let dir = two_profiles();
    let mut h = Harness::new(scoped(dir.path(), "current"));
    let session = h.open(djinn());
    h.unlock(session);
    assert_eq!(code(&h.outcome(session, mint_for(Some("home"), &["home"], 60))), "operation-or-scope");
    assert!(matches!(h.outcome(session, mint_for(Some("work"), &["work"], 60)), Outcome::Success { .. }));
}

#[test]
fn the_face_answers_its_principals_as_data_under_the_manage_grant() {
    let (dir, _) = vault();
    let json = serde_json::json!({
        "vault": {"directory": dir.path(), "profile": "work"}, "owner": {"unix_uid": DJINN_UID}, "consent": "deny", "development": true,
        "principals": [
            {"name": "djinn", "match": {"unix-uid": DJINN_UID}, "grants": [
                {"operation": "status"}, {"operation": "unlock"}, {"operation": "manage", "consent": "none"}
            ]},
            {"name": "other", "match": {"unix-uid": 1001}, "grants": [{"operation": "status"}]}
        ]
    });
    let mut h = Harness::new(Config::parse(&serde_json::to_vec(&json).unwrap()).unwrap());
    let session = h.open(djinn());
    h.unlock(session);
    let outcome = h.outcome(session, custody_wire::FaceView::operation("work"));
    let face = custody_wire::FaceView::from_outcome(&outcome).unwrap();
    assert_eq!(face.principals, ["work"]);
    assert_eq!(face.profile, "work");
}
