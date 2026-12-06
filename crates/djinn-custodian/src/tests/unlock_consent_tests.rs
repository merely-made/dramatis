// Copyright 2026 Mark Alan Boykin
// SPDX-License-Identifier: MPL-2.0

//! The owner's unlock is the unlocking principal's consent for that
//! generation (custody D20); nobody else's, and never a root signature's.

use super::*;
use crate::core::Decider;

impl Harness {
    /// Unlock as a principal that holds no release grant, so Djinn has no consent yet.
    pub fn unlock_apart(&mut self) {
        let other = self.open(Peer::Unix { uid: 1002, gid: 1002, pid: Some(9) });
        self.unlock(other);
    }
}

const TOOL_UID: u32 = 1001;

fn policy(dir: &std::path::Path) -> Config {
    let release = |consent: &str| {
        serde_json::json!({"operation": "release", "profile": "current",
            "salts": [{"exact": "mesh-author"}], "consent": consent})
    };
    let json = serde_json::json!({
        "vault": {"directory": dir}, "owner": {"unix_uid": DJINN_UID}, "consent": "channel",
        "principals": [
            {"name": "djinn", "match": {"unix-uid": DJINN_UID}, "grants": [
                {"operation": "status"}, {"operation": "lock"}, {"operation": "unlock"},
                release("per-generation"),
                {"operation": "sign", "profile": "current", "purpose": {"purpose": "root"}, "consent": "per-operation"}
            ]},
            {"name": "tool", "match": {"unix-uid": TOOL_UID}, "grants": [
                {"operation": "status"}, release("per-generation")
            ]},
            {"name": "consent", "match": {"signed": {"team": "TEAM", "identifier": "com.merely.djinn.consent"}},
             "consent_channel": true, "grants": [{"operation": "status"}]}
        ]
    });
    Config::parse(&serde_json::to_vec(&json).unwrap()).unwrap()
}

fn root() -> Operation {
    Operation::Sign {
        profile: "work".into(),
        purpose: custody_wire::contract::Purpose::Root {},
        salt: Bytes(Vec::new()),
        message: Bytes(b"x".to_vec()),
    }
}

#[test]
fn the_unlocking_principal_releases_without_a_petition_and_each_unlock_consents_afresh() {
    let (dir, _) = vault();
    let mut h = Harness::new(policy(dir.path()));
    let helper = h.open(consent_helper());
    let session = h.open(djinn());
    let tool = h.open(Peer::Unix { uid: TOOL_UID, gid: TOOL_UID, pid: Some(77) });
    h.unlock(session);
    let first = h.core.generation();

    let (id, effects) = h.request(session, release(&["mesh-author"]));
    assert!(matches!(outcome_for(&effects, session, id), Some(Outcome::Success { .. })), "no petition after unlock");
    assert!(petition_in(&effects, helper).is_none());

    // Another principal did not unlock, so it still petitions.
    let (id, effects) = h.request(tool, release(&["mesh-author"]));
    assert!(outcome_for(&effects, tool, id).is_none());
    assert_eq!(petition_in(&effects, helper).expect("petitioned").principal, "tool");
    // Petitions are heard one at a time; settle this one so the next is heard.
    let (denied, _) = h.core.decide(Decider::Session(helper), id, &petition_in(&effects, helper).unwrap().digest, h.core.generation(), false, h.now);
    denied.unwrap();

    // Root signing stays per-operation.
    let (id, effects) = h.request(session, root());
    assert!(outcome_for(&effects, session, id).is_none());
    assert_eq!(petition_in(&effects, helper).expect("petitioned").operation, "sign");

    // A lock drops the consent; the next unlock is a new generation and records it afresh.
    assert!(matches!(h.outcome(session, Operation::Lock {}), Outcome::Success { .. }));
    assert_eq!(code(&h.outcome(session, release(&["mesh-author"]))), "locked");
    h.unlock(session);
    assert!(h.core.generation() > first);
    let (id, effects) = h.request(session, release(&["mesh-author"]));
    assert!(matches!(outcome_for(&effects, session, id), Some(Outcome::Success { .. })));
    assert!(petition_in(&effects, helper).is_none());
}

#[test]
fn a_repeated_unlock_while_unlocked_records_nothing() {
    let (dir, _) = vault();
    let mut h = Harness::new(policy(dir.path()));
    let helper = h.open(consent_helper());
    let session = h.open(djinn());
    let tool = h.open(Peer::Unix { uid: TOOL_UID, gid: TOOL_UID, pid: Some(77) });
    h.unlock(session);
    h.unlock(session);
    let (id, effects) = h.request(tool, release(&["mesh-author"]));
    assert!(outcome_for(&effects, tool, id).is_none());
    assert!(petition_in(&effects, helper).is_some());
}
