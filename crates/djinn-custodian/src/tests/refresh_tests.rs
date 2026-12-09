// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Revoking one of two enrolled machines (persona document D47 to D50):
//! the persona document drops it at once, and the machine that remains
//! takes a refresh, once, and reads under the new epoch. The rotation leaves
//! each machine's author key where it was (P4e: Knot's writer is that key).

use std::path::{Path, PathBuf};

use castellan::custody::wallet::load_local_device_identity;
use custody_wire::Operation;
use custody_wire::contract::{Answer, Outcome};
use custody_wire::secret::Bytes;
use insigne::document::persona::PersonaDocument;
use personae::{Ed25519Keypair, PersonaId};
use sporran::wallet_grant::{decode_remote_auth_refresh, encode_remote_auth_refresh};

use super::h2_tests::{WORK, answer, vault, wallet};
use super::pairing_tests::{
    changed, compared, confirm, custodian, epoch_key, files, held, install, message,
    second_machine, step,
};
use super::{Harness, code};
use crate::core::SessionId;
use crate::wallet::device_author;

/// This machine's author key under Knot's label.
fn knot_author(root: &Path, persona: PersonaId) -> [u8; 32] {
    let author = device_author(root, persona, None, b"knot").unwrap();
    author.public_key().to_bytes()
}

/// Enrol the machine at `dir` from `first`: its custodian, and its device id.
fn enrol(
    first: &mut Harness,
    a: SessionId,
    dir: &tempfile::TempDir,
) -> (Harness, SessionId, String) {
    let (mut other, session) = custodian(dir);
    let shown = compared(first, a, &mut other, session);
    let bundle = message(confirm(first, a, &shown, true));
    confirm(&mut other, session, &shown, true);
    answer(step(&mut other, session, install(bundle, "studio")));
    let device = load_local_device_identity(&wallet(dir)).unwrap().unwrap();
    (other, session, device.device_id.as_uuid().to_string())
}

fn make(h: &mut Harness, session: SessionId, device: &str) -> Outcome {
    let device_id = device.into();
    h.outcome(session, Operation::MakeRefresh { device_id })
}

fn take(h: &mut Harness, session: SessionId, message: &[u8]) -> Outcome {
    let message = Bytes(message.to_vec());
    h.outcome(session, Operation::InstallRefresh { message })
}

fn refresh(outcome: Outcome) -> Vec<u8> {
    match answer(outcome) {
        Answer::Refresh { message } => message.0,
        other => panic!("not a refresh: {other:?}"),
    }
}

fn lists(text: &str, tag: &str) -> bool {
    let listed = PersonaDocument::parse_signed(text).unwrap().into_document();
    listed.device_key(tag).is_some()
}

#[test]
fn revoking_one_machine_unlists_it_and_the_other_takes_a_refresh_once() {
    let (first_dir, second_dir, third_dir) = (vault(), second_machine(), second_machine());
    let (mut first, a) = custodian(&first_dir);
    let master = Ed25519Keypair::from_seed(WORK).public_key().to_bytes();
    let persona = PersonaId::for_master(&master).as_uuid().to_string();
    let (mut second, b, stays) = enrol(&mut first, a, &second_dir);
    let (mut third, c, gone) = enrol(&mut first, a, &third_dir);
    let (_, _, second_tag) = held(&mut second, b, &persona);
    let (_, _, third_tag) = held(&mut third, c, &persona);
    let (before_revoke, _, first_tag) = held(&mut first, a, &persona);
    assert!(
        [&first_tag, &second_tag, &third_tag]
            .iter()
            .all(|tag| lists(&before_revoke, tag))
    );
    let root = wallet(&second_dir);
    let nothing = Vec::<PathBuf>::new();
    let persona_id = PersonaId::for_master(&master);
    let (first_author, second_author) = (
        knot_author(&wallet(&first_dir), persona_id),
        knot_author(&root, persona_id),
    );

    // With no rotation there is nothing newer; another machine's refresh
    // does not open here. Each writes nothing.
    let unchanged = files(&root);
    let early = refresh(make(&mut first, a, &stays));
    assert_eq!(code(&take(&mut second, b, &early)), "refresh-not-newer");
    let theirs = refresh(make(&mut first, a, &gone));
    assert_eq!(
        code(&take(&mut second, b, &theirs)),
        "refresh-not-for-this-device"
    );
    assert_eq!(changed(&root, &unchanged), nothing);

    // Revoking the third signs a persona document without it, at once.
    let old_key = epoch_key(&mut first, a, &persona);
    let revoke = Operation::RevokeDevice {
        device_id: gone.clone(),
    };
    let Answer::Value { value } = answer(first.outcome(a, revoke)) else {
        panic!("a revocation")
    };
    assert_eq!(value["persona_document"], "signed");
    let (after_revoke, _, _) = held(&mut first, a, &persona);
    assert!(lists(&after_revoke, &first_tag) && lists(&after_revoke, &second_tag));
    assert!(!lists(&after_revoke, &third_tag));
    // The epoch rotated; the second machine still reads under the old one.
    let new_key = epoch_key(&mut first, a, &persona);
    assert_ne!(new_key, old_key);
    assert_eq!(epoch_key(&mut second, b, &persona), old_key);
    assert_eq!(code(&make(&mut first, a, &gone)), "device-revoked");

    // A changed refresh is refused with nothing written; its own is taken,
    // with the document it carried, and it then reads under the new epoch.
    let ours = refresh(make(&mut first, a, &stays));
    let mut altered = decode_remote_auth_refresh(&ours).unwrap();
    *altered.sealed.last_mut().unwrap() ^= 1;
    let altered = encode_remote_auth_refresh(&altered).unwrap();
    assert_eq!(
        code(&take(&mut second, b, &altered)),
        "refresh-not-for-this-device"
    );
    assert_eq!(
        code(&take(&mut second, b, &ours[..ours.len() - 1])),
        "refresh-invalid"
    );
    assert_eq!(changed(&root, &unchanged), nothing);
    let Answer::Refreshed {
        persona: named,
        rotation,
        stored,
        listed,
    } = answer(take(&mut second, b, &ours))
    else {
        panic!("an installed refresh")
    };
    assert_eq!((named.as_str(), rotation), (persona.as_str(), 1));
    assert_eq!((stored, listed), (true, Some(true)));
    assert_eq!(epoch_key(&mut second, b, &persona), new_key);
    assert_eq!(held(&mut second, b, &persona).0, after_revoke);

    // Taken again it is refused, and so is the one made before the rotation.
    let installed = files(&root);
    assert_eq!(code(&take(&mut second, b, &ours)), "refresh-not-newer");
    assert_eq!(code(&take(&mut second, b, &early)), "refresh-not-newer");
    assert_eq!(changed(&root, &installed), nothing);

    // The epoch rotated under both machines; their author keys did not.
    assert_eq!(knot_author(&root, persona_id), second_author);
    assert_eq!(knot_author(&wallet(&first_dir), persona_id), first_author);

    // Locked, neither end answers; and the first machine's next unlock
    // does not list the revoked machine again.
    answer(second.outcome(b, Operation::Lock {}));
    assert_eq!(code(&take(&mut second, b, &ours)), "locked");
    answer(first.outcome(a, Operation::Lock {}));
    assert_eq!(code(&make(&mut first, a, &stays)), "locked");
    first.unlock(a);
    assert_eq!(held(&mut first, a, &persona).0, after_revoke);
}
