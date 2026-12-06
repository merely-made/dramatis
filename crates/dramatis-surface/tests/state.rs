// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use dramatis::{
    roster::{Roster, RosterEntry},
    view::VaultLockView,
};
use dramatis_surface::{Reply, Request, Snapshot, State};
use personae::ProfileId;
#[test]
fn a_failed_refresh_clears_the_previous_live_surface() {
    let mut s = State::default();
    s.snapshot = Some(Snapshot {
        lock: VaultLockView::Unlocked,
        profile_mismatch: None,
        roster: Roster {
            entries: vec![],
            chosen: ProfileId("family".into()),
            description: String::new(),
        },
    });
    s.queue(Request::Refresh);
    s.adopt(Reply {
        snapshot: None,
        notice: "Djinn absent".into(),
    });
    assert!(s.snapshot.is_none());
    assert!(!s.busy);
    assert_eq!(s.notice, "Djinn absent");
}
#[test]
fn one_outstanding_request_cannot_be_overwritten_by_another_click() {
    let mut s = State::default();
    s.queue(Request::Select(ProfileId("family".into())));
    s.queue(Request::Select(ProfileId("work".into())));
    assert!(matches!(s.request,Some(Request::Select(ProfileId(ref p))) if p=="family"));
}
#[test]
fn the_choice_comes_from_djinn_and_is_not_remembered_in_app_storage() {
    let mut s = State::default();
    s.adopt(Reply {
        snapshot: Some(Snapshot {
            lock: VaultLockView::Locked,
            profile_mismatch: None,
            roster: Roster {
                entries: vec![RosterEntry {
                    id: ProfileId("family".into()),
                    display_name: "Family".into(),
                    slot_count: 0,
                    chosen: true,
                }],
                chosen: ProfileId("family".into()),
                description: String::new(),
            },
        }),
        notice: String::new(),
    });
    assert_eq!(s.selected_profile(), Some(ProfileId("family".into())));
}
#[tokio::test]
async fn an_absent_custodian_leaves_the_app_pending() {
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\dramatis-absent-{}", std::process::id());
    #[cfg(not(windows))]
    let endpoint = format!("/tmp/dramatis-absent-{}.sock", std::process::id());
    let reply = dramatis_surface::execute_at(&endpoint, Request::Refresh).await;
    assert!(reply.snapshot.is_none());
    assert!(reply.notice.contains("pending"));
}

#[test]
fn an_acknowledged_action_survives_background_refresh_but_not_loss_of_the_resident() {
    let mut state = State::default();
    let snapshot = Snapshot {
        lock: VaultLockView::Unlocked,
        profile_mismatch: None,
        roster: Roster {
            entries: vec![],
            chosen: ProfileId("family".into()),
            description: String::new(),
        },
    };
    state.adopt(Reply {
        snapshot: Some(snapshot.clone()),
        notice: "Passphrase changed.".into(),
    });
    state.adopt_refresh(Reply {
        snapshot: Some(snapshot),
        notice: String::new(),
    });
    assert_eq!(state.notice, "Passphrase changed.");
    state.adopt_refresh(Reply {
        snapshot: None,
        notice: "Djinn unavailable".into(),
    });
    assert!(state.snapshot.is_none());
    assert_eq!(state.notice, "Djinn unavailable");
}
