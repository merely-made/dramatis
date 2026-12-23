use std::cell::RefCell;
use std::rc::Rc;

use chirograph::{
    AdvertisedAction, ContentHash, IntentInvocation, IntentResult, PortableCardV1,
    ProjectionSnapshot, ResourceRequest,
};
use dramatis::{
    roster::{Roster, RosterEntry},
    view::VaultLockView,
};
use dramatis_surface::intents::*;
use dramatis_surface::{Custody, DramatisSurface, Reply, Request, Snapshot};
use graphshell_endpoint::{IntentSink, PresentationSource, ProjectionSource};
use personae::ProfileId;
use sceno::InstanceId;

#[derive(Clone, Default)]
struct Fake {
    sent: Rc<RefCell<Vec<Request>>>,
    replies: Rc<RefCell<Vec<(Reply, bool)>>>,
}
impl Custody for Fake {
    fn send(&mut self, request: Request) {
        self.sent.borrow_mut().push(request);
    }
    fn drain(&mut self) -> Vec<(Reply, bool)> {
        std::mem::take(&mut *self.replies.borrow_mut())
    }
}

fn snapshot(locked: bool) -> Snapshot {
    let entry = |id: &str, name: &str, chosen| RosterEntry {
        id: ProfileId(id.into()),
        display_name: name.into(),
        slot_count: 0,
        chosen,
    };
    Snapshot {
        lock: if locked {
            VaultLockView::Locked
        } else {
            VaultLockView::Unlocked
        },
        profile_mismatch: None,
        roster: Roster {
            chosen: ProfileId("family".into()),
            description: String::new(),
            entries: vec![
                entry("family", "Family", true),
                entry("work", "Work", false),
            ],
        },
    }
}

struct Host {
    surface: DramatisSurface<Fake>,
    fake: Fake,
}
impl Host {
    fn new(snapshot: Option<Snapshot>, notice: &str) -> Self {
        let fake = Fake::default();
        fake.replies.borrow_mut().push((
            Reply {
                snapshot,
                notice: notice.into(),
            },
            true,
        ));
        Self {
            surface: DramatisSurface::new(fake.clone()),
            fake,
        }
    }
    fn read(&mut self) -> ProjectionSnapshot {
        let request = self.surface.request();
        self.surface.snapshot(request).unwrap()
    }
    fn cards(&mut self) -> Vec<(InstanceId, PortableCardV1, Vec<AdvertisedAction>)> {
        let snapshot = self.read();
        let mut out = Vec::new();
        for binding in &snapshot.presentation.bindings {
            let offer = &snapshot.presentation.offers[&binding.key][0];
            let bytes = self
                .surface
                .resource(ResourceRequest {
                    session: snapshot.session.clone(),
                    resource: offer.resource,
                })
                .unwrap()
                .bytes;
            assert_eq!(ContentHash::of(&bytes), offer.resource);
            out.push((
                binding.instance,
                serde_json::from_slice(&bytes).unwrap(),
                offer.semantics.actions.clone(),
            ));
        }
        out
    }
    fn find(&mut self, title: &str) -> (InstanceId, PortableCardV1, Vec<AdvertisedAction>) {
        self.cards()
            .into_iter()
            .find(|(_, card, _)| card.title == title)
            .unwrap_or_else(|| panic!("no card titled {title}"))
    }
    fn invoke(&mut self, title: &str, intent: &str, payload: Vec<u8>) -> IntentResult {
        let snapshot = self.read();
        let (target, _, _) = self.find(title);
        self.surface
            .invoke(IntentInvocation {
                session: snapshot.session,
                target,
                observed_epoch: snapshot.scene.epoch,
                observed_revision: snapshot.scene.revision,
                intent: intent.into(),
                payload,
            })
            .unwrap()
    }
    fn sent(&self) -> Vec<Request> {
        self.fake.sent.borrow().clone()
    }
}

fn intents(actions: &[AdvertisedAction]) -> Vec<&str> {
    actions.iter().map(|a| a.intent.0.as_str()).collect()
}
fn value<'a>(card: &'a PortableCardV1, label: &str) -> &'a str {
    &card.values.iter().find(|v| v.label == label).unwrap().value
}

#[test]
fn an_absent_djinn_serves_only_a_status_card_with_reconnect() {
    let mut host = Host::new(None, "Djinn is unavailable. Identity is pending.");
    let cards = host.cards();
    assert_eq!(cards.len(), 1);
    let (_, status, actions) = &cards[0];
    assert!(status.badges.contains(&"status".to_string()));
    assert!(value(status, "Connection").contains("Identity pending"));
    assert_eq!(
        value(status, "Notice"),
        "Djinn is unavailable. Identity is pending."
    );
    assert_eq!(intents(actions), [RECONNECT_INTENT]);
}

#[test]
fn the_unlocked_surface_serves_the_roster_and_every_action() {
    let mut host = Host::new(Some(snapshot(false)), "");
    let cards = host.cards();
    let titles: Vec<_> = cards.iter().map(|(_, c, _)| c.title.as_str()).collect();
    assert_eq!(titles, ["Status", "Vault", "Authentication", "Family", "Work"]);
    let (_, vault, vault_actions) = host.find("Vault");
    assert_eq!(value(&vault, "State"), "Unlocked");
    assert_eq!(
        intents(&vault_actions),
        [CREATE_WITH_WORDS_INTENT, RESTORE_FROM_WORDS_INTENT, LOCK_INTENT]
    );
    let (_, _, auth) = host.find("Authentication");
    assert_eq!(intents(&auth), [CHANGE_PASSPHRASE_INTENT]);
    let (_, family, family_actions) = host.find("Family");
    assert!(family.badges.contains(&"in use".to_string()));
    assert!(family_actions.is_empty());
    let (_, work, work_actions) = host.find("Work");
    assert_eq!(intents(&work_actions), [CHOOSE_PERSONA_INTENT]);
    assert_eq!(value(&work, "Choice"), "Available to choose.");
}

#[test]
fn a_locked_vault_offers_only_unlock_and_reconnect_and_no_persona_actions() {
    let mut host = Host::new(Some(snapshot(true)), "");
    let cards = host.cards();
    assert_eq!(cards.len(), 5);
    let (_, vault, vault_actions) = host.find("Vault");
    assert_eq!(value(&vault, "State"), "Locked");
    assert_eq!(intents(&vault_actions), [UNLOCK_INTENT]);
    assert!(host.find("Authentication").2.is_empty());
    let (_, work, work_actions) = host.find("Work");
    assert!(work_actions.is_empty());
    assert_eq!(
        value(&work, "Choice"),
        "Unlock the vault to choose a persona."
    );
    assert_eq!(
        host.invoke("Work", CHOOSE_PERSONA_INTENT, vec![]),
        IntentResult::Rejected {
            reason: "intent was not advertised for the selected card".into()
        }
    );
    assert!(host.sent().is_empty());
}

#[test]
fn choosing_queues_exactly_one_request_and_busy_blocks_the_next() {
    let mut host = Host::new(Some(snapshot(false)), "");
    assert_eq!(
        host.invoke("Work", CHOOSE_PERSONA_INTENT, vec![]),
        IntentResult::Accepted
    );
    assert!(matches!(&host.sent()[..], [Request::Select(p)] if p.0 == "work"));
    let (_, status, _) = host.find("Status");
    assert!(status.badges.contains(&"busy".to_string()));
    assert_eq!(value(&status, "Request"), "Waiting for Djinn.");
    assert_eq!(
        host.invoke("Vault", LOCK_INTENT, vec![]),
        IntentResult::Rejected {
            reason: "another request is waiting for Djinn".into()
        }
    );
    assert_eq!(host.sent().len(), 1);
    host.fake.replies.borrow_mut().push((
        Reply {
            snapshot: Some(snapshot(false)),
            notice: "Choice noted.".into(),
        },
        true,
    ));
    let status = host.find("Status");
    assert_eq!(value(&status.1, "Notice"), "Choice noted.");
    assert_eq!(intents(&status.2), [RECONNECT_INTENT]);
    assert_eq!(
        host.invoke("Work", CHOOSE_PERSONA_INTENT, vec![]),
        IntentResult::Accepted
    );
    assert!(matches!(host.sent().last(), Some(Request::Select(p)) if p.0 == "work"));
}

#[test]
fn vault_lock_unlock_and_passphrase_change_are_public_requests() {
    let mut host = Host::new(Some(snapshot(false)), "");
    assert_eq!(
        host.invoke("Authentication", CHANGE_PASSPHRASE_INTENT, vec![]),
        IntentResult::Accepted
    );
    assert!(matches!(
        host.sent().last(),
        Some(Request::ChangePassphrase)
    ));
    host.fake.replies.borrow_mut().push((
        Reply {
            snapshot: Some(snapshot(false)),
            notice: String::new(),
        },
        true,
    ));
    assert_eq!(
        host.invoke("Vault", LOCK_INTENT, vec![]),
        IntentResult::Accepted
    );
    assert!(matches!(host.sent().last(), Some(Request::Lock)));
    host.fake.replies.borrow_mut().push((
        Reply {
            snapshot: Some(snapshot(true)),
            notice: String::new(),
        },
        true,
    ));
    assert_eq!(
        host.invoke("Vault", UNLOCK_INTENT, vec![]),
        IntentResult::Accepted
    );
    assert!(matches!(host.sent().last(), Some(Request::Unlock)));
}

#[test]
fn an_intent_against_an_old_snapshot_is_stale_and_queues_nothing() {
    let mut host = Host::new(Some(snapshot(false)), "");
    let old = host.read();
    let (target, _, _) = host.find("Work");
    host.fake.replies.borrow_mut().push((
        Reply {
            snapshot: Some(snapshot(true)),
            notice: String::new(),
        },
        false,
    ));
    let result = host
        .surface
        .invoke(IntentInvocation {
            session: old.session.clone(),
            target,
            observed_epoch: old.scene.epoch,
            observed_revision: old.scene.revision,
            intent: CHOOSE_PERSONA_INTENT.into(),
            payload: vec![],
        })
        .unwrap();
    assert!(matches!(result, IntentResult::Stale { .. }));
    assert!(host.sent().is_empty());
}

#[test]
fn the_status_card_keeps_its_place_whatever_the_notice_says() {
    let mut host = Host::new(Some(snapshot(false)), "");
    let before = host.cards();
    assert_eq!(before[0].1.title, "Status");
    host.fake.replies.borrow_mut().push((
        Reply {
            snapshot: Some(snapshot(false)),
            notice: "Passphrase changed.".into(),
        },
        true,
    ));
    let after = host.cards();
    assert_eq!(after[0].1.title, "Status");
    assert_eq!(after.len(), before.len());
    assert_eq!(value(&after[0].1, "Notice"), "Passphrase changed.");
}

#[test]
fn a_session_other_than_the_surfaces_is_refused() {
    let mut host = Host::new(None, "");
    let mut request = host.surface.request();
    request.session.0 = "native:other".into();
    assert!(host.surface.snapshot(request).is_err());
}

#[test]
fn a_profile_mismatch_names_both_personae_and_the_switch() {
    let mut mismatched = snapshot(false);
    mismatched.profile_mismatch = Some(dramatis::view::ProfileMismatch {
        held: "family".into(),
        wanted: "work".into(),
    });
    let mut host = Host::new(Some(mismatched), "");
    let (_, vault, _) = host.find("Vault");
    let profile = value(&vault, "Profile");
    assert!(profile.contains("Family") && profile.contains("Work"), "{profile}");
    assert!(value(&vault, "Switch").contains("Choose Work"));
    let (_, _, work_actions) = host.find("Work");
    assert_eq!(intents(&work_actions), [CHOOSE_PERSONA_INTENT]);
    let mut host = Host::new(Some(snapshot(false)), "");
    let (_, vault, _) = host.find("Vault");
    assert_eq!(vault.values.len(), 2);
}

#[test]
fn the_words_are_djinns_business_and_the_surface_only_asks() {
    for (intent, created) in [(CREATE_WITH_WORDS_INTENT, true), (RESTORE_FROM_WORDS_INTENT, false)] {
        let mut host = Host::new(Some(snapshot(false)), "");
        assert!(matches!(
            host.invoke("Vault", intent, b"legal winner".to_vec()),
            IntentResult::Rejected { .. }
        ));
        assert!(host.sent().is_empty());
        assert_eq!(host.invoke("Vault", intent, vec![]), IntentResult::Accepted);
        match &host.sent()[..] {
            [Request::CreateWithWords] => assert!(created),
            [Request::RestoreFromWords] => assert!(!created),
            other => panic!("{other:?}"),
        }
    }
}
