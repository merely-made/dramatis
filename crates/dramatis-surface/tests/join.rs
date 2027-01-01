//! Two surfaces join through a stand-in for custody and a loopback carrier.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use castellan_client::custody::{PairingCall, PairingMade};
use chirograph::{
    AdvertisedAction, IntentInvocation, IntentResult, PortableCardV1, ResourceRequest,
};
use dramatis::{
    roster::{Roster, RosterEntry},
    view::VaultLockView,
};
use dramatis_surface::intents::*;
use dramatis_surface::{
    Ask, Carrier, Custody, DramatisSurface, Effect, Event, Flow, Nearby, Pairing, Part, Reply,
    Request, Snapshot, Terms,
};
use graphshell_endpoint::{IntentSink, PresentationSource, ProjectionSource};
use personae::ProfileId;
use sceno::InstanceId;

const NAMES: [&str; 2] = ["O-PC", "T-PC"];
const NOW: u64 = 1_000;
const TICKET_TEXT: &str = "djinn-join-abc";

struct Roster1(Option<Snapshot>);
impl Custody for Roster1 {
    fn send(&mut self, _: Request) {}
    fn drain(&mut self) -> Vec<(Reply, bool)> {
        let snapshot = self.0.take();
        snapshot
            .map(|snapshot| {
                let reply = Reply {
                    snapshot: Some(snapshot),
                    notice: String::new(),
                };
                vec![(reply, true)]
            })
            .unwrap_or_default()
    }
}

fn snapshot(locked: bool) -> Snapshot {
    Snapshot {
        lock: match locked {
            true => VaultLockView::Locked,
            false => VaultLockView::Unlocked,
        },
        profile_mismatch: None,
        roster: Roster {
            chosen: ProfileId("family".into()),
            description: String::new(),
            entries: vec![RosterEntry {
                id: ProfileId("family".into()),
                display_name: "Family".into(),
                slot_count: 0,
                chosen: true,
            }],
        },
    }
}

/// Answers as custody does, without the keys: one code per machine, so a test can make
/// the two differ.
#[derive(Default)]
struct SimState {
    main: bool,
    code: String,
    refuse_confirm: bool,
    calls: Vec<PairingCall>,
    out: Vec<Result<PairingMade, String>>,
}

#[derive(Clone)]
struct Sim(Rc<RefCell<SimState>>);

impl Sim {
    fn new(main: bool, code: &str) -> Self {
        Self(Rc::new(RefCell::new(SimState {
            main,
            code: code.into(),
            ..SimState::default()
        })))
    }
    fn calls(&self) -> Vec<PairingCall> {
        self.0.borrow().calls.clone()
    }
    fn asked(&self, wanted: fn(&PairingCall) -> bool) -> bool {
        self.0.borrow().calls.iter().any(wanted)
    }
}

fn made(message: Option<&[u8]>, code: Option<&str>) -> Result<PairingMade, String> {
    Ok(PairingMade {
        message: message.map(<[u8]>::to_vec),
        code: code.map(str::to_string),
    })
}

impl Pairing for Sim {
    fn step(&mut self, call: PairingCall) {
        let mut sim = self.0.borrow_mut();
        let code = sim.code.clone();
        let answer = match &call {
            PairingCall::Open { .. } if !sim.main => Err("refused: no-master".into()),
            PairingCall::Open { .. } => made(Some(b"ticket"), None),
            PairingCall::Answer { .. } => made(Some(b"answer"), None),
            PairingCall::Accept { .. } => made(Some(b"reveal"), Some(&code)),
            PairingCall::Reveal { .. } => made(None, Some(&code)),
            PairingCall::Confirm { .. } if sim.refuse_confirm => {
                Err("refused: the person said no".into())
            },
            PairingCall::Confirm { .. } if sim.main => made(Some(b"bundle"), None),
            PairingCall::Confirm { .. } | PairingCall::Install { .. } | PairingCall::Cancel => {
                made(None, None)
            },
        };
        sim.calls.push(call);
        sim.out.push(answer);
    }
    fn drain(&mut self) -> Vec<Result<PairingMade, String>> {
        std::mem::take(&mut self.0.borrow_mut().out)
    }
}

#[derive(Default)]
struct Net {
    offering: Option<usize>,
    events: [Vec<Event>; 2],
    asks: [Vec<Ask>; 2],
}

struct End {
    net: Rc<RefCell<Net>>,
    me: usize,
}

impl Carrier for End {
    fn ask(&mut self, ask: Ask) {
        let mut net = self.net.borrow_mut();
        let (me, other) = (self.me, 1 - self.me);
        net.asks[me].push(ask.clone());
        match ask {
            Ask::Look => {
                let seen = match net.offering == Some(other) {
                    true => vec![Nearby {
                        id: "peer".into(),
                        name: NAMES[other].into(),
                    }],
                    false => Vec::new(),
                };
                net.events[me].push(Event::Nearby(seen));
            },
            Ask::Offer => {
                net.offering = Some(me);
                net.events[me].push(Event::Offered {
                    ticket: TICKET_TEXT.into(),
                });
            },
            Ask::Reach(_) | Ask::ReachByTicket if net.offering == Some(other) => {
                net.events[me].push(Event::Linked {
                    name: NAMES[other].into(),
                });
                net.events[other].push(Event::Linked {
                    name: NAMES[me].into(),
                });
            },
            Ask::Reach(_) | Ask::ReachByTicket => {
                net.events[me].push(Event::Closed("nobody answered".into()));
            },
            Ask::Pass(part, bytes) => net.events[other].push(Event::Part(part, bytes)),
            Ask::Joined => {
                net.events[0].push(Event::Finished);
                net.events[1].push(Event::Finished);
            },
            Ask::Close => {
                net.offering = None;
                net.events[other].push(Event::Closed("the other machine stopped".into()));
            },
        }
    }
    fn drain(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.net.borrow_mut().events[self.me])
    }
}

struct Machine {
    surface: DramatisSurface<Roster1>,
    custody: Sim,
}

type Card = (InstanceId, PortableCardV1, Vec<AdvertisedAction>);

impl Machine {
    fn new(net: &Rc<RefCell<Net>>, me: usize, main: bool, code: &str, locked: bool) -> Self {
        let custody = Sim::new(main, code);
        let end = End {
            net: net.clone(),
            me,
        };
        let surface = DramatisSurface::new(Roster1(Some(snapshot(locked))))
            .with_join(Box::new(custody.clone()), Box::new(end), Terms::default())
            .with_clock(|| NOW);
        Self { surface, custody }
    }
    fn cards(&mut self) -> Vec<Card> {
        let request = self.surface.request();
        let snapshot = self.surface.snapshot(request).unwrap();
        let mut out = Vec::new();
        for binding in &snapshot.presentation.bindings {
            let offer = &snapshot.presentation.offers[&binding.key][0];
            let request = ResourceRequest {
                session: snapshot.session.clone(),
                resource: offer.resource,
            };
            let bytes = self.surface.resource(request).unwrap().bytes;
            let card = serde_json::from_slice(&bytes).unwrap();
            out.push((binding.instance, card, offer.semantics.actions.clone()));
        }
        out
    }
    fn card(&mut self, title: &str) -> Option<Card> {
        self.cards().into_iter().find(|(_, card, _)| card.title == title)
    }
    fn value(&mut self, title: &str, label: &str) -> Option<String> {
        let (_, card, _) = self.card(title)?;
        let held = card.values.iter().find(|value| value.label == label)?;
        Some(held.value.clone())
    }
    fn intents(&mut self, title: &str) -> Vec<String> {
        let (_, _, actions) = self.card(title).expect("the card");
        actions.iter().map(|action| action.intent.0.clone()).collect()
    }
    fn invoke(&mut self, title: &str, intent: &str, payload: Vec<u8>) -> IntentResult {
        let request = self.surface.request();
        let snapshot = self.surface.snapshot(request).unwrap();
        let (target, _, _) = self.card(title).expect("the card");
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
    fn press(&mut self, title: &str, intent: &str) {
        assert_eq!(self.invoke(title, intent, Vec::new()), IntentResult::Accepted);
    }
}

fn pair(codes: [&str; 2]) -> (Machine, Machine, Rc<RefCell<Net>>) {
    let net = Rc::new(RefCell::new(Net::default()));
    let main = Machine::new(&net, 0, true, codes[0], false);
    let joining = Machine::new(&net, 1, false, codes[1], false);
    (main, joining, net)
}

fn settle(a: &mut Machine, b: &mut Machine) {
    for _ in 0..8 {
        a.cards();
        b.cards();
    }
}

/// Both machines are brought to the point where each shows its code.
fn to_the_code(codes: [&str; 2], nearby: bool) -> (Machine, Machine, Rc<RefCell<Net>>) {
    let (mut main, mut joining, net) = pair(codes);
    main.press("Machines", ADD_MACHINE_INTENT);
    settle(&mut main, &mut joining);
    assert_eq!(main.value("Joining", "Ticket").as_deref(), Some(TICKET_TEXT));
    if nearby {
        joining.press("Machines", LOOK_NEARBY_INTENT);
        settle(&mut main, &mut joining);
        assert_eq!(joining.value("Machines", "Nearby").as_deref(), Some("O-PC"));
        let (_, _, actions) = joining.card("Machines").unwrap();
        let join = actions
            .iter()
            .find(|action| action.intent.0 == JOIN_NEARBY_INTENT)
            .expect("a nearby machine can be joined");
        let chosen = BTreeMap::from([("machine".to_string(), "peer".to_string())]);
        let form = join.input_form.as_ref().unwrap();
        let payload = form.compose_payload(JOIN_NEARBY_SCHEMA, &chosen).unwrap();
        let joined = joining.invoke("Machines", JOIN_NEARBY_INTENT, payload);
        assert_eq!(joined, IntentResult::Accepted);
    } else {
        joining.press("Machines", JOIN_TICKET_INTENT);
    }
    settle(&mut main, &mut joining);
    (main, joining, net)
}

fn installed(call: &PairingCall) -> bool {
    matches!(call, PairingCall::Install { .. })
}

fn confirmed(call: &PairingCall) -> bool {
    matches!(call, PairingCall::Confirm { .. })
}

#[test]
fn a_nearby_join_runs_custodys_steps_in_order_on_both_machines() {
    let (mut main, mut joining, _net) = to_the_code(["1234 5678 9012"; 2], true);
    assert_eq!(main.value("Joining", "Code").as_deref(), Some("1234 5678 9012"));
    assert_eq!(joining.value("Joining", "Code").as_deref(), Some("1234 5678 9012"));
    assert_eq!(main.value("Joining", "Ticket"), None);
    assert_eq!(main.intents("Joining"), [CODES_MATCH_INTENT, CANCEL_JOIN_INTENT]);
    assert!(main.intents("Machines").is_empty(), "no second join while one runs");

    joining.press("Joining", CODES_MATCH_INTENT);
    main.press("Joining", CODES_MATCH_INTENT);
    settle(&mut main, &mut joining);

    assert_eq!(
        main.value("Joining", "Step").as_deref(),
        Some("T-PC joined this persona.")
    );
    assert_eq!(
        joining.value("Joining", "Step").as_deref(),
        Some("This machine joined the persona through O-PC.")
    );
    let asked = main.custody.calls();
    assert!(matches!(
        &asked[0],
        PairingCall::Open { pair_by_ms, expires_at_ms, scopes, attenuations }
            if *pair_by_ms == NOW + 600_000
                && *expires_at_ms == 4_102_444_800_000
                && scopes == &["identity.act", "private.read"]
                && attenuations.is_empty()
    ));
    assert!(matches!(&asked[1], PairingCall::Accept { response } if response == b"answer"));
    assert!(matches!(&asked[2], PairingCall::Confirm { code } if code == "1234 5678 9012"));
    assert_eq!(asked.len(), 3);
    let asked = joining.custody.calls();
    assert!(matches!(
        &asked[0],
        PairingCall::Answer { ticket, device_label: None, exposed: false } if ticket == b"ticket"
    ));
    assert!(matches!(&asked[1], PairingCall::Reveal { reveal } if reveal == b"reveal"));
    assert!(matches!(&asked[2], PairingCall::Confirm { .. }));
    assert!(matches!(
        &asked[3],
        PairingCall::Install { bundle, profile, display_name }
            if bundle == b"bundle" && profile.0 == "persona-3e8" && display_name == "Family"
    ));
    assert_eq!(asked.len(), 4);

    joining.press("Joining", CANCEL_JOIN_INTENT);
    assert!(joining.card("Joining").is_none(), "Close clears the card");
    assert!(joining.intents("Machines").contains(&JOIN_TICKET_INTENT.to_string()));
}

#[test]
fn a_ticket_join_installs_when_the_main_machine_confirms_first() {
    let (mut main, mut joining, net) = to_the_code(["0000 1111 2222"; 2], false);
    assert!(net.borrow().asks[1].contains(&Ask::ReachByTicket));
    main.press("Joining", CODES_MATCH_INTENT);
    settle(&mut main, &mut joining);
    assert!(!joining.custody.asked(installed), "the bundle waits for this machine's yes");
    assert_eq!(joining.value("Joining", "Code").as_deref(), Some("0000 1111 2222"));
    joining.press("Joining", CODES_MATCH_INTENT);
    settle(&mut main, &mut joining);
    assert!(joining.custody.asked(installed));
    assert!(net.borrow().asks[1].contains(&Ask::Joined));
    assert_eq!(
        main.value("Joining", "Step").as_deref(),
        Some("T-PC joined this persona.")
    );
}

#[test]
fn codes_that_differ_join_nothing_when_either_side_says_so() {
    let (mut main, mut joining, net) = to_the_code(["1111 1111 1111", "2222 2222 2222"], true);
    assert_ne!(main.value("Joining", "Code"), joining.value("Joining", "Code"));
    joining.press("Joining", CANCEL_JOIN_INTENT);
    settle(&mut main, &mut joining);
    assert!(joining.card("Joining").is_none());
    let said = main.value("Joining", "Step").unwrap();
    assert!(said.starts_with("The link to the other machine closed"), "{said}");
    assert_eq!(main.intents("Joining"), [CANCEL_JOIN_INTENT]);
    for machine in [&main, &joining] {
        assert!(!machine.custody.asked(confirmed));
        assert!(!machine.custody.asked(installed));
        assert!(machine.custody.asked(|call| matches!(call, PairingCall::Cancel)));
    }
    assert!(net.borrow().asks[1].contains(&Ask::Close));
}

#[test]
fn a_no_at_djinns_prompt_ends_the_join_on_both_machines() {
    let (mut main, mut joining, _net) = to_the_code(["3333 3333 3333"; 2], true);
    joining.custody.0.borrow_mut().refuse_confirm = true;
    joining.press("Joining", CODES_MATCH_INTENT);
    settle(&mut main, &mut joining);
    let said = joining.value("Joining", "Step").unwrap();
    assert!(said.contains("the person said no"), "{said}");
    assert!(main.value("Joining", "Step").unwrap().starts_with("The link"));
    assert!(!main.custody.asked(confirmed));
}

#[test]
fn a_joined_machine_cannot_add_another_and_is_told_why() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut joined = Machine::new(&net, 0, false, "", false);
    joined.press("Machines", ADD_MACHINE_INTENT);
    joined.cards();
    assert_eq!(
        joined.value("Joining", "Step").as_deref(),
        Some("Only the machine that holds the persona's main key can add a machine.")
    );
    assert!(!net.borrow().asks[0].contains(&Ask::Offer));
}

#[test]
fn a_locked_vault_offers_no_join_and_a_plain_host_no_machines_card() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut locked = Machine::new(&net, 0, true, "", true);
    assert!(locked.intents("Machines").is_empty());
    let mut plain = DramatisSurface::new(Roster1(Some(snapshot(false))));
    let request = plain.request();
    let shown = plain.snapshot(request).unwrap();
    let labels = shown.presentation.offers.values();
    assert!(labels.flatten().all(|offer| offer.semantics.label != "Machines"));
}

#[test]
fn a_machine_nobody_offers_is_not_reached() {
    let (mut main, mut joining, _net) = pair([""; 2]);
    joining.press("Machines", LOOK_NEARBY_INTENT);
    settle(&mut main, &mut joining);
    assert_eq!(
        joining.value("Machines", "Nearby").as_deref(),
        Some("None seen offering a join.")
    );
    assert!(!joining.intents("Machines").contains(&JOIN_NEARBY_INTENT.to_string()));
    joining.press("Machines", JOIN_TICKET_INTENT);
    settle(&mut main, &mut joining);
    let said = joining.value("Joining", "Step").unwrap();
    assert!(said.contains("nobody answered"), "{said}");
}

fn steps(flow: &mut Flow) -> Vec<PairingCall> {
    let effects = flow.take().into_iter();
    effects
        .filter_map(|effect| match effect {
            Effect::Step(call) => Some(call),
            Effect::Ask(_) => None,
        })
        .collect()
}

/// A main machine's flow, at the point where it has asked custody to confirm.
fn confirming() -> Flow {
    let mut flow = Flow::default();
    flow.add_machine(NOW, "Family").unwrap();
    flow.made(made(Some(b"ticket"), None), NOW);
    flow.carried(Event::Linked { name: "T-PC".into() }, NOW);
    flow.carried(Event::Part(Part::Answer, b"answer".to_vec()), NOW);
    flow.made(made(Some(b"reveal"), Some("1 2 3")), NOW);
    flow.codes_match().unwrap();
    flow.take();
    flow
}

#[test]
fn a_bundle_made_after_the_link_closed_is_reported_and_not_lost_silently() {
    let mut flow = confirming();
    flow.carried(Event::Closed("gone".into()), NOW);
    assert_eq!(steps(&mut flow), [PairingCall::Cancel]);
    flow.made(made(Some(b"bundle"), None), NOW);
    assert!(flow.failed());
    assert!(flow.headline().contains("Remove it, then join again"), "{}", flow.headline());
    flow.made(made(None, None), NOW);
    assert!(flow.failed(), "the cancel's own answer changes nothing");
}

#[test]
fn a_link_lost_after_the_keys_were_passed_still_counts_as_joined() {
    let mut flow = confirming();
    flow.made(made(Some(b"bundle"), None), NOW);
    flow.carried(Event::Closed("gone".into()), NOW);
    assert!(!flow.failed());
    assert!(!flow.busy());
    assert!(flow.headline().starts_with("The machine was added."), "{}", flow.headline());
    assert!(steps(&mut flow).is_empty(), "a finished join is not cancelled in custody");
}

#[test]
fn only_one_join_runs_and_messages_out_of_turn_are_dropped() {
    let mut flow = Flow::default();
    assert!(flow.codes_match().is_err());
    flow.add_machine(NOW, "Family").unwrap();
    assert!(flow.add_machine(NOW, "Family").is_err());
    assert!(flow.join_by_ticket().is_err());
    flow.take();
    for part in [Part::Ticket, Part::Reveal, Part::Bundle, Part::Answer] {
        flow.carried(Event::Part(part, b"early".to_vec()), NOW);
    }
    assert!(steps(&mut flow).is_empty(), "nothing is passed to custody before its turn");
    assert!(flow.join_nearby("peer").is_err(), "an unseen machine cannot be chosen");
}

#[test]
fn a_persona_name_the_link_mangled_falls_back_to_a_plain_one() {
    let mut flow = Flow::new(Terms {
        machine_name: Some("T-PC".into()),
        ..Terms::default()
    });
    flow.join_by_ticket().unwrap();
    flow.carried(Event::Linked { name: "O-PC".into() }, NOW);
    flow.carried(Event::Part(Part::Ticket, b"ticket".to_vec()), NOW);
    assert!(matches!(
        steps(&mut flow).as_slice(),
        [PairingCall::Answer { device_label: Some(name), .. }] if name == "T-PC"
    ));
    flow.carried(Event::Part(Part::Name, b"Fam\x07ily".to_vec()), NOW);
    flow.made(made(Some(b"answer"), None), NOW);
    flow.carried(Event::Part(Part::Reveal, b"reveal".to_vec()), NOW);
    flow.made(made(None, Some("1 2 3")), NOW);
    flow.codes_match().unwrap();
    flow.made(made(None, None), NOW);
    flow.carried(Event::Part(Part::Bundle, b"bundle".to_vec()), NOW);
    let asked = steps(&mut flow);
    assert!(matches!(
        asked.last(),
        Some(PairingCall::Install { display_name, .. }) if display_name == "Joined persona"
    ));
}
