//! A join's steps on either machine: custody's answers and carried messages in, the next
//! custody step or message out (machine joining J5). It holds no key and checks nothing
//! itself; custody does both.

use std::collections::VecDeque;

use castellan_client::custody::{PairingCall, PairingMade};
use personae::ProfileId;

use crate::carrier::{Ask, Event, Nearby, Part};

pub const SCOPE_ACT: &str = "identity.act";
pub const SCOPE_READ: &str = "private.read";
const NAME_BYTES: usize = 128;
const FALLBACK_NAME: &str = "Joined persona";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    /// How long an offer waits for the other machine.
    pub open_for_ms: u64,
    /// The end date custody writes into the joining machine's grant (D53).
    pub grant_ends_ms: u64,
    pub scopes: Vec<String>,
    /// This machine's name, given to custody when it answers an offer. With none, custody
    /// uses the machine identity it already holds.
    pub machine_name: Option<String>,
}

impl Default for Terms {
    fn default() -> Self {
        Self {
            open_for_ms: 10 * 60 * 1000,
            grant_ends_ms: 4_102_444_800_000,
            scopes: vec![SCOPE_ACT.into(), SCOPE_READ.into()],
            machine_name: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Step(PairingCall),
    Ask(Ask),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    Idle,
    Opening,
    Offering { ticket: Vec<u8> },
    Accepting,
    Reaching,
    Answering,
    Awaiting,
    Revealing,
    Comparing { code: String },
    Confirming,
    Confirmed,
    Installing,
    Finishing,
    Done(String),
    Failed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Open,
    Answer,
    Accept,
    Reveal,
    Confirm,
    Install,
    Cancel,
}

pub struct Flow {
    terms: Terms,
    stage: Stage,
    /// Whether this machine made the offer.
    issuing: bool,
    text: Option<String>,
    peer: Option<String>,
    name: Option<String>,
    held: Option<Vec<u8>>,
    nearby: Vec<Nearby>,
    sent: VecDeque<Sent>,
    out: Vec<Effect>,
}

impl Default for Flow {
    fn default() -> Self {
        Self::new(Terms::default())
    }
}

impl Flow {
    pub fn new(terms: Terms) -> Self {
        Self {
            terms,
            stage: Stage::Idle,
            issuing: false,
            text: None,
            peer: None,
            name: None,
            held: None,
            nearby: Vec::new(),
            sent: VecDeque::new(),
            out: Vec::new(),
        }
    }

    pub fn take(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.out)
    }

    /// A join is under way and not yet over.
    pub fn busy(&self) -> bool {
        !matches!(self.stage, Stage::Idle | Stage::Done(_) | Stage::Failed(_))
    }

    pub fn nearby(&self) -> &[Nearby] {
        &self.nearby
    }

    pub fn ticket(&self) -> Option<&str> {
        match self.stage {
            Stage::Offering { .. } if self.peer.is_none() => self.text.as_deref(),
            _ => None,
        }
    }

    pub fn code(&self) -> Option<&str> {
        match &self.stage {
            Stage::Comparing { code } => Some(code),
            _ => None,
        }
    }

    pub fn failed(&self) -> bool {
        matches!(self.stage, Stage::Failed(_))
    }

    pub fn headline(&self) -> String {
        let peer = self.peer.as_deref().unwrap_or("the other machine");
        match &self.stage {
            Stage::Idle => String::new(),
            Stage::Opening => "Asking Djinn to open a join.".into(),
            Stage::Offering { .. } if self.peer.is_none() => {
                "Waiting for the other machine. There, choose this machine from the nearby \
                 list, or paste the ticket."
                    .into()
            },
            Stage::Offering { .. } => format!("{peer} is answering."),
            Stage::Accepting => format!("Checking the answer from {peer}."),
            Stage::Reaching => "Reaching the other machine.".into(),
            Stage::Answering => "Answering the offer.".into(),
            Stage::Awaiting => format!("Waiting for {peer}."),
            Stage::Revealing => format!("Checking the reply from {peer}."),
            Stage::Comparing { .. } => {
                format!("Compare this code with the one on {peer}. Go on only if they are the same.")
            },
            Stage::Confirming => "Djinn is asking you to confirm the code.".into(),
            Stage::Confirmed => format!("Waiting for {peer} to confirm."),
            Stage::Installing => "Installing the persona on this machine.".into(),
            Stage::Finishing => "Connecting the two machines.".into(),
            Stage::Done(said) | Stage::Failed(said) => said.clone(),
        }
    }

    pub fn look(&mut self) {
        self.ask(Ask::Look);
    }

    /// Opens a join for the persona in use.
    ///
    /// # Errors
    /// When a join is already under way.
    pub fn add_machine(&mut self, now_ms: u64, persona_name: &str) -> Result<(), &'static str> {
        self.begin(true)?;
        self.name = Some(persona_name.to_string());
        self.stage = Stage::Opening;
        self.step(
            Sent::Open,
            PairingCall::Open {
                pair_by_ms: now_ms.saturating_add(self.terms.open_for_ms),
                expires_at_ms: self.terms.grant_ends_ms,
                scopes: self.terms.scopes.clone(),
                attenuations: Vec::new(),
            },
        );
        Ok(())
    }

    /// # Errors
    /// When a join is already under way, or the machine is no longer in the nearby list.
    pub fn join_nearby(&mut self, id: &str) -> Result<(), &'static str> {
        if !self.nearby.iter().any(|seen| seen.id == id) {
            return Err("that machine is no longer nearby");
        }
        self.begin(false)?;
        self.stage = Stage::Reaching;
        self.ask(Ask::Reach(id.to_string()));
        Ok(())
    }

    /// # Errors
    /// When a join is already under way.
    pub fn join_by_ticket(&mut self) -> Result<(), &'static str> {
        self.begin(false)?;
        self.stage = Stage::Reaching;
        self.ask(Ask::ReachByTicket);
        Ok(())
    }

    /// The person says both machines show the same code.
    ///
    /// # Errors
    /// When no code is showing.
    pub fn codes_match(&mut self) -> Result<(), &'static str> {
        let Stage::Comparing { code } = &self.stage else {
            return Err("there is no code to confirm");
        };
        let code = code.clone();
        self.stage = Stage::Confirming;
        self.step(Sent::Confirm, PairingCall::Confirm { code });
        Ok(())
    }

    /// Stops a join under way, or clears the word a finished one left.
    pub fn cancel(&mut self) {
        if self.busy() {
            self.step(Sent::Cancel, PairingCall::Cancel);
            self.ask(Ask::Close);
        }
        self.reset(Stage::Idle);
    }

    pub fn made(&mut self, result: Result<PairingMade, String>, now_ms: u64) {
        let Some(sent) = self.sent.pop_front() else {
            return;
        };
        if sent == Sent::Cancel || !self.busy() {
            if let (Sent::Confirm, true, Ok(_)) = (sent, self.issuing, &result) {
                self.stage = Stage::Failed(
                    "The other machine was put on the list, and the link closed before it got \
                     its keys. Remove it, then join again."
                        .into(),
                );
            }
            return;
        }
        let made = match result {
            Ok(made) => made,
            Err(reason) => return self.fail(explain(&reason)),
        };
        match (sent, &self.stage) {
            (Sent::Open, Stage::Opening) => match made.message {
                Some(ticket) => {
                    self.stage = Stage::Offering { ticket };
                    self.ask(Ask::Offer);
                },
                None => self.fail(NO_MESSAGE.into()),
            },
            (Sent::Accept, Stage::Accepting) => match (made.message, made.code) {
                (Some(reveal), Some(code)) => {
                    self.stage = Stage::Comparing { code };
                    self.ask(Ask::Pass(Part::Reveal, reveal));
                },
                _ => self.fail(NO_MESSAGE.into()),
            },
            (Sent::Answer, Stage::Answering) => match made.message {
                Some(answer) => {
                    self.stage = Stage::Awaiting;
                    self.ask(Ask::Pass(Part::Answer, answer));
                },
                None => self.fail(NO_MESSAGE.into()),
            },
            (Sent::Reveal, Stage::Revealing) => match made.code {
                Some(code) => self.stage = Stage::Comparing { code },
                None => self.fail(NO_MESSAGE.into()),
            },
            (Sent::Confirm, Stage::Confirming) if self.issuing => match made.message {
                Some(bundle) => {
                    self.stage = Stage::Finishing;
                    self.ask(Ask::Pass(Part::Bundle, bundle));
                },
                None => self.fail(NO_MESSAGE.into()),
            },
            (Sent::Confirm, Stage::Confirming) => match self.held.take() {
                Some(bundle) => self.install(bundle, now_ms),
                None => self.stage = Stage::Confirmed,
            },
            (Sent::Install, Stage::Installing) => {
                self.stage = Stage::Finishing;
                self.ask(Ask::Joined);
            },
            _ => {},
        }
    }

    pub fn carried(&mut self, event: Event, now_ms: u64) {
        match event {
            Event::Nearby(seen) => self.nearby = seen,
            Event::Offered { ticket } => {
                if matches!(self.stage, Stage::Offering { .. }) {
                    self.text = Some(ticket);
                }
            },
            Event::Linked { name } => self.linked(name),
            Event::Part(part, bytes) => self.part(part, bytes, now_ms),
            Event::Finished => {
                if self.stage == Stage::Finishing {
                    let peer = self.peer.clone().unwrap_or_else(|| "The other machine".into());
                    let said = match self.issuing {
                        true => format!("{peer} joined this persona."),
                        false => format!("This machine joined the persona through {peer}."),
                    };
                    self.reset(Stage::Done(said));
                }
            },
            Event::Closed(reason) => self.closed(&reason),
        }
    }

    fn linked(&mut self, name: String) {
        if self.peer.is_some() {
            return;
        }
        match &self.stage {
            Stage::Offering { ticket } => {
                let ticket = ticket.clone();
                self.peer = Some(name);
                self.ask(Ask::Pass(Part::Ticket, ticket));
                if let Some(persona) = self.name.clone() {
                    self.ask(Ask::Pass(Part::Name, persona.into_bytes()));
                }
            },
            Stage::Reaching => self.peer = Some(name),
            _ => {},
        }
    }

    fn part(&mut self, part: Part, bytes: Vec<u8>, now_ms: u64) {
        match (part, self.issuing, &self.stage) {
            (Part::Answer, true, Stage::Offering { .. }) if self.peer.is_some() => {
                self.stage = Stage::Accepting;
                self.step(Sent::Accept, PairingCall::Accept { response: bytes });
            },
            (Part::Ticket, false, Stage::Reaching) => {
                self.stage = Stage::Answering;
                self.step(
                    Sent::Answer,
                    PairingCall::Answer {
                        ticket: bytes,
                        device_label: self.terms.machine_name.clone(),
                        exposed: false,
                    },
                );
            },
            (Part::Name, false, _) if self.busy() => self.name = persona_name(&bytes),
            (Part::Reveal, false, Stage::Awaiting) => {
                self.stage = Stage::Revealing;
                self.step(Sent::Reveal, PairingCall::Reveal { reveal: bytes });
            },
            (Part::Bundle, false, Stage::Confirmed) => self.install(bytes, now_ms),
            (Part::Bundle, false, Stage::Comparing { .. } | Stage::Confirming) => {
                self.held = Some(bytes);
            },
            _ => {},
        }
    }

    fn install(&mut self, bundle: Vec<u8>, now_ms: u64) {
        self.stage = Stage::Installing;
        let display_name = self.name.clone().unwrap_or_else(|| FALLBACK_NAME.into());
        self.step(
            Sent::Install,
            PairingCall::Install {
                bundle,
                profile: ProfileId(format!("persona-{now_ms:x}")),
                display_name,
            },
        );
    }

    fn closed(&mut self, reason: &str) {
        if !self.busy() {
            return;
        }
        if self.stage == Stage::Finishing {
            let said = match self.issuing {
                true => "The machine was added. The two did not finish connecting; they will \
                         when both are running.",
                false => "This machine joined. The two did not finish connecting; they will \
                          when both are running.",
            };
            return self.reset(Stage::Done(said.into()));
        }
        self.fail(format!("The link to the other machine closed: {reason}."));
    }

    fn fail(&mut self, said: String) {
        self.step(Sent::Cancel, PairingCall::Cancel);
        self.ask(Ask::Close);
        self.reset(Stage::Failed(said));
    }

    fn begin(&mut self, issuing: bool) -> Result<(), &'static str> {
        if self.busy() {
            return Err("a join is already under way");
        }
        self.reset(Stage::Idle);
        self.issuing = issuing;
        Ok(())
    }

    fn reset(&mut self, stage: Stage) {
        self.stage = stage;
        self.text = None;
        self.name = None;
        self.held = None;
        if !matches!(self.stage, Stage::Done(_)) {
            self.peer = None;
        }
    }

    fn step(&mut self, sent: Sent, call: PairingCall) {
        self.sent.push_back(sent);
        self.out.push(Effect::Step(call));
    }

    fn ask(&mut self, ask: Ask) {
        self.out.push(Effect::Ask(ask));
    }
}

const NO_MESSAGE: &str = "Djinn answered without the message this step needs. Nothing was joined.";

fn persona_name(bytes: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(bytes).ok()?.trim();
    let fits = !name.is_empty() && name.len() <= NAME_BYTES && !name.chars().any(char::is_control);
    fits.then(|| name.to_string())
}

fn explain(reason: &str) -> String {
    let known = [
        ("pairing-expired", "The offer ran out of time. Start again."),
        ("pairing-code", "The codes did not match. Nothing was joined."),
        ("no-master", "Only the machine that holds the persona's main key can add a machine."),
        ("pairing-own-persona", "This machine already holds that persona."),
        ("pairing-open", "Djinn already has a join open. Cancel it, then start again."),
        ("locked", "Unlock the vault first."),
    ];
    match known.iter().find(|(code, _)| reason.contains(code)) {
        Some((_, said)) => (*said).to_string(),
        None => format!("Djinn refused: {reason}. Nothing was joined."),
    }
}
