//! What a join needs from outside the surface: custody's steps, and something to carry
//! their messages between the two machines (machine joining D1, D50).

use castellan_client::custody::{PairingCall, PairingMade};

/// What one carried message holds. Custody makes all but `Name`, which is the persona's
/// display name for the joining screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Ticket,
    Name,
    Answer,
    Reveal,
    Bundle,
}

/// A machine seen on the local network that is offering a join.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nearby {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Search the local network for machines offering a join.
    Look,
    /// Make this machine reachable for one join; answered by `Event::Offered`.
    Offer,
    /// Reach the nearby machine with this id.
    Reach(String),
    /// Reach by a ticket, which the carrier asks for in its own window.
    ReachByTicket,
    Pass(Part, Vec<u8>),
    /// Custody installed the join here; the carrier now does its own part.
    Joined,
    Close,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Nearby(Vec<Nearby>),
    /// The ticket as text, to paste on the other machine.
    Offered { ticket: String },
    /// The other machine is on the link.
    Linked { name: String },
    Part(Part, Vec<u8>),
    /// The carriers on both machines know each other.
    Finished,
    Closed(String),
}

/// Carries a join's messages. It learns nothing from them: custody seals what matters,
/// and the compared code catches a carrier that swaps them.
pub trait Carrier {
    fn ask(&mut self, ask: Ask);
    fn drain(&mut self) -> Vec<Event>;
}

/// Runs custody's pairing steps, one at a time and in the order asked.
pub trait Pairing {
    fn step(&mut self, call: PairingCall);
    fn drain(&mut self) -> Vec<Result<PairingMade, String>>;
}
