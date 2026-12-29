pub mod client;
pub mod contract;
pub mod face;
pub mod frame;
pub mod item;
pub mod pairing;
pub mod peer;
pub mod place;
pub mod secret;
pub mod transport;

pub use client::{Client, ClientError, Observed};
pub use face::FaceView;
pub use contract::{
    Answer, AttestationParts, ClientMessage, DeviceEntry, DeviceService, EpochKeyRequest, Fact,
    FactCause, Limits, LockReport, Operation, Outcome, PayloadOperation, Petition, Purpose,
    ReleasedEpochKey, ReleasedSecret, ServerMessage, Session, Source, Status,
};
pub use pairing::PairingStep;
pub use peer::{Peer, ServerExpectation, SignedIdentity};
pub use secret::{Bytes, Secret};

pub const VERSION: u32 = 3;

pub mod limits {
    use std::time::Duration;

    pub const MAX_FRAME_BYTES: u32 = 1024 * 1024;
    pub const MAX_CONNECTIONS: usize = 8;
    pub const MAX_CONNECTIONS_PER_PRINCIPAL: usize = 2;
    pub const MAX_QUEUED_OPERATIONS: usize = 16;
    pub const MAX_QUEUED_BYTES: usize = 8 * 1024 * 1024;
    pub const MAX_ACTIVE_PETITIONS: usize = 1;
    pub const HANDSHAKE: Duration = Duration::from_secs(5);
    pub const NONINTERACTIVE: Duration = Duration::from_secs(30);
    pub const CONSENT: Duration = Duration::from_secs(120);
    pub const DRAIN: Duration = Duration::from_secs(5);
}

#[cfg(test)]
mod tests;
