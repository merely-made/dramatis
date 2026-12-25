//! What a machine or a friend may read and write in a persona's shared data, as
//! Meadowcap permissions, and the rules Meadowcap leaves to us: who is still
//! listed, how long a chain may be, and an end date read off our own clock.

mod admit;
mod issue;
mod machines;
mod permit;
mod reach;

pub use admit::{Edit, Refused, Rules, admit_edit, admit_reader};
pub use issue::{Unsigned, can_own, open_space};
pub use machines::{ListedMachines, Machines, SHARED_DATA_KEY};
pub use permit::{Access, MAX_PERMIT_BYTES, Permit};
pub use reach::{Place, Reach};

/// An Ed25519 public key.
pub type Key = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PermitFault {
    #[error("the permission is larger than {MAX_PERMIT_BYTES} bytes")]
    TooLarge,
    #[error("the permission is malformed, or a signature in it does not check")]
    Invalid,
    #[error("the key cannot own shared data")]
    NotAnOwnerKey,
    #[error("the place is longer than a Willow path allows")]
    BadPlace,
    #[error("the dates are empty, or outside what a permission can hold")]
    BadDates,
    #[error("a permission can only be narrowed")]
    Wider,
}
