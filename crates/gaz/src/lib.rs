#![cfg_attr(doctest, doc = include_str!("../tests/doctests.md"))]
#![warn(missing_docs)]

pub mod anchor;
pub mod book;
pub mod contact;
pub mod endpoint;
pub mod handle;
pub mod intake;
#[cfg(feature = "jscontact")]
pub mod jscontact;
#[cfg(feature = "muniment")]
pub mod persistence;
pub mod proof;
pub mod trust;

pub use anchor::{Anchor, AnchorParseError, LocalId, PlcDid};
pub use book::{ContactBook, PersonaScope, ScopeMismatch};
pub use contact::{AttestError, AttestedKey, Contact, ContactError, ContactTier, RootKey};
pub use endpoint::{Endpoint, EndpointKind};
pub use handle::{Handle, HandleKind};
pub use insigne::{KeyAlgorithm, KeyParseError, TypedKey};
#[cfg(feature = "muniment")]
pub use persistence::{PersistenceError, load_book, save_book};
pub use proof::KeyProof;
pub use trust::{ProofMethod, TrustState};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
