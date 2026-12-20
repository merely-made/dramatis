#![warn(missing_docs)]
#![doc(html_no_source)]

pub mod association;
pub mod attestation;
#[cfg(feature = "verify")]
mod check;
pub mod delegation;
#[cfg(feature = "document")]
pub mod document;
mod encoding;
pub mod key;
#[cfg(feature = "persona-id")]
mod persona_id;

#[cfg(feature = "verify")]
pub use association::CheckedAssociation;
pub use association::{
    AssociationClaim, AssociationId, AssociationRevocation, SignedAssociationClaim,
    SignedAssociationRevocation,
};
#[cfg(feature = "verify")]
pub use attestation::CheckedAttestation;
pub use attestation::DerivedKeyAttestation;
#[cfg(feature = "verify")]
pub use check::CheckFault;
pub use delegation::{
    CapabilityScope, DelegationCertificate, DelegationId, DelegationParent, DelegationRevocation,
    SignedDelegationCertificate, SignedDelegationRevocation,
};
#[cfg(feature = "verify")]
pub use delegation::{CheckedCertificate, CheckedRevocation};
pub use key::{KeyAlgorithm, KeyParseError, TypedKey};
#[cfg(feature = "persona-id")]
pub use persona_id::persona_uuid;
#[cfg(feature = "persona-id")]
pub use uuid::Uuid;
