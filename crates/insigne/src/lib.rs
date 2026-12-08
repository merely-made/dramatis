// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! **insigne**, the graded identity proof of the Mere platform's dramatis
//! tier.
//!
//! *Insigne* is the Latin singular of *insignia* — a plural English uses so
//! exclusively that its singular has dropped out of ordinary use. It names one
//! badge of office or rank, and rank badges are graded by construction: which
//! one you wear is chosen for the occasion.
//!
//! An insigne is what a persona presents: a proof of identity made to be shown
//! and surviving showing. A signature reveals no key; a certificate can be
//! republished forever. The grade is chosen per audience, and it needn't be
//! the most stringent proof available:
//!
//! - a bare handle or key: continuity, "same me as last time"
//! - signed claims binding handles and endpoints to a persona key:
//!   cross-attestation
//! - delegation certificates (personae's grammar): attenuated capability
//! - chain-root linkage, rarely shown: the disclosure pseudonymous personas
//!   exist to withhold
//!
//! Your insigne is what someone else's gaz keeps: the insigne is the
//! interchange artifact, the gaz record is the ledger of insignia received. A
//! *published* insigne is what gazette resolves (a WebFinger JRD is one); a
//! *handed* insigne travels bilaterally. Same artifact, two carriages.
//!
//! The boundaries are the point:
//!
//! - **Not the secrets.** That is stored credentials (KeePassXC's since custody D14): bearer material, damaged by
//!   disclosure. Everything here is a public-key artifact, designed for it.
//! - **Not the keeper.** That is `castellan`, which signs presentations and
//!   mans the gate.
//!
//! ## What travels, and what is concluded
//!
//! The core is plain, serializable data: the artifacts that travel, that a
//! gaz keeps, and that anyone may check again later. Checking belongs behind
//! a feature, and a check that passes yields a local conclusion that is
//! deliberately not serializable, the rule notochord's `AdmittedPrincipal`
//! already follows: a conclusion drawn from a verified artifact never travels
//! as one. insigne's conclusions go one step further: their fields are
//! private, so only a passing check makes one, and holding one is the proof
//! that the check ran.
//!
//! ## Built today
//!
//! - [`TypedKey`], the bare-key grade: a public key typed by its family and
//!   written in that family's standard text form (`did:key`, or `rnid`'s hex
//!   for a Reticulum identity).
//! - [`DerivedKeyAttestation`], the master's signed word that a derived key is
//!   its own, and the [`delegation`] grammar: certificates, revocations and
//!   their canonical signing bytes. Both moved here from personae on
//!   2026-09-24, formats unchanged; issuing stays in personae.
//! - Behind `verify`, each statement's `check`, which returns its conclusion
//!   (`CheckedAttestation`, `CheckedCertificate`, `CheckedRevocation`) or the
//!   `CheckFault` that stopped it.
//!
//! ## Features
//!
//! - `digest`: certificate ids and attenuation, which hash with BLAKE3.
//! - `verify`: signature checks on ed25519-dalek, in the lax mode personae
//!   always used, and the conclusions they yield; implies `digest`.
//! - `document`: JSON documents signed with the W3C Data Integrity
//!   cryptosuite `eddsa-jcs-2022` under a `did:key`, checked with
//!   `verify_strict`, and on it the persona document (the master's list of
//!   its devices' keys) and each device's own document; see [`document`].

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
/// The type of a persona's id, so a caller names it without its own `uuid`.
#[cfg(feature = "persona-id")]
pub use uuid::Uuid;
