// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Why a persona or device document was not built or not read.

use std::fmt;

use super::DocumentError;

/// Why a persona document or a device document was refused. One variant per
/// refusal; where text is held, it is the offending value.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PersonaError {
    /// The proof envelope refused the document.
    Proof(DocumentError),
    /// The proof's purpose is not `assertionMethod`.
    WrongPurpose,
    /// A persona document's proof is not by its `controller`'s `did:key`.
    SignerNotController,
    /// A device document's proof names a verification method that is not
    /// `<persona document id>#<tag>` for a tag the persona document lists.
    /// Holds the verification method.
    UnlistedSigner(String),
    /// A device document's proof checked under a key other than the one the
    /// persona document lists for its tag.
    WrongSignerKey,
    /// A device document was built for a tag the persona document does not
    /// list.
    UnlistedTag(String),
    /// A directory holds no persona document for a device document's
    /// `controller`. Holds the controller.
    PersonaNotHeld(String),
    /// `@context` is not exactly the two values these documents use, in
    /// order.
    WrongContext,
    /// A top-level member the document does not have.
    UnknownMember(String),
    /// A member of a verification method the document does not use.
    UnknownMethodMember(String),
    /// A member of a service entry the document does not use.
    UnknownServiceMember(String),
    /// A required member is absent. Holds its name.
    Missing(&'static str),
    /// A member that must be a string is not one. Holds its name.
    NotAString(&'static str),
    /// A member that must be an array is not one. Holds its name.
    NotAnArray(&'static str),
    /// An entry of a list of objects is not an object. Holds the list.
    NotAnObject(&'static str),
    /// A relationship entry is not a reference (a string); embedded
    /// verification methods are not accepted. Holds the relationship.
    NotAReference(&'static str),
    /// A persona document's `controller` is not an Ed25519 `did:key`.
    BadController,
    /// A device document's `controller` is not its persona document's `id`.
    WrongController,
    /// The `id` is not the version 5 UUID it must be.
    WrongId,
    /// A device tag outside 16 characters of `a-z` and `2-7`.
    BadTag(String),
    /// A label outside lowercase letters, digits and `-` (D15).
    BadLabel(String),
    /// A carrier name outside lowercase letters, digits and `-`.
    BadCarrierName(String),
    /// An entry id that is not the document's id, `#`, and a fragment of
    /// the form the document takes.
    BadFragment(String),
    /// A persona document lists one tag twice.
    DuplicateTag(String),
    /// A persona document lists one key under two tags.
    KeyOnTwoTags,
    /// A purpose key's name is not a plain name, or has a tag's form (D35).
    BadPurposeName(String),
    /// A persona document lists one purpose name twice.
    DuplicatePurpose(String),
    /// A persona document lists one key twice, a purpose key among them.
    KeyListedTwice,
    /// The proof carries no `created` (D36).
    MissingCreated,
    /// The proof's `created` is not UTC to the whole second with `Z`. Holds
    /// it.
    CreatedNotUtcSeconds(String),
    /// Two documents carry one `created` and differ; the one held stands.
    SameTimeDifferentContent,
    /// A device document's entry begins with another device's tag.
    ForeignTag(String),
    /// A verification method whose role word is not `author`, `carrier` or
    /// `agree`.
    UnknownRole(String),
    /// A verification method whose `type` is not `Multikey`.
    WrongKeyType(String),
    /// A verification method whose `controller` is not its document's `id`.
    WrongMethodController(String),
    /// A `publicKeyMultibase` that is not the Multikey its entry takes.
    BadMultikey(String),
    /// One key is both an author key (`assertionMethod`) and a carrier key
    /// (`authentication`).
    AuthorIsCarrier,
    /// A relationship names a verification method the document lacks.
    DanglingReference(String),
    /// A verification method is named under a relationship its role does not
    /// imply.
    WrongRelationship(String),
    /// A verification method is named twice by its relationship.
    ReferencedTwice(String),
    /// A verification method is named by no relationship.
    NotReferenced(String),
    /// Two entries share one fragment.
    DuplicateFragment(String),
}

impl From<DocumentError> for PersonaError {
    fn from(error: DocumentError) -> Self {
        Self::Proof(error)
    }
}

impl fmt::Display for PersonaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proof(error) => write!(f, "proof refused: {error}"),
            Self::WrongPurpose => f.write_str("proof purpose is not assertionMethod"),
            Self::SignerNotController => f.write_str("proof is not by the document's controller"),
            Self::UnlistedSigner(url) => {
                write!(f, "{url:?} is no device the persona document lists")
            },
            Self::WrongSignerKey => f.write_str("proof is not by the key listed for the device"),
            Self::UnlistedTag(tag) => write!(f, "the persona document does not list {tag:?}"),
            Self::PersonaNotHeld(id) => write!(f, "no persona document is held for {id:?}"),
            Self::WrongContext => f.write_str("@context is not the persona documents'"),
            Self::UnknownMember(name) => write!(f, "unknown member {name:?}"),
            Self::UnknownMethodMember(name) => {
                write!(f, "unknown verification method member {name:?}")
            },
            Self::UnknownServiceMember(name) => write!(f, "unknown service member {name:?}"),
            Self::Missing(name) => write!(f, "{name} is missing"),
            Self::NotAString(name) => write!(f, "{name} is not a string"),
            Self::NotAnArray(name) => write!(f, "{name} is not an array"),
            Self::NotAnObject(name) => write!(f, "an entry of {name} is not an object"),
            Self::NotAReference(name) => write!(f, "an entry of {name} is not a reference"),
            Self::BadController => f.write_str("controller is not an Ed25519 did:key"),
            Self::WrongController => f.write_str("controller is not the persona document's id"),
            Self::WrongId => f.write_str("id is not the version 5 UUID it must be"),
            Self::BadTag(tag) => write!(f, "device tag {tag:?} is not 16 base32 characters"),
            Self::BadLabel(label) => write!(f, "label {label:?} is not a plain name"),
            Self::BadCarrierName(name) => write!(f, "carrier name {name:?} is not a plain name"),
            Self::BadFragment(id) => write!(f, "entry id {id:?} is not of the document's form"),
            Self::DuplicateTag(tag) => write!(f, "device tag {tag:?} appears twice"),
            Self::KeyOnTwoTags => f.write_str("one key is listed under two tags"),
            Self::BadPurposeName(name) => {
                write!(
                    f,
                    "purpose name {name:?} is not a plain name that is no tag"
                )
            },
            Self::DuplicatePurpose(name) => write!(f, "purpose name {name:?} appears twice"),
            Self::KeyListedTwice => f.write_str("one key is listed twice"),
            Self::MissingCreated => f.write_str("the proof does not say when it was made"),
            Self::CreatedNotUtcSeconds(created) => {
                write!(f, "created {created:?} is not UTC to the whole second")
            },
            Self::SameTimeDifferentContent => {
                f.write_str("two documents carry one created time and differ")
            },
            Self::ForeignTag(id) => write!(f, "entry {id:?} belongs to another device"),
            Self::UnknownRole(id) => write!(f, "entry {id:?} names no known role"),
            Self::WrongKeyType(id) => write!(f, "verification method {id:?} is not a Multikey"),
            Self::WrongMethodController(id) => {
                write!(
                    f,
                    "verification method {id:?} is not controlled by its document"
                )
            },
            Self::BadMultikey(id) => write!(f, "verification method {id:?} holds the wrong key"),
            Self::AuthorIsCarrier => f.write_str("a key is both an author and a carrier key"),
            Self::DanglingReference(id) => write!(f, "{id:?} names no verification method"),
            Self::WrongRelationship(id) => {
                write!(f, "{id:?} is named under the wrong relationship")
            },
            Self::ReferencedTwice(id) => write!(f, "{id:?} is named twice"),
            Self::NotReferenced(id) => write!(f, "{id:?} is named by no relationship"),
            Self::DuplicateFragment(fragment) => write!(f, "fragment {fragment:?} appears twice"),
        }
    }
}

impl std::error::Error for PersonaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Proof(error) => Some(error),
            _ => None,
        }
    }
}
