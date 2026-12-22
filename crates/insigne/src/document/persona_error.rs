use std::fmt;

use super::DocumentError;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PersonaError {
    Proof(DocumentError),
    WrongPurpose,
    SignerNotController,
    UnlistedSigner(String),
    WrongSignerKey,
    UnlistedTag(String),
    PersonaNotHeld(String),
    RootNotHeld(String),
    RootIsPersona,
    NotOneRoot,
    UnderARoot,
    WrongContext,
    UnknownMember(String),
    UnknownMethodMember(String),
    UnknownServiceMember(String),
    Missing(&'static str),
    NotAString(&'static str),
    NotAnArray(&'static str),
    NotAnObject(&'static str),
    NotAReference(&'static str),
    BadController,
    WrongController,
    WrongId,
    BadTag(String),
    BadLabel(String),
    BadCarrierName(String),
    BadFragment(String),
    DuplicateTag(String),
    KeyOnTwoTags,
    BadPurposeName(String),
    DuplicatePurpose(String),
    KeyListedTwice,
    MissingCreated,
    CreatedNotUtcSeconds(String),
    SameTimeDifferentContent,
    ForeignTag(String),
    UnknownRole(String),
    WrongKeyType(String),
    WrongMethodController(String),
    BadMultikey(String),
    AuthorIsCarrier,
    DanglingReference(String),
    WrongRelationship(String),
    ReferencedTwice(String),
    NotReferenced(String),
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
            Self::RootNotHeld(id) => write!(f, "no root record is held for {id:?}"),
            Self::RootIsPersona => f.write_str("a root record names the persona's own key as root"),
            Self::NotOneRoot => f.write_str("a root record does not name exactly one root"),
            Self::UnderARoot => {
                f.write_str("the persona has a root record and its own key signs no persona document")
            },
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
