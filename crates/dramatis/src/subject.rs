use core::fmt;

use gaz::{Anchor, Contact, ContactBook, PersonaScope, ScopeMismatch};
use personae::ProfileId;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub enum SubjectRef {
    Profile {
        id: ProfileId,
    },
    Contact {
        scope: PersonaScope,
        anchor: Anchor,
    },
}

impl SubjectRef {
    pub fn resolve_contact<'a>(
        &self,
        book: &'a ContactBook,
    ) -> Result<&'a Contact, SubjectLookupError> {
        let Self::Contact { scope, anchor } = self else {
            return Err(SubjectLookupError::NotContact);
        };
        book.verify_scope(scope)
            .map_err(SubjectLookupError::Scope)?;
        book.get(anchor).ok_or(SubjectLookupError::MissingContact)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubjectLookupError {
    NotContact,
    Scope(ScopeMismatch),
    MissingContact,
}

impl fmt::Display for SubjectLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotContact => f.write_str("the subject is a profile, not a contact"),
            Self::Scope(error) => error.fmt(f),
            Self::MissingContact => f.write_str("the subject contact is absent from its book"),
        }
    }
}

impl core::error::Error for SubjectLookupError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Scope(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "subject_tests.rs"]
mod tests;
