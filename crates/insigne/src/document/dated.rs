// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! When a document was signed, and which of two stands (persona document
//! D36): the later `created` wins.
//!
//! Both documents carry `created` in one form, UTC to the whole second with
//! `Z` (`2026-12-07T21:03:25Z`), so two times compare as text and no date
//! arithmetic happens here.

use super::{CheckedDocument, PersonaError, is_date_time_stamp};

const LENGTH: usize = "0000-00-00T00:00:00Z".len();

/// Whether `text` is a `dateTimeStamp` in the one form these documents
/// take: four-digit year, whole seconds, `Z`, and no `24:00:00`.
pub fn is_utc_seconds(text: &str) -> bool {
    text.len() == LENGTH
        && text.ends_with('Z')
        && text.get(11..13) != Some("24")
        && is_date_time_stamp(text)
}

/// The `created` a checked proof must carry, in the form above.
pub(crate) fn created_of(checked: &CheckedDocument) -> Result<&str, PersonaError> {
    let created = checked.created().ok_or(PersonaError::MissingCreated)?;
    if is_utc_seconds(created) {
        Ok(created)
    } else {
        Err(PersonaError::CreatedNotUtcSeconds(created.into()))
    }
}

/// A verified document and the time its proof was made. Only reading a
/// checked proof makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dated<T> {
    document: T,
    created: String,
}

impl<T: PartialEq> Dated<T> {
    pub(crate) fn new(document: T, created: &str) -> Self {
        Self {
            document,
            created: created.into(),
        }
    }

    /// The verified document.
    pub const fn document(&self) -> &T {
        &self.document
    }

    /// The verified document, owned.
    pub fn into_document(self) -> T {
        self.document
    }

    /// The proof's `created`, UTC to the whole second.
    pub fn created(&self) -> &str {
        &self.created
    }

    /// Whether this document replaces `held`: `true` if it is later,
    /// `false` if it is earlier or the same document.
    ///
    /// # Errors
    ///
    /// [`PersonaError::SameTimeDifferentContent`] if the two carry one time
    /// and differ; `held` stands.
    pub fn replaces(&self, held: &Self) -> Result<bool, PersonaError> {
        match self.created.cmp(&held.created) {
            std::cmp::Ordering::Greater => Ok(true),
            std::cmp::Ordering::Less => Ok(false),
            std::cmp::Ordering::Equal if self.document == held.document => Ok(false),
            std::cmp::Ordering::Equal => Err(PersonaError::SameTimeDifferentContent),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_utc_whole_seconds() {
        for good in [
            "2026-12-07T21:03:25Z",
            "0001-01-01T00:00:00Z",
            "2028-02-29T23:59:59Z",
        ] {
            assert!(is_utc_seconds(good), "{good}");
        }
        let bad = [
            "2026-12-07T21:03:25+00:00",
            "2026-12-07T21:03:25.0Z",
            "2026-12-07T21:03:25",
            "2026-12-07T24:00:00Z",
            "2026-02-30T00:00:00Z",
            "12026-12-07T21:03:2Z",
            "2026-12-07 21:03:25Z",
            "",
        ];
        for bad in bad {
            assert!(!is_utc_seconds(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_later_time_wins_and_a_tie_with_other_content_is_refused() {
        let early = Dated::new("a", "2026-12-07T21:03:25Z");
        let late = Dated::new("b", "2026-12-07T21:03:26Z");
        assert_eq!(late.replaces(&early), Ok(true));
        assert_eq!(early.replaces(&late), Ok(false));
        assert_eq!(early.replaces(&early.clone()), Ok(false));
        let tie = Dated::new("c", "2026-12-07T21:03:25Z");
        assert_eq!(
            tie.replaces(&early),
            Err(PersonaError::SameTimeDifferentContent)
        );
        // Text order is time order across every field.
        let year = Dated::new("d", "2027-01-01T00:00:00Z");
        assert_eq!(
            year.replaces(&Dated::new("e", "2026-12-31T23:59:59Z")),
            Ok(true)
        );
    }
}
