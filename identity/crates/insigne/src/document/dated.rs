use super::{CheckedDocument, PersonaError, is_date_time_stamp};

const LENGTH: usize = "0000-00-00T00:00:00Z".len();

pub fn is_utc_seconds(text: &str) -> bool {
    text.len() == LENGTH
        && text.ends_with('Z')
        && text.get(11..13) != Some("24")
        && is_date_time_stamp(text)
}

pub(crate) fn created_of(checked: &CheckedDocument) -> Result<&str, PersonaError> {
    let created = checked.created().ok_or(PersonaError::MissingCreated)?;
    if is_utc_seconds(created) {
        Ok(created)
    } else {
        Err(PersonaError::CreatedNotUtcSeconds(created.into()))
    }
}

pub trait Outranks {
    fn outranks(&self, _held: &Self) -> Result<Option<bool>, PersonaError> {
        Ok(None)
    }
}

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

    pub const fn document(&self) -> &T {
        &self.document
    }

    pub fn into_document(self) -> T {
        self.document
    }

    pub fn created(&self) -> &str {
        &self.created
    }

    pub fn replaces(&self, held: &Self) -> Result<bool, PersonaError>
    where
        T: Outranks,
    {
        if let Some(outranks) = self.document.outranks(&held.document)? {
            return Ok(outranks);
        }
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

    impl Outranks for &str {}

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
        let year = Dated::new("d", "2027-01-01T00:00:00Z");
        assert_eq!(
            year.replaces(&Dated::new("e", "2026-12-31T23:59:59Z")),
            Ok(true)
        );
    }
}
