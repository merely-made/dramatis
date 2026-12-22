use super::PersonaError;

const SEPARATOR: char = '.';
const TAG_LENGTH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Author,
    Carrier,
    Agree,
}

impl Role {
    pub const ALL: [Self; 3] = [Self::Author, Self::Carrier, Self::Agree];

    pub const fn word(self) -> &'static str {
        match self {
            Self::Author => "author",
            Self::Carrier => "carrier",
            Self::Agree => "agree",
        }
    }

    pub const fn relationship(self) -> &'static str {
        match self {
            Self::Author => "assertionMethod",
            Self::Carrier => "authentication",
            Self::Agree => "keyAgreement",
        }
    }

    pub(crate) fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.word() == word)
    }
}

pub(crate) fn check_tag(tag: &str) -> Result<(), PersonaError> {
    let fits = tag.len() == TAG_LENGTH
        && tag
            .bytes()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c));
    fits.then_some(())
        .ok_or_else(|| PersonaError::BadTag(tag.into()))
}

fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub(crate) fn check_purpose_name(name: &str) -> Result<(), PersonaError> {
    (is_plain_name(name) && check_tag(name).is_err())
        .then_some(())
        .ok_or_else(|| PersonaError::BadPurposeName(name.into()))
}

pub(crate) fn check_label(label: &str) -> Result<(), PersonaError> {
    is_plain_name(label)
        .then_some(())
        .ok_or_else(|| PersonaError::BadLabel(label.into()))
}

pub(crate) fn check_carrier_name(name: &str) -> Result<(), PersonaError> {
    is_plain_name(name)
        .then_some(())
        .ok_or_else(|| PersonaError::BadCarrierName(name.into()))
}

pub(crate) fn fragment(tag: &str, middle: &str, label: &str) -> String {
    format!("{tag}{SEPARATOR}{middle}{SEPARATOR}{label}")
}

pub(crate) fn split_fragment<'a>(
    id: &str,
    fragment: &'a str,
) -> Result<(&'a str, &'a str, &'a str), PersonaError> {
    let mut parts = fragment.split(SEPARATOR);
    let (Some(tag), Some(middle), Some(label), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(PersonaError::BadFragment(id.into()));
    };
    check_tag(tag)?;
    check_label(label)?;
    Ok((tag, middle, label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names() {
        for good in ["mesh", "a", "iroh-2", "0"] {
            assert!(is_plain_name(good), "{good}");
        }
        for bad in ["", "Mesh", "a.b", "a/b", "a_b", "a b", "é", "a\0"] {
            assert!(!is_plain_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_purpose_name_is_plain_and_never_a_tag() {
        for good in [
            "carriage-lease",
            "ssh-ca",
            "a",
            "abcdefghijk2345",
            "abcdefghijk23458",
        ] {
            assert!(check_purpose_name(good).is_ok(), "{good}");
        }
        for bad in ["", "abcdefghijk23456", "Ssh-ca", "ssh.ca", "ssh_ca"] {
            assert_eq!(
                check_purpose_name(bad),
                Err(PersonaError::BadPurposeName(bad.into()))
            );
        }
    }

    #[test]
    fn tags_are_sixteen_base32_characters() {
        assert!(check_tag("abcdefghijk23456").is_ok());
        assert!(check_tag("zzzzzzzzzzzzzzz7").is_ok());
        let bad = [
            "abcdefghijk2345",
            "abcdefghijk234567",
            "abcdefghijk23450",
            "abcdefghijk23458",
            "Abcdefghijk23456",
            "abcdefghijk2345.",
        ];
        for bad in bad {
            assert_eq!(check_tag(bad), Err(PersonaError::BadTag(bad.into())));
        }
    }
}
