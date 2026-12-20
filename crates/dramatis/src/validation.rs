use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub field: &'static str,
    pub reason: &'static str,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl core::error::Error for ValidationError {}

pub(crate) fn require(
    valid: bool,
    field: &'static str,
    reason: &'static str,
) -> Result<(), ValidationError> {
    if valid {
        Ok(())
    } else {
        Err(ValidationError { field, reason })
    }
}

pub(crate) fn nonempty(text: &str, field: &'static str) -> Result<(), ValidationError> {
    require(
        !text.trim().is_empty(),
        field,
        "must contain non-whitespace text",
    )
}

macro_rules! validated_deserialize {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire { $($field: $ty),* }
                let wire = <Wire as serde::Deserialize>::deserialize(deserializer)?;
                let value = Self { $($field: wire.$field),* };
                value.validate().map_err(serde::de::Error::custom)?;
                Ok(value)
            }
        }
    };
}

pub(crate) use validated_deserialize;
