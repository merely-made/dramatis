use serde::{Deserialize, Serialize};

use crate::subject::SubjectRef;
pub use crate::validation::ValidationError;
use crate::validation::{nonempty, require, validated_deserialize};

pub const BIRTH_FACTS_SCHEMA: &str = "dramatis.birth-facts/v1";
pub const MAX_BIRTH_TIME_UNCERTAINTY_SECONDS: u32 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct CivilDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

validated_deserialize!(CivilDate {
    year: i32,
    month: u8,
    day: u8
});

impl CivilDate {
    pub fn new(year: i32, month: u8, day: u8) -> Result<Self, ValidationError> {
        let value = Self { year, month, day };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        require(
            (1..=9999).contains(&self.year),
            "date.year",
            "must be in 1..=9999",
        )?;
        let leap = self.year % 4 == 0 && (self.year % 100 != 0 || self.year % 400 == 0);
        let days = match self.month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => {
                return Err(ValidationError {
                    field: "date.month",
                    reason: "must be in 1..=12",
                });
            },
        };
        require(
            (1..=days).contains(&self.day),
            "date.day",
            "invalid day for Gregorian month/year",
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "BirthTimeWire")]
pub enum BirthTime {
    Unknown,
    Known { hour: u8, minute: u8, second: u8 },
    Approximate {
        hour: u8,
        minute: u8,
        second: u8,
        uncertainty_seconds: u32,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum BirthTimeWire {
    Unknown,
    Known {
        hour: u8,
        minute: u8,
        second: u8,
    },
    Approximate {
        hour: u8,
        minute: u8,
        second: u8,
        uncertainty_seconds: u32,
    },
}

impl TryFrom<BirthTimeWire> for BirthTime {
    type Error = ValidationError;

    fn try_from(wire: BirthTimeWire) -> Result<Self, Self::Error> {
        let value = match wire {
            BirthTimeWire::Unknown => Self::Unknown,
            BirthTimeWire::Known {
                hour,
                minute,
                second,
            } => Self::Known {
                hour,
                minute,
                second,
            },
            BirthTimeWire::Approximate {
                hour,
                minute,
                second,
                uncertainty_seconds,
            } => Self::Approximate {
                hour,
                minute,
                second,
                uncertainty_seconds,
            },
        };
        value.validate()?;
        Ok(value)
    }
}

impl BirthTime {
    pub fn known(hour: u8, minute: u8, second: u8) -> Result<Self, ValidationError> {
        let value = Self::Known {
            hour,
            minute,
            second,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn approximate(
        hour: u8,
        minute: u8,
        second: u8,
        uncertainty_seconds: u32,
    ) -> Result<Self, ValidationError> {
        let value = Self::Approximate {
            hour,
            minute,
            second,
            uncertainty_seconds,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        let (hour, minute, second) = match *self {
            Self::Unknown => return Ok(()),
            Self::Known {
                hour,
                minute,
                second,
            } => (hour, minute, second),
            Self::Approximate {
                hour,
                minute,
                second,
                uncertainty_seconds,
            } => {
                require(
                    (1..=MAX_BIRTH_TIME_UNCERTAINTY_SECONDS).contains(&uncertainty_seconds),
                    "time.uncertainty_seconds",
                    "must be in 1..=86400",
                )?;
                (hour, minute, second)
            },
        };
        require(hour <= 23, "time.hour", "must be in 0..=23")?;
        require(minute <= 59, "time.minute", "must be in 0..=59")?;
        require(
            second <= 59,
            "time.second",
            "must be in 0..=59; leap seconds are not civil inputs here",
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BirthPlace {
    pub label: String,
    pub latitude_microdegrees: Option<i32>,
    pub longitude_microdegrees: Option<i32>,
    pub precision: String,
}

validated_deserialize!(BirthPlace {
    label: String, latitude_microdegrees: Option<i32>,
    longitude_microdegrees: Option<i32>, precision: String,
});

impl BirthPlace {
    pub fn new(
        label: String,
        latitude_microdegrees: Option<i32>,
        longitude_microdegrees: Option<i32>,
        precision: String,
    ) -> Result<Self, ValidationError> {
        let value = Self {
            label,
            latitude_microdegrees,
            longitude_microdegrees,
            precision,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        nonempty(&self.label, "place.label")?;
        nonempty(&self.precision, "place.precision")?;
        require(
            self.latitude_microdegrees.is_some() == self.longitude_microdegrees.is_some(),
            "place.coordinates",
            "latitude and longitude must be supplied together",
        )?;
        if let Some(latitude) = self.latitude_microdegrees {
            require(
                (-90_000_000..=90_000_000).contains(&latitude),
                "place.latitude_microdegrees",
                "must be in -90000000..=90000000",
            )?;
        }
        if let Some(longitude) = self.longitude_microdegrees {
            require(
                (-180_000_000..=180_000_000).contains(&longitude),
                "place.longitude_microdegrees",
                "must be in -180000000..=180000000",
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FactSource {
    pub label: String,
    pub reference: Option<String>,
}

validated_deserialize!(FactSource { label: String, reference: Option<String> });

impl FactSource {
    pub fn new(label: String, reference: Option<String>) -> Result<Self, ValidationError> {
        let value = Self { label, reference };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        nonempty(&self.label, "source.label")?;
        if let Some(reference) = &self.reference {
            nonempty(reference, "source.reference")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BirthFacts {
    pub schema: String,
    pub subject: SubjectRef,
    pub date: CivilDate,
    pub time: BirthTime,
    pub place: Option<BirthPlace>,
    pub timezone: Option<String>,
    pub source: FactSource,
}

validated_deserialize!(BirthFacts {
    schema: String, subject: SubjectRef, date: CivilDate, time: BirthTime,
    place: Option<BirthPlace>, timezone: Option<String>, source: FactSource,
});

impl BirthFacts {
    pub fn new(
        subject: SubjectRef,
        date: CivilDate,
        time: BirthTime,
        place: Option<BirthPlace>,
        timezone: Option<String>,
        source: FactSource,
    ) -> Result<Self, ValidationError> {
        let value = Self {
            schema: BIRTH_FACTS_SCHEMA.into(),
            subject,
            date,
            time,
            place,
            timezone,
            source,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        require(
            self.schema == BIRTH_FACTS_SCHEMA,
            "birth.schema",
            "unsupported schema",
        )?;
        self.date.validate()?;
        self.time.validate()?;
        if let Some(place) = &self.place {
            place.validate()?;
        }
        if let Some(timezone) = &self.timezone {
            nonempty(timezone, "timezone")?;
        }
        self.source.validate()
    }
}

#[cfg(test)]
#[path = "birth_tests.rs"]
mod tests;
