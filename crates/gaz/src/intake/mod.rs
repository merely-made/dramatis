use core::fmt;

use crate::{Anchor, EndpointKind, Handle, HandleKind, LocalId};

mod acct;
mod apply;

pub use acct::normalize_acct_handle;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleClaim {
    pub kind: HandleKind,
    pub value: String,
}

impl HandleClaim {
    pub fn comparison_key(&self) -> Result<String, IntakeError> {
        nonblank(&self.value, "handle")?;
        match &self.kind {
            HandleKind::Acct => normalize_acct_handle(&self.value),
            HandleKind::Other(kind) => {
                nonblank(kind, "handle kind")?;
                Ok(self.value.clone())
            },
            _ => Ok(self.value.clone()),
        }
    }

    pub(super) fn matches(&self, held: &Handle, comparison: &str) -> bool {
        if self.kind != held.kind {
            return false;
        }
        let claim = Self {
            kind: held.kind.clone(),
            value: held.value.clone(),
        };
        claim.comparison_key().is_ok_and(|key| key == comparison)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointClaim {
    pub kind: EndpointKind,
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressIntake {
    pub handle: HandleClaim,
    pub handles: Vec<HandleClaim>,
    pub endpoints: Vec<EndpointClaim>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLocalContact {
    pub id: LocalId,
    pub petname: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntakeOutcome {
    pub anchor: Anchor,
    pub created: bool,
    pub handles_added: usize,
    pub endpoints_added: usize,
}

impl IntakeOutcome {
    pub fn changed(&self) -> bool {
        self.created || self.handles_added != 0 || self.endpoints_added != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntakeError {
    InvalidClaim(&'static str),
    LocalContactRequired,
    Ambiguous(Vec<Anchor>),
    HandleConflict {
        handle: HandleClaim,
        anchors: Vec<Anchor>,
    },
    LocalAnchorOccupied(Anchor),
}

impl fmt::Display for IntakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidClaim(field) => write!(f, "invalid intake {field}"),
            Self::LocalContactRequired => {
                f.write_str("intake requires a host-selected local contact")
            },
            Self::Ambiguous(anchors) => {
                write!(f, "intake handle is held by {} contacts", anchors.len())
            },
            Self::HandleConflict { anchors, .. } => write!(
                f,
                "intake alias is held by {} other contacts",
                anchors.len()
            ),
            Self::LocalAnchorOccupied(anchor) => {
                write!(f, "intake local anchor already exists: {anchor}")
            },
        }
    }
}

impl std::error::Error for IntakeError {}

pub(super) fn nonblank(value: &str, field: &'static str) -> Result<(), IntakeError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        Err(IntakeError::InvalidClaim(field))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
