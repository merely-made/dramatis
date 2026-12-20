use std::fmt;
use super::*;

#[derive(Debug)]
pub enum SitedStationGrantError {
    Storage(std::io::Error),
    Envelope(DeviceGrantError),
    EmptyLabel,
    InvalidExpiryWindow {
        issued_at_ms: u64,
        expires_at_ms: u64,
    },
    WalletLocked,
    IssuerMismatch,
    NonExtendingRenewal {
        device_id: DeviceId,
        existing_expires_at_ms: u64,
        requested_expires_at_ms: u64,
    },
    MissingGrant {
        device_id: DeviceId,
    },
    MissingRoster,
    UnknownDevice {
        device_id: DeviceId,
    },
    Revoked {
        device_id: DeviceId,
    },
    NotRemoteAuth {
        device_id: DeviceId,
    },
    NotExposedEgress {
        device_id: DeviceId,
    },
    DeviceMismatch {
        expected: DeviceId,
        actual: DeviceId,
    },
    StationKeyMismatch {
        device_id: DeviceId,
    },
    RosterGrantMismatch {
        device_id: DeviceId,
    },
    InvalidSignature(CheckFault),
    PersonaAuthority,
    PrivateEpochMaterial,
    ScopeViolation,
    AttenuationViolation,
    MissingExpiry,
    Expired {
        device_id: DeviceId,
        expires_at_ms: u64,
        now_ms: u64,
    },
}

impl From<std::io::Error> for SitedStationGrantError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage(error)
    }
}

impl From<DeviceGrantError> for SitedStationGrantError {
    fn from(error: DeviceGrantError) -> Self {
        Self::Envelope(error)
    }
}

impl fmt::Display for SitedStationGrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "sited station wallet storage failed: {error}"),
            Self::Envelope(error) => write!(f, "sited station grant envelope failed: {error}"),
            Self::EmptyLabel => f.write_str("a sited station label must not be blank"),
            Self::InvalidExpiryWindow {
                issued_at_ms,
                expires_at_ms,
            } => write!(
                f,
                "sited station expiry {expires_at_ms} must be after issuance {issued_at_ms}"
            ),
            Self::WalletLocked => f.write_str("the host wallet root is locked or absent"),
            Self::IssuerMismatch => f.write_str(
                "the station credential was derived by a different Persona than the host wallet",
            ),
            Self::NonExtendingRenewal {
                device_id,
                existing_expires_at_ms,
                requested_expires_at_ms,
            } => write!(
                f,
                "replacement grant for sited station {} expires at {requested_expires_at_ms}, which does not extend existing expiry {existing_expires_at_ms}",
                device_id.as_uuid()
            ),
            Self::MissingGrant { device_id } => {
                write!(f, "sited station grant missing for {}", device_id.as_uuid())
            },
            Self::MissingRoster => f.write_str("the host device roster is missing"),
            Self::UnknownDevice { device_id } => {
                write!(
                    f,
                    "sited station device {} is absent from the host roster",
                    device_id.as_uuid()
                )
            },
            Self::Revoked { device_id } => {
                write!(f, "sited station device {} is revoked", device_id.as_uuid())
            },
            Self::NotRemoteAuth { device_id } => write!(
                f,
                "sited station device {} is not a RemoteAuth device",
                device_id.as_uuid()
            ),
            Self::NotExposedEgress { device_id } => write!(
                f,
                "sited station device {} is not an exposed egress",
                device_id.as_uuid()
            ),
            Self::DeviceMismatch { expected, actual } => write!(
                f,
                "sited station grant targets {}, not expected device {}",
                actual.as_uuid(),
                expected.as_uuid()
            ),
            Self::StationKeyMismatch { device_id } => write!(
                f,
                "sited station signing key does not match device {}",
                device_id.as_uuid()
            ),
            Self::RosterGrantMismatch { device_id } => write!(
                f,
                "sited station roster reference does not match device {} grant",
                device_id.as_uuid()
            ),
            Self::InvalidSignature(fault) => {
                write!(f, "sited station grant signature is invalid: {fault}")
            },
            Self::PersonaAuthority => {
                f.write_str("sited station grants must not authorize any persona")
            },
            Self::PrivateEpochMaterial => {
                f.write_str("sited station grants must not carry private epoch material")
            },
            Self::ScopeViolation => {
                f.write_str("sited station grants must contain only the transport.egress scope")
            },
            Self::AttenuationViolation => f.write_str(
                "sited station grants must contain only the no-subdelegation attenuation",
            ),
            Self::MissingExpiry => f.write_str("sited station grants require an expiry"),
            Self::Expired {
                device_id,
                expires_at_ms,
                now_ms,
            } => write!(
                f,
                "sited station device {} expired at {expires_at_ms}; evaluated at {now_ms}",
                device_id.as_uuid()
            ),
        }
    }
}

impl std::error::Error for SitedStationGrantError {}

