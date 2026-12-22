use insigne::delegation::SignedDelegationCertificate;
use serde::{Deserialize, Serialize};

pub const SUPPORTED_WIRE_VERSION: u16 = 1;

pub const SECURE_WIRE_VERSION: u16 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkId(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRef {
    pub id: String,
    pub revision: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrafficClass {
    Control,
    Interactive,
    Background,
    Transit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedAction {
    pub domain: String,
    pub path: String,
    pub action: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClaims {
    pub wire_version: u16,
    pub network: NetworkId,
    pub profile: ProfileRef,
    pub action: RequestedAction,
    pub class: TrafficClass,
    pub subject: [u8; 32],
    pub delegations: Vec<SignedDelegationCertificate>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionDecision {
    Accept {
        class: TrafficClass,
    },
    Deny {
        reason: DenyReason,
    },
}

impl SessionDecision {
    pub fn is_accept(&self) -> bool {
        matches!(self, SessionDecision::Accept { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum DenyReason {
    #[error("unsupported wire version {requested} (supported {supported})")]
    UnsupportedWireVersion {
        requested: u16,
        supported: u16,
    },
    #[error("unknown network")]
    UnknownNetwork,
    #[error("profile not accepted")]
    ProfileNotAccepted,
    #[error("transit is not admitted as a session")]
    TransitNotASession,
    #[error("service not offered")]
    ServiceNotOffered,
    #[error("transport identity required")]
    TransportIdentityRequired,
    #[error("claimed subject is not the transport-authenticated peer")]
    SubjectNotTransportPeer,
    #[error("malformed session hello")]
    MalformedHello,
    #[error("session proof invalid")]
    SessionProofInvalid,
    #[error("delegation rejected: {0}")]
    Delegation(#[source] ChainFault),
    #[error("action not covered by the presented authority")]
    ActionNotCovered,
    #[error("this listener does not serve the admitted action")]
    ActionNotOffered,
    #[error("service capacity exhausted")]
    CapacityExhausted,
    #[error("invalid secure-channel facts")]
    InvalidSecureChannel,
    #[error("secure-channel identity does not match the authenticated carrier")]
    SecureChannelIdentityMismatch,
    #[error("claimed subject is not the secure-channel peer or its attested master")]
    SubjectNotSecurePeer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ChainFault {
    #[error("no delegation presented")]
    Empty,
    #[error("delegation depth exceeded")]
    DepthExceeded,
    #[error("certificate signature invalid")]
    BadSignature,
    #[error("no locally accepted root")]
    UntrustedRoot,
    #[error("broken delegation link")]
    BrokenLink,
    #[error("child does not attenuate its parent")]
    NotAttenuated,
    #[error("certificate revoked")]
    Revoked,
    #[error("certificate not yet valid")]
    NotYetValid,
    #[error("certificate expired")]
    Expired,
    #[error("leaf subject does not match the session subject")]
    SubjectMismatch,
}

pub mod limit_ceilings {
    pub const HELLO_BYTES: u32 = 8_192;
    pub const REPLY_BYTES: u32 = 2_048;
    pub const CERTIFICATES: u16 = 8;
    pub const CERTIFICATE_BYTES: u32 = 4_096;
    pub const DELEGATION_DEPTH: u16 = 8;
    pub const DEADLINE_MS: u32 = 30_000;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeLimits {
    pub max_hello_bytes: u32,
    pub max_reply_bytes: u32,
    pub max_certificates: u16,
    pub max_certificate_bytes: u32,
    pub max_delegation_depth: u16,
    pub deadline_ms: u32,
}

impl HandshakeLimits {
    pub fn clamped(self) -> Self {
        Self {
            max_hello_bytes: self.max_hello_bytes.min(limit_ceilings::HELLO_BYTES),
            max_reply_bytes: self.max_reply_bytes.min(limit_ceilings::REPLY_BYTES),
            max_certificates: self.max_certificates.min(limit_ceilings::CERTIFICATES),
            max_certificate_bytes: self
                .max_certificate_bytes
                .min(limit_ceilings::CERTIFICATE_BYTES),
            max_delegation_depth: self
                .max_delegation_depth
                .min(limit_ceilings::DELEGATION_DEPTH),
            deadline_ms: self.deadline_ms.min(limit_ceilings::DEADLINE_MS),
        }
    }
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        Self {
            max_hello_bytes: 2_048,
            max_reply_bytes: 512,
            max_certificates: 4,
            max_certificate_bytes: 2_048,
            max_delegation_depth: 4,
            deadline_ms: 10_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_clamp_to_the_ceilings() {
        let greedy = HandshakeLimits {
            max_hello_bytes: u32::MAX,
            max_reply_bytes: u32::MAX,
            max_certificates: u16::MAX,
            max_certificate_bytes: u32::MAX,
            max_delegation_depth: u16::MAX,
            deadline_ms: u32::MAX,
        }
        .clamped();
        assert_eq!(greedy.max_hello_bytes, limit_ceilings::HELLO_BYTES);
        assert_eq!(greedy.max_reply_bytes, limit_ceilings::REPLY_BYTES);
        assert_eq!(greedy.max_certificates, limit_ceilings::CERTIFICATES);
        assert_eq!(
            greedy.max_certificate_bytes,
            limit_ceilings::CERTIFICATE_BYTES
        );
        assert_eq!(
            greedy.max_delegation_depth,
            limit_ceilings::DELEGATION_DEPTH
        );
        assert_eq!(greedy.deadline_ms, limit_ceilings::DEADLINE_MS);
    }

    #[test]
    fn defaults_sit_inside_the_ceilings() {
        let defaults = HandshakeLimits::default();
        assert_eq!(defaults, defaults.clamped());
    }
}
