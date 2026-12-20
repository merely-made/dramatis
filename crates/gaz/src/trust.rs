use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofMethod {
    Signature,
    DidAuth,
    BackClaim,
    OutOfBand,
    Other(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustState {
    #[default]
    Unverified,
    Pinned {
        first_seen_ms: u64,
    },
    Verified {
        method: ProofMethod,
        at_ms: u64,
    },
    Mismatched {
        noticed_ms: u64,
    },
    Revoked {
        at_ms: u64,
    },
}

impl TrustState {
    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Pinned { .. } | Self::Verified { .. })
    }

    pub fn is_alarming(&self) -> bool {
        matches!(self, Self::Mismatched { .. } | Self::Revoked { .. })
    }

    pub fn is_usable(&self) -> bool {
        !self.is_alarming()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_honest() {
        assert_eq!(TrustState::default(), TrustState::Unverified);
        assert!(!TrustState::default().is_trusted());
        assert!(TrustState::default().is_usable());
    }

    #[test]
    fn pinned_and_verified_are_trusted() {
        assert!(TrustState::Pinned { first_seen_ms: 1 }.is_trusted());
        assert!(
            TrustState::Verified {
                method: ProofMethod::BackClaim,
                at_ms: 1,
            }
            .is_trusted()
        );
    }

    #[test]
    fn mismatch_and_revocation_are_alarming_and_unusable() {
        let mismatched = TrustState::Mismatched { noticed_ms: 5 };
        let revoked = TrustState::Revoked { at_ms: 5 };
        for state in [mismatched, revoked] {
            assert!(state.is_alarming());
            assert!(!state.is_usable());
            assert!(!state.is_trusted());
        }
    }

    #[test]
    fn serde_round_trips_with_a_custom_method() {
        let state = TrustState::Verified {
            method: ProofMethod::Other("standing".into()),
            at_ms: 42,
        };
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<TrustState>(&json).unwrap(), state);
    }
}
