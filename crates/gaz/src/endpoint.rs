use serde::{Deserialize, Serialize};

use crate::trust::TrustState;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndpointKind {
    Misfin,
    Murm,
    Gemini,
    Gopher,
    ActivityPub,
    Http,
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub kind: EndpointKind,
    pub address: String,
    pub trust: TrustState,
    pub last_used_ms: Option<u64>,
}

impl Endpoint {
    pub fn new(kind: EndpointKind, address: impl Into<String>) -> Self {
        Self {
            kind,
            address: address.into(),
            trust: TrustState::Unverified,
            last_used_ms: None,
        }
    }

    pub fn with_trust(mut self, trust: TrustState) -> Self {
        self.trust = trust;
        self
    }

    pub fn is_usable(&self) -> bool {
        self.trust.is_usable()
    }

    pub fn mark_used(&mut self, now_ms: u64) {
        if self.last_used_ms.is_none_or(|last| now_ms > last) {
            self.last_used_ms = Some(now_ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_endpoint_is_unverified_and_unused() {
        let endpoint = Endpoint::new(EndpointKind::Misfin, "alice@example.org");
        assert_eq!(endpoint.trust, TrustState::Unverified);
        assert_eq!(endpoint.last_used_ms, None);
        assert!(endpoint.is_usable());
    }

    #[test]
    fn a_revoked_endpoint_is_not_usable() {
        let endpoint = Endpoint::new(EndpointKind::Misfin, "alice@example.org")
            .with_trust(TrustState::Revoked { at_ms: 3 });
        assert!(!endpoint.is_usable());
    }

    #[test]
    fn use_marking_is_monotonic() {
        let mut endpoint = Endpoint::new(EndpointKind::Murm, "ab12");
        endpoint.mark_used(100);
        assert_eq!(endpoint.last_used_ms, Some(100));

        endpoint.mark_used(50);
        assert_eq!(
            endpoint.last_used_ms,
            Some(100),
            "a late event must not rewind"
        );

        endpoint.mark_used(150);
        assert_eq!(endpoint.last_used_ms, Some(150));
    }

    #[test]
    fn serde_round_trips_with_a_custom_kind() {
        let endpoint = Endpoint::new(EndpointKind::Other("matrix".into()), "@a:b.net");
        let json = serde_json::to_string(&endpoint).unwrap();
        assert_eq!(serde_json::from_str::<Endpoint>(&json).unwrap(), endpoint);
    }
}
