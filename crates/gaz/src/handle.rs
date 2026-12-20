use serde::{Deserialize, Serialize};

use crate::trust::TrustState;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandleKind {
    Acct,
    Did,
    Nostr,
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handle {
    pub kind: HandleKind,
    pub value: String,
    pub binding: TrustState,
}

impl Handle {
    pub fn new(kind: HandleKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
            binding: TrustState::Unverified,
        }
    }

    pub fn acct(value: impl Into<String>) -> Self {
        Self::new(HandleKind::Acct, value)
    }

    pub fn with_binding(mut self, binding: TrustState) -> Self {
        self.binding = binding;
        self
    }

    pub fn normalized(&self) -> String {
        let lowered = self.value.trim().to_lowercase();
        lowered
            .strip_prefix("acct:")
            .unwrap_or(&lowered)
            .to_string()
    }

    pub fn matches(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        let query = query.strip_prefix("acct:").unwrap_or(&query);
        self.normalized() == query
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_folds_case_and_the_acct_scheme() {
        let handle = Handle::acct("acct:Alice@Example.Org");
        assert_eq!(handle.normalized(), "alice@example.org");
    }

    #[test]
    fn matching_works_from_either_side_of_the_scheme() {
        let handle = Handle::acct("acct:alice@example.org");
        assert!(handle.matches("alice@example.org"));
        assert!(handle.matches("ACCT:Alice@Example.org"));
        assert!(!handle.matches("bob@example.org"));
    }

    #[test]
    fn unknown_schemes_are_left_alone_apart_from_case() {
        let handle = Handle::new(HandleKind::Other("matrix".into()), "@alice:Server.Net");
        assert_eq!(handle.normalized(), "@alice:server.net");
    }

    #[test]
    fn a_fresh_handle_is_unverified() {
        assert_eq!(
            Handle::acct("alice@example.org").binding,
            TrustState::Unverified
        );
    }

    #[test]
    fn serde_round_trips() {
        let handle = Handle::new(HandleKind::Did, "did:web:example.org")
            .with_binding(TrustState::Pinned { first_seen_ms: 9 });
        let json = serde_json::to_string(&handle).unwrap();
        assert_eq!(serde_json::from_str::<Handle>(&json).unwrap(), handle);
    }
}
