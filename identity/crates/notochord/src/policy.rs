use std::collections::{BTreeMap, BTreeSet};

use insigne::delegation::path_covers;
use serde::{Deserialize, Serialize};

use crate::chain::{RevocationLedger, TrustedRoot, check_links};
use crate::facts::SessionFacts;
use crate::types::{
    DenyReason, HandshakeLimits, NetworkId, ProfileRef, SECURE_WIRE_VERSION,
    SUPPORTED_WIRE_VERSION, SessionClaims, SessionDecision, TrafficClass,
};

pub const POLICY_VERSION: u16 = 2;

pub(crate) enum Proof<'a> {
    Ordinary,
    Secure,
    Place(insigne::delegation::PlaceLink<'a>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceAccess {
    Disabled,
    Public,
    MemberOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRule {
    pub access: ServiceAccess,
    pub domain: String,
    pub actions: BTreeSet<String>,
    pub require_transport_identity: bool,
    pub max_sessions: Option<u32>,
}

impl ServiceRule {
    pub fn new<I, A>(
        access: ServiceAccess,
        domain: impl Into<String>,
        actions: I,
        require_transport_identity: bool,
        max_sessions: Option<u32>,
    ) -> Self
    where
        I: IntoIterator<Item = A>,
        A: Into<String>,
    {
        Self {
            access,
            domain: domain.into(),
            actions: actions.into_iter().map(Into::into).collect(),
            require_transport_identity,
            max_sessions,
        }
    }

    pub fn offers(&self, action: &crate::RequestedAction) -> bool {
        self.domain == action.domain && self.actions.contains(&action.action)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitPolicy {
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryPolicy {
    pub announce: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LocalNetworkPolicy {
    pub version: u16,
    pub network: NetworkId,
    pub accepted_profiles: Vec<ProfileRef>,
    pub trusted_roots: Vec<TrustedRoot>,
    pub discovery: DiscoveryPolicy,
    pub services: BTreeMap<String, ServiceRule>,
    pub transit: TransitPolicy,
    pub limits: HandshakeLimits,
}

impl LocalNetworkPolicy {
    pub fn closed(network: NetworkId) -> Self {
        Self {
            version: POLICY_VERSION,
            network,
            accepted_profiles: Vec::new(),
            trusted_roots: Vec::new(),
            discovery: DiscoveryPolicy::default(),
            services: BTreeMap::new(),
            transit: TransitPolicy::default(),
            limits: HandshakeLimits::default(),
        }
    }

    pub fn permits_transit(&self) -> bool {
        self.transit.enabled
    }

    pub fn permits_discovery(&self) -> bool {
        self.discovery.announce
    }

    fn accepts_profile(&self, profile: &ProfileRef) -> bool {
        self.accepted_profiles
            .iter()
            .any(|accepted| accepted.id == profile.id && profile.revision >= accepted.revision)
    }

    fn service_rule(&self, path: &str) -> Option<&ServiceRule> {
        self.services
            .iter()
            .filter(|(service_path, _)| path_covers(service_path, path))
            .max_by_key(|(service_path, _)| service_path.len())
            .map(|(_, rule)| rule)
    }

    pub fn evaluate(
        &self,
        facts: &SessionFacts,
        claims: &SessionClaims,
        ledger: &RevocationLedger,
        now_ms: u64,
        active_sessions: u32,
    ) -> SessionDecision {
        self.evaluate_inner(
            facts,
            claims,
            ledger,
            now_ms,
            active_sessions,
            Proof::Ordinary,
        )
    }

    pub(crate) fn evaluate_secure_proved(
        &self,
        facts: &SessionFacts,
        claims: &SessionClaims,
        ledger: &RevocationLedger,
        now_ms: u64,
        active_sessions: u32,
    ) -> SessionDecision {
        self.evaluate_inner(
            facts,
            claims,
            ledger,
            now_ms,
            active_sessions,
            Proof::Secure,
        )
    }

    pub(crate) fn evaluate_inner(
        &self,
        facts: &SessionFacts,
        claims: &SessionClaims,
        ledger: &RevocationLedger,
        now_ms: u64,
        active_sessions: u32,
        proof: Proof<'_>,
    ) -> SessionDecision {
        let secure_subject_proved = matches!(proof, Proof::Secure);
        let supported = if secure_subject_proved {
            SECURE_WIRE_VERSION
        } else {
            SUPPORTED_WIRE_VERSION
        };
        if claims.wire_version != supported {
            return deny(DenyReason::UnsupportedWireVersion {
                requested: claims.wire_version,
                supported,
            });
        }
        if claims.network != self.network {
            return deny(DenyReason::UnknownNetwork);
        }
        if !self.accepts_profile(&claims.profile) {
            return deny(DenyReason::ProfileNotAccepted);
        }
        if claims.class == TrafficClass::Transit {
            return deny(DenyReason::TransitNotASession);
        }

        let Some(rule) = self.service_rule(&claims.action.path) else {
            return deny(DenyReason::ServiceNotOffered);
        };
        if rule.access == ServiceAccess::Disabled {
            return deny(DenyReason::ServiceNotOffered);
        }
        if !rule.offers(&claims.action) {
            return deny(DenyReason::ActionNotOffered);
        }
        let place = match proof {
            Proof::Place(link) if rule.access == ServiceAccess::MemberOnly => Some(link),
            Proof::Place(_) => return deny(DenyReason::ServiceNotOffered),
            _ => None,
        };
        if (rule.require_transport_identity || place.is_some())
            && facts.authenticated_initiator.is_none()
        {
            return deny(DenyReason::TransportIdentityRequired);
        }
        if !secure_subject_proved
            && let Some(initiator) = facts.authenticated_initiator
            && initiator != claims.subject
        {
            return deny(DenyReason::SubjectNotTransportPeer);
        }

        if rule.access == ServiceAccess::MemberOnly {
            let depth = self
                .limits
                .max_delegation_depth
                .min(self.limits.max_certificates);
            let leaf = match check_links(
                &claims.delegations,
                claims.subject,
                &self.trusted_roots,
                ledger,
                depth,
                now_ms,
                place,
            ) {
                Ok(leaf) => leaf.certificate(),
                Err(fault) => return deny(DenyReason::Delegation(fault)),
            };
            let covered = leaf.scope.domain == claims.action.domain
                && leaf.scope.resource == claims.network.0
                && leaf.covers(&claims.action.path, &claims.action.action, now_ms);
            if !covered {
                return deny(DenyReason::ActionNotCovered);
            }
        }

        if let Some(max_sessions) = rule.max_sessions
            && active_sessions >= max_sessions
        {
            return deny(DenyReason::CapacityExhausted);
        }

        SessionDecision::Accept {
            class: claims.class,
        }
    }
}

fn deny(reason: DenyReason) -> SessionDecision {
    SessionDecision::Deny { reason }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ChainFault;

    #[test]
    fn a_closed_policy_offers_nothing_but_stays_evaluable() {
        let policy = LocalNetworkPolicy::closed(NetworkId([1; 32]));
        assert!(!policy.permits_transit());
        assert!(!policy.permits_discovery());
        assert!(policy.services.is_empty());
    }

    #[test]
    fn a_service_rule_owns_slash_bounded_children_but_not_a_neighbour() {
        let mut policy = LocalNetworkPolicy::closed(NetworkId([1; 32]));
        policy.services.insert(
            "/services/knot-publish".into(),
            ServiceRule::new(ServiceAccess::MemberOnly, "mere.knot", ["read"], true, None),
        );
        policy.services.insert(
            "/services/knot-publish/special".into(),
            ServiceRule::new(
                ServiceAccess::MemberOnly,
                "mere.knot",
                ["read"],
                true,
                Some(7),
            ),
        );

        let parent = policy
            .service_rule("/services/knot-publish/a")
            .expect("the base service owns a publication child");
        let special = policy
            .service_rule("/services/knot-publish/special/history")
            .expect("the narrow service rule wins");
        assert_eq!(parent.max_sessions, None);
        assert_eq!(special.max_sessions, Some(7));
        assert!(
            policy
                .service_rule("/services/knot-publish-private/a")
                .is_none()
        );
    }

    #[test]
    fn used_chain_fault_variant_is_reachable_for_empty_chains() {
        assert_eq!(
            format!("{}", DenyReason::Delegation(ChainFault::Empty)),
            "delegation rejected: no delegation presented"
        );
    }
}
