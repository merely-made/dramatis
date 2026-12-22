use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::carry::{
    ACTION_SSH_AGENT_FORWARD, ACTION_SSH_LOGIN, ACTION_SSH_PORT_FORWARD, ACTION_SSH_PTY,
};
use crate::vault::ProtocolKey;

pub const SSH_FACE_MOD_ID: &str = "ssh-face";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FacePolicy {
    pub principals: Vec<String>,
    pub actions: BTreeSet<String>,
    pub force_command: Option<String>,
    pub source_address: Option<String>,
}

impl FacePolicy {
    pub fn work(principal: impl Into<String>) -> Self {
        Self {
            principals: vec![principal.into()],
            actions: [
                ACTION_SSH_LOGIN,
                ACTION_SSH_PTY,
                ACTION_SSH_AGENT_FORWARD,
                ACTION_SSH_PORT_FORWARD,
            ]
            .iter()
            .map(|action| (*action).to_string())
            .collect(),
            force_command: None,
            source_address: None,
        }
    }

    pub fn research(principal: impl Into<String>) -> Self {
        Self {
            principals: vec![principal.into()],
            actions: [ACTION_SSH_LOGIN, ACTION_SSH_PTY]
                .iter()
                .map(|action| (*action).to_string())
                .collect(),
            force_command: None,
            source_address: None,
        }
    }

    pub fn burner(principal: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            principals: vec![principal.into()],
            actions: [ACTION_SSH_LOGIN.to_string()].into_iter().collect(),
            force_command: Some(command.into()),
            source_address: None,
        }
    }

    pub fn attenuates(&self, parent: &Self) -> bool {
        self.actions.is_subset(&parent.actions)
            && self
                .principals
                .iter()
                .all(|principal| parent.principals.contains(principal))
    }

    pub fn action_refs(&self) -> Vec<&str> {
        self.actions.iter().map(String::as_str).collect()
    }
}

pub fn policy_key() -> ProtocolKey {
    ProtocolKey::new(SSH_FACE_MOD_ID, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_faces_narrow_in_the_order_they_are_named() {
        let work = FacePolicy::work("markik");
        let research = FacePolicy::research("markik");
        let burner = FacePolicy::burner("markik", "uptime");

        assert!(research.attenuates(&work));
        assert!(burner.attenuates(&research));
        assert!(!work.attenuates(&research), "a face may not widen");

        assert_eq!(burner.actions.len(), 1);
        assert!(burner.actions.contains(ACTION_SSH_LOGIN));
        assert!(burner.force_command.is_some());

        assert!(!research.actions.contains(ACTION_SSH_AGENT_FORWARD));
        assert!(research.actions.contains(ACTION_SSH_PTY));
    }

    #[test]
    fn a_face_may_not_borrow_a_principal_it_was_not_given() {
        let work = FacePolicy::work("markik");
        let mut other = FacePolicy::research("markik");
        other.principals.push("root".into());
        assert!(!other.attenuates(&work));
    }
}
