use std::collections::BTreeSet;

use insigne::delegation::CapabilityScope;

use super::DeviceId;

pub const DEVICE_AUTHORITY_DOMAIN: &str = "mere.device";

pub const DEVICE_SCOPE_PATH: &str = "/";

pub const ACTION_IDENTITY_ACT: &str = "identity.act";
pub const ACTION_PRIVATE_READ: &str = "private.read";
pub const ACTION_TRANSPORT_EGRESS: &str = "transport.egress";

pub const ACTION_SSH_LOGIN: &str = "ssh.login";
pub const ACTION_SSH_PTY: &str = "ssh.pty";
pub const ACTION_SSH_AGENT_FORWARD: &str = "ssh.agent-forward";
pub const ACTION_SSH_PORT_FORWARD: &str = "ssh.port-forward";

pub fn is_persona_scoped_action(action: &str) -> bool {
    matches!(action, ACTION_IDENTITY_ACT | ACTION_PRIVATE_READ)
}

pub fn partition_actions<'a, I>(actions: I) -> (Vec<&'a str>, Vec<&'a str>)
where
    I: IntoIterator<Item = &'a str>,
{
    actions
        .into_iter()
        .partition(|action| !is_persona_scoped_action(action))
}

pub fn device_capability_scope<I, S>(device: DeviceId, actions: I) -> CapabilityScope
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    CapabilityScope {
        domain: DEVICE_AUTHORITY_DOMAIN.to_string(),
        resource: device.as_uuid().as_bytes().to_vec(),
        path_prefix: DEVICE_SCOPE_PATH.to_string(),
        actions: actions.into_iter().map(Into::into).collect::<BTreeSet<_>>(),
    }
}

#[cfg(test)]
mod tests {
    use insigne::delegation::path_covers;

    use super::*;

    fn device() -> DeviceId {
        DeviceId::from_uuid(uuid::Uuid::from_u128(0x2026_0812))
    }

    #[test]
    fn a_device_scope_is_well_formed() {
        let scope = device_capability_scope(device(), [ACTION_TRANSPORT_EGRESS]);
        assert!(scope.attenuates(&scope));
    }

    #[test]
    fn dropping_an_action_attenuates() {
        let parent =
            device_capability_scope(device(), [ACTION_IDENTITY_ACT, ACTION_TRANSPORT_EGRESS]);
        let child = device_capability_scope(device(), [ACTION_TRANSPORT_EGRESS]);
        assert!(child.attenuates(&parent));
        assert!(!parent.attenuates(&child));
    }

    #[test]
    fn a_different_device_never_attenuates() {
        let parent = device_capability_scope(device(), [ACTION_TRANSPORT_EGRESS]);
        let other = device_capability_scope(DeviceId::new(), [ACTION_TRANSPORT_EGRESS]);
        assert!(!other.attenuates(&parent));
    }

    #[test]
    fn a_foreign_domain_never_attenuates() {
        let parent = device_capability_scope(device(), [ACTION_TRANSPORT_EGRESS]);
        let mut impostor = parent.clone();
        impostor.domain = "moot".into();
        assert!(!impostor.attenuates(&parent));
    }

    #[test]
    fn the_device_scope_path_is_a_leaf_not_a_root() {
        assert!(path_covers(DEVICE_SCOPE_PATH, DEVICE_SCOPE_PATH));
        assert!(!path_covers(DEVICE_SCOPE_PATH, "/anything"));
    }

    #[test]
    fn only_acting_and_private_reading_belong_to_a_persona() {
        assert!(is_persona_scoped_action(ACTION_IDENTITY_ACT));
        assert!(is_persona_scoped_action(ACTION_PRIVATE_READ));
        assert!(!is_persona_scoped_action(ACTION_TRANSPORT_EGRESS));
        assert!(!is_persona_scoped_action(ACTION_SSH_LOGIN));
    }

    #[test]
    fn an_unknown_action_is_device_scoped() {
        assert!(!is_persona_scoped_action("something.new"));
    }

    #[test]
    fn partitioning_splits_device_actions_from_persona_actions() {
        let (device, persona) = partition_actions([
            ACTION_TRANSPORT_EGRESS,
            ACTION_IDENTITY_ACT,
            ACTION_SSH_LOGIN,
            ACTION_PRIVATE_READ,
        ]);
        assert_eq!(device, [ACTION_TRANSPORT_EGRESS, ACTION_SSH_LOGIN]);
        assert_eq!(persona, [ACTION_IDENTITY_ACT, ACTION_PRIVATE_READ]);
    }

    #[test]
    fn a_station_partitions_to_device_actions_only() {
        let (device, persona) = partition_actions([ACTION_TRANSPORT_EGRESS]);
        assert_eq!(device, [ACTION_TRANSPORT_EGRESS]);
        assert!(persona.is_empty());
    }
}
