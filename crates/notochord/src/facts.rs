#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    Memory,
    Iroh,
    Reticulum,
    Other,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngressFacts {
    pub local_interface: Option<u64>,
    pub shared_link: Option<[u8; 16]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionFacts {
    pub protocol: Vec<u8>,
    pub transport: CarrierKind,
    pub authenticated_initiator: Option<[u8; 32]>,
    pub ingress: IngressFacts,
}

impl SessionFacts {
    pub fn new(protocol: impl Into<Vec<u8>>, transport: CarrierKind) -> Self {
        Self {
            protocol: protocol.into(),
            transport,
            authenticated_initiator: None,
            ingress: IngressFacts::default(),
        }
    }

    pub fn authenticated(
        protocol: impl Into<Vec<u8>>,
        transport: CarrierKind,
        initiator: [u8; 32],
    ) -> Self {
        Self {
            authenticated_initiator: Some(initiator),
            ..Self::new(protocol, transport)
        }
    }

    pub fn with_ingress(
        mut self,
        local_interface: Option<u64>,
        shared_link: Option<[u8; 16]>,
    ) -> Self {
        self.ingress = IngressFacts {
            local_interface,
            shared_link,
        };
        self
    }

    pub fn proof_binding(&self) -> ProofBinding {
        ProofBinding {
            protocol: self.protocol.clone(),
            initiator_transport_identity: self.authenticated_initiator,
            shared_link: self.ingress.shared_link,
        }
    }

    pub fn secure_proof_binding(&self, channel: &SecureChannelFacts) -> SecureProofBinding {
        self.proof_binding().with_secure_channel(channel.clone())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProofBinding {
    pub protocol: Vec<u8>,
    pub initiator_transport_identity: Option<[u8; 32]>,
    pub shared_link: Option<[u8; 16]>,
}

impl ProofBinding {
    pub fn initiator(
        protocol: impl Into<Vec<u8>>,
        local_transport_identity: Option<[u8; 32]>,
        shared_link: Option<[u8; 16]>,
    ) -> Self {
        Self {
            protocol: protocol.into(),
            initiator_transport_identity: local_transport_identity,
            shared_link,
        }
    }

    pub fn with_secure_channel(self, secure_channel: SecureChannelFacts) -> SecureProofBinding {
        SecureProofBinding {
            carrier: self,
            secure_channel,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecureChannelFacts {
    pub profile: Vec<u8>,
    pub version: u16,
    pub handshake_hash: Vec<u8>,
    pub initiator: [u8; 32],
    pub responder: [u8; 32],
    pub protocol: Vec<u8>,
}

impl SecureChannelFacts {
    pub fn new(
        profile: impl Into<Vec<u8>>,
        version: u16,
        handshake_hash: impl Into<Vec<u8>>,
        initiator: [u8; 32],
        responder: [u8; 32],
        protocol: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            profile: profile.into(),
            version,
            handshake_hash: handshake_hash.into(),
            initiator,
            responder,
            protocol: protocol.into(),
        }
    }

    pub fn is_valid(&self) -> bool {
        !self.profile.is_empty()
            && self.profile.len() <= 128
            && self.version != 0
            && matches!(self.handshake_hash.len(), 32 | 64)
            && !self.protocol.is_empty()
            && self.protocol.len() <= 255
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecureProofBinding {
    pub carrier: ProofBinding,
    pub secure_channel: SecureChannelFacts,
}

impl SecureProofBinding {
    pub fn is_valid(&self) -> bool {
        self.secure_channel.is_valid()
            && !self.carrier.protocol.is_empty()
            && self.carrier.protocol.len() <= 255
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureIdentityPolicy {
    MatchCarrierWhenPresent,
    AttestedApplication,
    BoundChannelApplicationProof,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_roles_derive_the_same_binding_on_an_authenticated_carrier() {
        let initiator_key = [7u8; 32];
        let link = [3u8; 16];

        let responder =
            SessionFacts::authenticated(b"p".to_vec(), CarrierKind::Iroh, initiator_key)
                .with_ingress(Some(41), Some(link))
                .proof_binding();
        let initiator = ProofBinding::initiator(b"p".to_vec(), Some(initiator_key), Some(link));

        assert_eq!(responder, initiator);
    }

    #[test]
    fn the_local_interface_never_reaches_the_binding() {
        let facts = SessionFacts::new(b"p".to_vec(), CarrierKind::Reticulum)
            .with_ingress(Some(9), Some([1; 16]));
        let other_interface = SessionFacts::new(b"p".to_vec(), CarrierKind::Reticulum)
            .with_ingress(Some(1_000), Some([1; 16]));

        assert_ne!(facts.ingress, other_interface.ingress);
        assert_eq!(
            facts.proof_binding(),
            other_interface.proof_binding(),
            "a purely local number cannot change what gets signed"
        );
    }
}
