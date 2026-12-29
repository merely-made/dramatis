use insigne::DerivedKeyAttestation;
use insigne::delegation::SignedDelegationCertificate;
use personae::{Ed25519PublicKey, Ed25519Signature, IdentityProvider};
use serde::{Deserialize, Serialize};

use crate::chain::RevocationLedger;
use crate::facts::{ProofBinding, SecureChannelFacts, SecureProofBinding, SessionFacts};
use crate::policy::LocalNetworkPolicy;
use crate::types::{
    DenyReason, HandshakeLimits, NetworkId, ProfileRef, RequestedAction, SECURE_WIRE_VERSION,
    SUPPORTED_WIRE_VERSION, SessionClaims, SessionDecision, TrafficClass,
};

const SESSION_SIGNING_SALT: &[u8] = b"mere/network-policy/session-signer/v1";

pub fn network_session_signing_salt(network: &NetworkId) -> Vec<u8> {
    let mut salt = SESSION_SIGNING_SALT.to_vec();
    salt.extend_from_slice(&network.0);
    salt
}
const TRANSCRIPT_DOMAIN: &[u8] = b"mere/network-policy/session-transcript/v1";
const SECURE_TRANSCRIPT_DOMAIN: &[u8] = b"mere/network-policy/secure-session-transcript/v2";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHello {
    pub version: u16,
    pub network: NetworkId,
    pub profile: ProfileRef,
    pub action: RequestedAction,
    pub class: TrafficClass,
    pub nonce: [u8; 32],
    pub subject: [u8; 32],
    pub session_signer: DerivedKeyAttestation,
    pub delegations: Vec<SignedDelegationCertificate>,
    pub transcript_signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionReply {
    Accept {
        session_id: [u8; 32],
        class: TrafficClass,
        limits: HandshakeLimits,
        profile_revision: u32,
    },
    Reject {
        reason: DenyReason,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeError {
    #[error("identity provider could not derive the session signer")]
    Identity,
    #[error("handshake frame could not be encoded or decoded")]
    Codec,
    #[error("handshake frame exceeds its configured bound")]
    TooLarge,
    #[error("invalid secure-channel proof binding")]
    InvalidBinding,
}

impl SessionHello {
    #[allow(clippy::too_many_arguments)]
    pub fn issue<P: IdentityProvider>(
        provider: &P,
        network: NetworkId,
        profile: ProfileRef,
        action: RequestedAction,
        class: TrafficClass,
        nonce: [u8; 32],
        binding: &ProofBinding,
        delegations: Vec<SignedDelegationCertificate>,
    ) -> Result<Self, HandshakeError> {
        Self::issue_under(
            provider,
            SESSION_SIGNING_SALT,
            network,
            profile,
            action,
            class,
            nonce,
            binding,
            delegations,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_network_bound<P: IdentityProvider>(
        provider: &P,
        network: NetworkId,
        profile: ProfileRef,
        action: RequestedAction,
        class: TrafficClass,
        nonce: [u8; 32],
        binding: &ProofBinding,
        delegations: Vec<SignedDelegationCertificate>,
    ) -> Result<Self, HandshakeError> {
        Self::issue_under(
            provider,
            &network_session_signing_salt(&network),
            network,
            profile,
            action,
            class,
            nonce,
            binding,
            delegations,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_under<P: IdentityProvider>(
        provider: &P,
        salt: &[u8],
        network: NetworkId,
        profile: ProfileRef,
        action: RequestedAction,
        class: TrafficClass,
        nonce: [u8; 32],
        binding: &ProofBinding,
        delegations: Vec<SignedDelegationCertificate>,
        secure_channel: Option<&SecureChannelFacts>,
    ) -> Result<Self, HandshakeError> {
        let session_signer = provider
            .attest_derived_key(salt)
            .map_err(|_| HandshakeError::Identity)?;
        let mut hello = Self {
            version: if secure_channel.is_some() {
                SECURE_WIRE_VERSION
            } else {
                SUPPORTED_WIRE_VERSION
            },
            network,
            profile,
            action,
            class,
            nonce,
            subject: provider.master_public_key().to_bytes(),
            session_signer,
            delegations,
            transcript_signature: Vec::new(),
        };
        let message = match secure_channel {
            Some(channel) => secure_transcript(
                &hello,
                &binding.clone().with_secure_channel(channel.clone()),
            ),
            None => transcript(&hello, binding),
        };
        let (_, signature) = provider
            .sign_derived(salt, &message)
            .map_err(|_| HandshakeError::Identity)?;
        hello.transcript_signature = signature.to_vec();
        Ok(hello)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_secure<P: IdentityProvider>(
        provider: &P,
        network: NetworkId,
        profile: ProfileRef,
        action: RequestedAction,
        class: TrafficClass,
        nonce: [u8; 32],
        binding: &SecureProofBinding,
        delegations: Vec<SignedDelegationCertificate>,
    ) -> Result<Self, HandshakeError> {
        if !binding.is_valid() {
            return Err(HandshakeError::InvalidBinding);
        }
        Self::issue_under(
            provider,
            SESSION_SIGNING_SALT,
            network,
            profile,
            action,
            class,
            nonce,
            &binding.carrier,
            delegations,
            Some(&binding.secure_channel),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_secure_network_bound<P: IdentityProvider>(
        provider: &P,
        network: NetworkId,
        profile: ProfileRef,
        action: RequestedAction,
        class: TrafficClass,
        nonce: [u8; 32],
        binding: &SecureProofBinding,
        delegations: Vec<SignedDelegationCertificate>,
    ) -> Result<Self, HandshakeError> {
        if !binding.is_valid() {
            return Err(HandshakeError::InvalidBinding);
        }
        Self::issue_under(
            provider,
            &network_session_signing_salt(&network),
            network,
            profile,
            action,
            class,
            nonce,
            &binding.carrier,
            delegations,
            Some(&binding.secure_channel),
        )
    }

    pub fn encode(&self, limits: &HandshakeLimits) -> Result<Vec<u8>, HandshakeError> {
        let limits = limits.clamped();
        if self.delegations.len() > usize::from(limits.max_certificates) {
            return Err(HandshakeError::TooLarge);
        }
        let bytes = postcard::to_allocvec(self).map_err(|_| HandshakeError::Codec)?;
        if bytes.len() > limits.max_hello_bytes as usize {
            return Err(HandshakeError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], limits: &HandshakeLimits) -> Result<Self, HandshakeError> {
        let limits = limits.clamped();
        if bytes.len() > limits.max_hello_bytes as usize {
            return Err(HandshakeError::TooLarge);
        }
        let hello: Self = postcard::from_bytes(bytes).map_err(|_| HandshakeError::Codec)?;
        if hello.delegations.len() > usize::from(limits.max_certificates) {
            return Err(HandshakeError::TooLarge);
        }
        for signed in &hello.delegations {
            let encoded = postcard::to_allocvec(signed).map_err(|_| HandshakeError::Codec)?;
            if encoded.len() > limits.max_certificate_bytes as usize {
                return Err(HandshakeError::TooLarge);
            }
        }
        Ok(hello)
    }

    pub fn verify_proof(&self, binding: &ProofBinding) -> bool {
        self.verify_transcript(&transcript(self, binding))
    }

    pub fn verify_secure_proof(&self, binding: &SecureProofBinding) -> bool {
        self.version == SECURE_WIRE_VERSION
            && binding.is_valid()
            && self.verify_transcript(&secure_transcript(self, binding))
    }

    fn verify_transcript(&self, message: &[u8]) -> bool {
        let bound = network_session_signing_salt(&self.network);
        let Ok(signer) = self
            .session_signer
            .check(SESSION_SIGNING_SALT)
            .or_else(|_| self.session_signer.check(&bound))
        else {
            return false;
        };
        if signer.master() != &self.subject {
            return false;
        }
        let Ok(derived) = Ed25519PublicKey::from_bytes(signer.derived()) else {
            return false;
        };
        verify_signature(derived, &self.transcript_signature, message)
    }

    pub fn claims(&self) -> SessionClaims {
        SessionClaims {
            wire_version: self.version,
            network: self.network,
            profile: self.profile.clone(),
            action: self.action.clone(),
            class: self.class,
            subject: self.subject,
            delegations: self.delegations.clone(),
        }
    }

    pub fn secure_session_id(&self, binding: &SecureProofBinding) -> [u8; 32] {
        *blake3::hash(&secure_transcript(self, binding)).as_bytes()
    }

    pub fn session_id(&self, binding: &ProofBinding) -> [u8; 32] {
        *blake3::hash(&transcript(self, binding)).as_bytes()
    }
}

fn verify_signature(public_key: Ed25519PublicKey, signature: &[u8], message: &[u8]) -> bool {
    let Ok(signature) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    public_key.verify(message, &Ed25519Signature::from_bytes(&signature))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedPrincipal {
    pub subject: [u8; 32],
    pub class: TrafficClass,
    pub session_id: [u8; 32],
    pub action: RequestedAction,
}

#[derive(Debug)]
pub struct AdmittedSession<S> {
    pub stream: S,
    pub principal: AdmittedPrincipal,
    pub claims: SessionClaims,
    pub facts: SessionFacts,
    pub limits: HandshakeLimits,
}

impl<S> AdmittedSession<S> {
    pub fn into_stream(self) -> S {
        self.stream
    }
}

pub fn admit(
    policy: &LocalNetworkPolicy,
    ledger: &RevocationLedger,
    hello_bytes: &[u8],
    facts: &SessionFacts,
    now_ms: u64,
    active_sessions: u32,
) -> (Vec<u8>, Result<AdmittedPrincipal, DenyReason>) {
    admitted(
        policy,
        facts,
        hello_bytes,
        respond(policy, ledger, hello_bytes, facts, now_ms, active_sessions),
    )
}

/// Admit a two-link invitation whose member is represented by one listed
/// place machine. Use the receiver's current directory, never a dialer's claim.
pub fn admit_place(
    policy: &LocalNetworkPolicy,
    ledger: &RevocationLedger,
    hello_bytes: &[u8],
    facts: &SessionFacts,
    now_ms: u64,
    active_sessions: u32,
    link: insigne::delegation::PlaceLink<'_>,
) -> (Vec<u8>, Result<AdmittedPrincipal, DenyReason>) {
    let response = respond_using(
        policy,
        ledger,
        hello_bytes,
        facts,
        now_ms,
        active_sessions,
        crate::policy::Proof::Place(link),
    );
    admitted(policy, facts, hello_bytes, response)
}

fn admitted(
    policy: &LocalNetworkPolicy,
    facts: &SessionFacts,
    hello_bytes: &[u8],
    (reply, decision): (Vec<u8>, SessionDecision),
) -> (Vec<u8>, Result<AdmittedPrincipal, DenyReason>) {
    let outcome = match decision {
        SessionDecision::Deny { reason } => Err(reason),
        SessionDecision::Accept { class } => {
            match SessionHello::decode(hello_bytes, &policy.limits.clamped()) {
                Ok(hello) => Ok(AdmittedPrincipal {
                    subject: hello.subject,
                    class,
                    session_id: hello.session_id(&facts.proof_binding()),
                    action: hello.action.clone(),
                }),
                Err(_) => Err(DenyReason::MalformedHello),
            }
        },
    };
    (reply, outcome)
}

pub fn respond(
    policy: &LocalNetworkPolicy,
    ledger: &RevocationLedger,
    hello_bytes: &[u8],
    facts: &SessionFacts,
    now_ms: u64,
    active_sessions: u32,
) -> (Vec<u8>, SessionDecision) {
    respond_using(
        policy,
        ledger,
        hello_bytes,
        facts,
        now_ms,
        active_sessions,
        crate::policy::Proof::Ordinary,
    )
}

fn respond_using(
    policy: &LocalNetworkPolicy,
    ledger: &RevocationLedger,
    hello_bytes: &[u8],
    facts: &SessionFacts,
    now_ms: u64,
    active_sessions: u32,
    proof: crate::policy::Proof<'_>,
) -> (Vec<u8>, SessionDecision) {
    let limits = policy.limits.clamped();
    let binding = &facts.proof_binding();
    let decision = match SessionHello::decode(hello_bytes, &limits) {
        Err(_) => SessionDecision::Deny {
            reason: DenyReason::MalformedHello,
        },
        Ok(hello) => {
            if !hello.verify_proof(binding) {
                SessionDecision::Deny {
                    reason: DenyReason::SessionProofInvalid,
                }
            } else {
                match policy.evaluate_inner(
                    facts,
                    &hello.claims(),
                    ledger,
                    now_ms,
                    active_sessions,
                    proof,
                ) {
                    SessionDecision::Accept { class } => {
                        return (
                            encode_reply(&SessionReply::Accept {
                                session_id: hello.session_id(&facts.proof_binding()),
                                class,
                                limits,
                                profile_revision: policy
                                    .accepted_profiles
                                    .iter()
                                    .find(|accepted| accepted.id == hello.profile.id)
                                    .map(|accepted| accepted.revision)
                                    .unwrap_or(hello.profile.revision),
                            }),
                            SessionDecision::Accept { class },
                        );
                    },
                    denial => denial,
                }
            }
        },
    };
    let reason = match &decision {
        SessionDecision::Deny { reason } => reason.clone(),
        SessionDecision::Accept { .. } => unreachable!("accept returns above"),
    };
    (encode_reply(&SessionReply::Reject { reason }), decision)
}

fn encode_reply(reply: &SessionReply) -> Vec<u8> {
    postcard::to_allocvec(reply).unwrap_or_default()
}

impl SessionReply {
    pub fn decode(bytes: &[u8], limits: &HandshakeLimits) -> Result<Self, HandshakeError> {
        if bytes.len() > limits.clamped().max_reply_bytes as usize {
            return Err(HandshakeError::TooLarge);
        }
        postcard::from_bytes(bytes).map_err(|_| HandshakeError::Codec)
    }

    pub fn is_accept(&self) -> bool {
        matches!(self, SessionReply::Accept { .. })
    }
}

mod transcript;

use transcript::{secure_transcript, transcript};
