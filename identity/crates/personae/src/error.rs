use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid Ed25519 public key bytes")]
    InvalidPublicKey,

    #[error("invalid Ed25519 signature bytes")]
    InvalidSignature,

    #[error("key derivation failed: {0}")]
    DerivationFailed(String),

    #[error("identity backend error: {0}")]
    Backend(String),

    #[error("the vault is locked")]
    Locked,

    #[error("this profile holds no master key")]
    NoMaster,
}
