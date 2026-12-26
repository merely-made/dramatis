use super::*;
use crate::custody::{SharedKeyAct, SharedKeyState};

impl CustodyIdentity {
    /// Looks at, makes, brings in or chooses a key that all the persona's machines use.
    pub fn shared_key(&self, salt: &[u8], act: SharedKeyAct) -> Result<SharedKeyState, IdentityError> {
        self.pending()?;
        let salt = salt.to_vec();
        self.ask(move |client| client.shared_key(salt, act))
            .map_err(identity_error)
    }

    /// The main key vouches only for keys it derived, so a shared key's public half comes from custody.
    pub(super) fn shared_public_key(&self, salt: &[u8]) -> Result<Ed25519PublicKey, IdentityError> {
        let state = self.shared_key(salt, SharedKeyAct::Look)?;
        let key = state.public_key.ok_or_else(|| {
            IdentityError::DerivationFailed("this machine has not been passed that key yet".into())
        })?;
        Ed25519PublicKey::from_bytes(&key)
    }
}
