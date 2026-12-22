use super::*;

impl CustodyIdentity {
    pub fn unassociated_key(&self) -> Result<[u8; 32], IdentityError> {
        self.pending()?;
        self.ask(|client| client.unassociated_key())
            .map_err(identity_error)
    }

    pub fn unassociated_sign(
        &self,
        public_key: [u8; 32],
        message: &[u8],
    ) -> Result<[u8; 64], IdentityError> {
        self.pending()?;
        let message = message.to_vec();
        let (signer, signature) = self
            .ask(move |client| client.unassociated_sign(public_key, message))
            .map_err(identity_error)?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| {
            IdentityError::DerivationFailed("djinn's signature is not 64 bytes".into())
        })?;
        if signer != public_key {
            return Err(IdentityError::DerivationFailed(
                "djinn signed with another key".into(),
            ));
        }
        Ok(signature)
    }
}
