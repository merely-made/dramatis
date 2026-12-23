use custody_wire::contract::UnassociatedAction;

use super::*;

impl RemoteHost {
    pub(super) fn vault_unassociated_key(&self, owner: &str) -> Result<[u8; 32], CustodyRefusal> {
        let action = UnassociatedAction::Create {
            owner: owner.into(),
        };
        let Answer::PublicKey { key, .. } = self.call(Operation::Unassociated { action }, PROMPTED)?
        else {
            return Err(unexpected());
        };
        Ok(key)
    }

    pub(super) fn vault_unassociated_sign(
        &self,
        owner: &str,
        public_key: [u8; 32],
        message: &[u8],
    ) -> Result<[u8; 64], CustodyRefusal> {
        let action = UnassociatedAction::Sign {
            owner: owner.into(),
            public_key: Bytes(public_key.to_vec()),
            message: Bytes(message.to_vec()),
        };
        let Answer::Signature {
            public_key: signer,
            signature,
            ..
        } = self.call(Operation::Unassociated { action }, PROMPTED)?
        else {
            return Err(unexpected());
        };
        if signer != public_key {
            return Err(unexpected());
        }
        verify(&public_key, &signature, message)?;
        Ok(signature)
    }
}
