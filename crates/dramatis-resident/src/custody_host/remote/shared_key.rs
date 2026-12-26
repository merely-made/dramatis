use castellan_client::custody::{SharedKeyAct, SharedKeyState};
use custody_wire::contract::{self, SharedKeyEntry, SharedKeyOutcome};

use super::*;

pub(in crate::custody_host) fn wire_act(act: &SharedKeyAct) -> contract::SharedKeyAct {
    match act {
        SharedKeyAct::Look => contract::SharedKeyAct::Look {},
        SharedKeyAct::Make => contract::SharedKeyAct::Make {},
        SharedKeyAct::Bring { key } => contract::SharedKeyAct::Bring {
            secret: Secret::copy_from(key.expose()),
        },
        SharedKeyAct::Choose { public_key } => contract::SharedKeyAct::Choose {
            public_key: Bytes(public_key.to_vec()),
        },
    }
}

impl RemoteHost {
    pub(super) fn vault_shared_key(
        &self,
        profile: Option<&ProfileId>,
        salt: &[u8],
        act: &SharedKeyAct,
    ) -> Result<SharedKeyState, CustodyRefusal> {
        let operation = Operation::SharedKey {
            profile: profile.map(|profile| profile.0.clone()),
            salt: Bytes(salt.to_vec()),
            act: wire_act(act),
        };
        match self.call(operation, PROMPTED)? {
            Answer::SharedKey { public_key, rivals } => Ok(SharedKeyState { public_key, rivals }),
            _ => Err(unexpected()),
        }
    }

    pub(super) fn wallet_shared_keys(
        &self,
        persona: PersonaId,
    ) -> Result<Vec<SharedKeyEntry>, CustodyRefusal> {
        let persona = persona.as_uuid().to_string();
        match self.call(Operation::SharedKeys { persona }, PROMPTED)? {
            Answer::SharedKeys { keys } => Ok(keys),
            _ => Err(unexpected()),
        }
    }

    pub(super) fn wallet_take_shared_key(
        &self,
        persona: PersonaId,
        copy: &[u8],
    ) -> Result<SharedKeyOutcome, CustodyRefusal> {
        let operation = Operation::TakeSharedKey {
            persona: persona.as_uuid().to_string(),
            copy: Bytes(copy.to_vec()),
        };
        match self.call(operation, PROMPTED)? {
            Answer::SharedKeyTaken { outcome } => Ok(outcome),
            _ => Err(unexpected()),
        }
    }
}
