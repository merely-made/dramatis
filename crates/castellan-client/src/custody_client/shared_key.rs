use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall, SharedKeyAct, SharedKeyState};

fn expect_state(answer: CustodyAnswer) -> Result<SharedKeyState, CustodyClientError> {
    match answer {
        CustodyAnswer::SharedKey(state) => Ok(state),
        other => Err(mismatch("shared_key", &other)),
    }
}

impl CustodyClient {
    pub async fn shared_key(
        &mut self,
        salt: Vec<u8>,
        act: SharedKeyAct,
    ) -> Result<SharedKeyState, CustodyClientError> {
        expect_state(self.call(CustodyCall::SharedKey { salt, act }).await?)
    }
}

impl BlockingCustodyClient {
    pub fn shared_key(
        &mut self,
        salt: Vec<u8>,
        act: SharedKeyAct,
    ) -> Result<SharedKeyState, CustodyClientError> {
        expect_state(self.call(CustodyCall::SharedKey { salt, act })?)
    }
}
