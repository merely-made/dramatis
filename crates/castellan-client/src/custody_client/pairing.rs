use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall, PairingCall, PairingMade};

fn expect_made(answer: CustodyAnswer) -> Result<PairingMade, CustodyClientError> {
    match answer {
        CustodyAnswer::Pairing(made) => Ok(made),
        other => Err(mismatch("a pairing step", &other)),
    }
}

impl CustodyClient {
    pub async fn pairing(&mut self, step: PairingCall) -> Result<PairingMade, CustodyClientError> {
        expect_made(self.call(CustodyCall::Pairing(step)).await?)
    }
}

impl BlockingCustodyClient {
    pub fn pairing(&mut self, step: PairingCall) -> Result<PairingMade, CustodyClientError> {
        expect_made(self.call(CustodyCall::Pairing(step))?)
    }
}
