use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, expect_signature, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall};

fn expect_key(answer: CustodyAnswer) -> Result<[u8; 32], CustodyClientError> {
    match answer {
        CustodyAnswer::UnassociatedKey { public_key } => Ok(public_key),
        other => Err(mismatch("unassociated_key", &other)),
    }
}

fn sign(public_key: [u8; 32], message: Vec<u8>) -> CustodyCall {
    CustodyCall::UnassociatedSign {
        public_key,
        message,
    }
}

impl CustodyClient {
    pub async fn unassociated_key(&mut self) -> Result<[u8; 32], CustodyClientError> {
        expect_key(self.call(CustodyCall::UnassociatedKey).await?)
    }

    pub async fn unassociated_sign(
        &mut self,
        public_key: [u8; 32],
        message: Vec<u8>,
    ) -> Result<([u8; 32], Vec<u8>), CustodyClientError> {
        expect_signature(self.call(sign(public_key, message)).await?)
    }
}

impl BlockingCustodyClient {
    pub fn unassociated_key(&mut self) -> Result<[u8; 32], CustodyClientError> {
        expect_key(self.call(CustodyCall::UnassociatedKey)?)
    }

    pub fn unassociated_sign(
        &mut self,
        public_key: [u8; 32],
        message: Vec<u8>,
    ) -> Result<([u8; 32], Vec<u8>), CustodyClientError> {
        expect_signature(self.call(sign(public_key, message))?)
    }
}
