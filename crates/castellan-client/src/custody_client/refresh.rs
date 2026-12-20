use uuid::Uuid;

use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall, RefreshInstalled};

fn expect_message(answer: CustodyAnswer) -> Result<Vec<u8>, CustodyClientError> {
    match answer {
        CustodyAnswer::Refresh { message } => Ok(message),
        other => Err(mismatch("make_refresh", &other)),
    }
}

fn expect_installed(answer: CustodyAnswer) -> Result<RefreshInstalled, CustodyClientError> {
    match answer {
        CustodyAnswer::Refreshed(installed) => Ok(installed),
        other => Err(mismatch("install_refresh", &other)),
    }
}

impl CustodyClient {
    pub async fn make_refresh(&mut self, device_id: Uuid) -> Result<Vec<u8>, CustodyClientError> {
        expect_message(self.call(CustodyCall::MakeRefresh { device_id }).await?)
    }

    pub async fn install_refresh(
        &mut self,
        message: Vec<u8>,
    ) -> Result<RefreshInstalled, CustodyClientError> {
        expect_installed(self.call(CustodyCall::InstallRefresh { message }).await?)
    }
}

impl BlockingCustodyClient {
    pub fn make_refresh(&mut self, device_id: Uuid) -> Result<Vec<u8>, CustodyClientError> {
        expect_message(self.call(CustodyCall::MakeRefresh { device_id })?)
    }

    pub fn install_refresh(
        &mut self,
        message: Vec<u8>,
    ) -> Result<RefreshInstalled, CustodyClientError> {
        expect_installed(self.call(CustodyCall::InstallRefresh { message })?)
    }
}
