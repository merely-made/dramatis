use uuid::Uuid;

use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall, CustodyRefusal};

fn expect_roster_device_id(
    answer: Result<CustodyAnswer, CustodyClientError>,
) -> Result<Option<Uuid>, CustodyRefusal> {
    let result = answer.and_then(|answer| match answer {
        CustodyAnswer::RosterDeviceId { device_id } => Ok(device_id),
        other => Err(mismatch("roster_device_id", &other)),
    });
    result.map_err(|error| match error {
        CustodyClientError::Refused(refusal) => refusal,
        other => CustodyRefusal::Failed {
            reason: other.to_string(),
        },
    })
}

impl CustodyClient {
    pub async fn roster_device_id(&mut self) -> Result<Option<Uuid>, CustodyRefusal> {
        expect_roster_device_id(self.call(CustodyCall::RosterDeviceId).await)
    }
}

impl BlockingCustodyClient {
    pub fn roster_device_id(&mut self) -> Result<Option<Uuid>, CustodyRefusal> {
        expect_roster_device_id(self.call(CustodyCall::RosterDeviceId))
    }
}
