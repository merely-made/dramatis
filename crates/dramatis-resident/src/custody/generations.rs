//! Keep the two custody transports on the same generation and request checks.
use castellan_client::custody::{CustodyRefusal, EpochKeyRequest, ReleasedEpochKey};
use uuid::Uuid;

pub(crate) fn wire(requests: &[EpochKeyRequest]) -> Vec<custody_wire::EpochKeyRequest> {
    requests.iter().map(|r| custody_wire::EpochKeyRequest {
        context: r.context.clone(),
        device_bound: r.device_bound,
        public_only: r.public_only,
        generation: r.generation.map(Uuid::into_bytes),
    }).collect()
}

pub(crate) fn checked(
    requests: &[EpochKeyRequest],
    keys: Vec<custody_wire::ReleasedEpochKey>,
) -> Result<Vec<ReleasedEpochKey>, CustodyRefusal> {
    if keys.len() != requests.len() {
        return Err(CustodyRefusal::NotReleasable);
    }
    requests.iter().zip(wire(requests)).zip(keys).map(|((request, expected), key)| {
        if expected != key.request || expected.generation.is_some_and(|id| id != key.generation) {
            return Err(CustodyRefusal::NotReleasable);
        }
        Ok(ReleasedEpochKey {
            request: request.clone(),
            generation: Uuid::from_bytes(key.generation),
            key: key.key.expose().try_into().map_err(|_| CustodyRefusal::NotReleasable)?,
        })
    }).collect()
}
