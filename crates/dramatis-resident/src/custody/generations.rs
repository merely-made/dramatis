//! Keep the two custody transports on the same generation and request checks.
use castellan_client::custody::{CustodyRefusal, EpochKeyRequest, ReleasedEpochKey};
use uuid::Uuid;

pub(crate) fn wire(requests: &[EpochKeyRequest]) -> Vec<custody_wire::EpochKeyRequest> {
    requests.iter().map(|r| custody_wire::EpochKeyRequest {
        context: r.context.clone(),
        device_bound: r.device_bound,
        public_only: r.public_only,
        generation: r.generation.map(Uuid::into_bytes),
        unmarked: r.unmarked.clone(),
    }).collect()
}

pub(crate) fn checked(
    requests: &[EpochKeyRequest],
    keys: Vec<custody_wire::ReleasedEpochKey>,
) -> Result<Vec<ReleasedEpochKey>, CustodyRefusal> {
    if keys.len() != requests.len() {
        return Err(CustodyRefusal::NotReleasable);
    }
    let receipts = requests.iter().map(EpochKeyRequest::receipt).collect::<Option<Vec<_>>>()
        .ok_or(CustodyRefusal::NotReleasable)?;
    receipts.iter().zip(wire(&receipts)).zip(keys).map(|((request, expected), key)| {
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

#[test]
fn unmarked_reply_must_bind_the_item_not_echo_it_or_release_the_head() {
    use castellan_client::custody::{KeyMatch, UnmarkedKind};
    let mut request = EpochKeyRequest::secret("mere.knot.persona-vault.root.v1", false);
    request.unmarked = Some(KeyMatch::Item {
        kind: UnmarkedKind::KnotSync,
        binding: b"row".as_slice().into(),
        sealed: b"item".as_slice().into(),
    });
    let reply = |req| vec![custody_wire::ReleasedEpochKey {
        request: wire(&[req]).pop().unwrap(),
        generation: [2; 16],
        key: custody_wire::Secret::copy_from(&[3; 32]),
    }];
    let requests = std::slice::from_ref(&request);
    let receipt = request.receipt().unwrap();
    let keys = checked(requests, reply(receipt.clone())).unwrap();
    assert_eq!(keys[0].request, receipt);
    assert!(checked(requests, reply(request.clone())).is_err());
    let mut other = request.clone();
    other.unmarked = None;
    assert!(checked(requests, reply(other.clone())).is_err());
    other.unmarked = Some(KeyMatch::Matched { digest: [0; 32] });
    assert!(checked(requests, reply(other)).is_err());
}
