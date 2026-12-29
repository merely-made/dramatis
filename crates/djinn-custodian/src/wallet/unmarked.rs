//! Authenticating an older item selects one named key, never a list of keys.
//! Marked items continue on the exact-generation path, even on failure.
use super::*;
use dramatis::epoch::{KeyMatch, UnmarkedKind};

const VAULT: &str = "mere.knot.persona-vault.root.v1";
const SYNC: &str = "mere.knot.personal-vault-sync.v1";
const LOCAL: &str = "mere.knot.local-storage-protection.v1";
const EPOCH_TAG: &[u8] = b"knot/epoch\x01";

type Epoch = ([u8; 16], Zeroizing<Vec<u8>>);

pub(super) fn release(
    request: &EpochKeyRequest,
    epochs: &[Epoch],
) -> Result<ReleasedEpochKey, Refusal> {
    let denied = Refusal("operation-or-scope");
    let Some(
        item @ KeyMatch::Item {
            kind,
            binding,
            sealed,
        },
    ) = &request.unmarked
    else {
        return Err(denied);
    };
    if request.context != VAULT
        || request.device_bound
        || request.public_only
        || request.generation.is_some()
        || (*kind != UnmarkedKind::Record && sealed.starts_with(EPOCH_TAG))
    {
        return Err(denied);
    }
    for (generation, epoch) in epochs {
        let key = Zeroizing::new(blake3::derive_key(VAULT, epoch));
        let valid = match kind {
            UnmarkedKind::Record => {
                personae::SealedRecordStorage::authenticates_unmarked(&key, binding, sealed)
            },
            UnmarkedKind::KnotLocal | UnmarkedKind::KnotSync => {
                let sync = Zeroizing::new(blake3::derive_key(SYNC, &*key));
                let data = match kind {
                    UnmarkedKind::KnotLocal => Zeroizing::new(blake3::derive_key(LOCAL, &*sync)),
                    _ => sync,
                };
                personae::unseal_bytes(&data, binding, sealed)
                    .map(Zeroizing::new)
                    .is_ok()
            },
        };
        if valid {
            let mut receipt = request.clone();
            receipt.unmarked = item.receipt();
            return Ok(ReleasedEpochKey {
                request: receipt,
                generation: *generation,
                key: Secret::copy_from(&*key),
            });
        }
    }
    Err(denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use personae::{SealedRecordStorage, sealed_record_storage::RecordKey};

    fn request(kind: UnmarkedKind, binding: &[u8], sealed: &[u8]) -> EpochKeyRequest {
        EpochKeyRequest {
            context: VAULT.into(),
            device_bound: false,
            public_only: false,
            generation: None,
            unmarked: Some(KeyMatch::Item {
                kind,
                binding: binding.into(),
                sealed: sealed.into(),
            }),
        }
    }

    #[test]
    fn only_the_matching_vault_key_is_returned_for_records_local_data_and_sync_edits() {
        let epochs = [
            ([1; 16], Zeroizing::new(vec![1; 32])),
            ([2; 16], Zeroizing::new(vec![2; 32])),
            ([3; 16], Zeroizing::new(vec![3; 32])),
        ];
        let key = blake3::derive_key(VAULT, &[2; 32]);
        let assert_match = |valid: &EpochKeyRequest| {
            let found = release(valid, &epochs).unwrap();
            assert_eq!(found.generation, [2; 16]);
            assert_eq!(found.key.expose(), key);
            assert_eq!(
                found.request.unmarked,
                valid.unmarked.as_ref().unwrap().receipt()
            );
            assert!(release(&found.request, &epochs).is_err());
            assert!(release(valid, &epochs[..1]).is_err());
            let mut wrong = valid.clone();
            wrong.generation = Some([2; 16]);
            assert!(release(&wrong, &epochs).is_err());
            wrong = valid.clone();
            wrong.context.push('x');
            assert!(release(&wrong, &epochs).is_err());
            wrong = valid.clone();
            wrong.public_only = true;
            assert!(release(&wrong, &epochs).is_err());
            wrong = valid.clone();
            wrong.device_bound = true;
            assert!(release(&wrong, &epochs).is_err());
        };
        let root = tempfile::tempdir().unwrap();
        SealedRecordStorage::open_with_key(root.path(), key)
            .save_record("index", &73)
            .unwrap();
        let Some(RecordKey::Unmarked { binding, sealed }) =
            SealedRecordStorage::record_key(root.path(), "index").unwrap()
        else {
            panic!()
        };
        assert_match(&request(UnmarkedKind::Record, &binding, &sealed));
        let sync = blake3::derive_key(SYNC, &key);
        let local = blake3::derive_key(LOCAL, &sync);
        for (kind, data) in [
            (UnmarkedKind::KnotSync, sync),
            (UnmarkedKind::KnotLocal, local),
        ] {
            let mut sealed = personae::seal_bytes(&data, b"row", b"edit").unwrap();
            assert_match(&request(kind, b"row", &sealed));
            assert!(release(&request(kind, b"other", &sealed), &epochs).is_err());
            *sealed.last_mut().unwrap() ^= 1;
            assert!(release(&request(kind, b"row", &sealed), &epochs).is_err());
        }
    }
}
