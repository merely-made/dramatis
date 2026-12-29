//! Select a key without opening a record. For pre-epoch records custody
//! authenticates the original envelope; it never opens an app-supplied path.
use super::*;

pub enum RecordKey {
    Generation(uuid::Uuid),
    Unmarked { binding: Vec<u8>, sealed: Vec<u8> },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    version: u8,
    path: String,
    revision: u64,
    deleted: bool,
}

impl SealedRecordStorage {
    pub fn record_key(
        root: &Path,
        relative: impl AsRef<Path>,
    ) -> Result<Option<RecordKey>, IdentityError> {
        let (path, aad) = resolve_record_path(root, relative.as_ref())?;
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(IdentityError::Backend(format!(
                    "read sealed record {path:?}: {e}"
                )));
            },
        };
        let record: SealedRecordEnvelope = serde_json::from_slice(&bytes)
            .map_err(|e| IdentityError::Backend(format!("parse sealed record {path:?}: {e}")))?;
        if let Some(id) = record.valid_epoch()? {
            return Ok(Some(RecordKey::Generation(id)));
        }
        if record.nonce.len() != NONCE_LEN {
            return Err(IdentityError::Backend("invalid sealed record nonce".into()));
        }
        let binding = serde_json::to_vec(&Binding {
            version: record.version,
            path: aad,
            revision: record.generation,
            deleted: record.deleted,
        })
        .map_err(|e| IdentityError::Backend(e.to_string()))?;
        let mut sealed = record.nonce;
        sealed.extend(record.ciphertext);
        Ok(Some(RecordKey::Unmarked { binding, sealed }))
    }

    /// Only the two original formats are eligible. A changed v3 marker
    /// cannot be retried as v2: the authenticated bytes differ.
    pub fn authenticates_unmarked(key: &[u8; 32], binding: &[u8], sealed: &[u8]) -> bool {
        let Ok(b) = serde_json::from_slice::<Binding>(binding) else {
            return false;
        };
        match b.version {
            LEGACY_SEALED_RECORD_FORMAT_VERSION if b.revision == 0 && !b.deleted => {},
            SEALED_RECORD_FORMAT_VERSION => {},
            _ => return false,
        }
        let Ok((_, path)) = resolve_record_path(Path::new(""), Path::new(&b.path)) else {
            return false;
        };
        if path != b.path {
            return false;
        }
        let Some((nonce, ciphertext)) = sealed.split_at_checked(NONCE_LEN) else {
            return false;
        };
        let aad = envelope_aad(&path, b.version, b.revision, b.deleted, None);
        let cipher =
            ChaCha20Poly1305::new(<&Key>::try_from(&key[..]).expect("fixed-length key material"));
        cipher
            .decrypt(
                &Nonce::try_from(nonce).expect("checked nonce length"),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map(Zeroizing::new)
            .is_ok_and(|clear| !b.deleted || clear.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_real_unmarked_record_matches_its_key_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = "a/index";
        let key = [7; 32];
        assert!(
            SealedRecordStorage::record_key(root, path)
                .unwrap()
                .is_none()
        );
        let store = SealedRecordStorage::open_with_key(root, key);
        store.save_record(path, &15).unwrap();
        let Some(RecordKey::Unmarked {
            binding,
            mut sealed,
        }) = SealedRecordStorage::record_key(root, path).unwrap()
        else {
            panic!("missing unmarked evidence")
        };
        let matches = SealedRecordStorage::authenticates_unmarked;
        assert!(matches(&key, &binding, &sealed));
        assert!(!matches(&[8; 32], &binding, &sealed));
        let mut b: Binding = serde_json::from_slice(&binding).unwrap();
        b.path = "b/index".into();
        assert!(!matches(&key, &serde_json::to_vec(&b).unwrap(), &sealed));
        b.path = path.into();
        b.revision += 1;
        assert!(!matches(&key, &serde_json::to_vec(&b).unwrap(), &sealed));
        sealed[NONCE_LEN] ^= 1;
        assert!(!matches(&key, &binding, &sealed));
        let id = uuid::Uuid::new_v4();
        SealedRecordStorage::open_with_epoch(root, id, key)
            .save_record(path, &16)
            .unwrap();
        assert!(
            matches!(SealedRecordStorage::record_key(root, path).unwrap(),
            Some(RecordKey::Generation(got)) if got == id)
        );
    }
}
