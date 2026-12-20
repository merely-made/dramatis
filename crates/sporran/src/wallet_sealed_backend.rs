use async_trait::async_trait;
use eidetic::{Hash, PayloadSealer, SealedBlobRef};
use muniment::{Backend, StoreError, TransactFn, TransactionReader, WriteOp};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

use crate::WalletEpochSealer;

const FORMAT: &str = "pandect-wallet-slot-v1";

type SharedSealer = Arc<dyn PayloadSealer + Send + Sync>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    hash: Hash,
    seal: SealedBlobRef,
    ciphertext: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Value {
    key: String,
    salt: [u8; 16],
    bytes: Vec<u8>,
}

pub struct WalletSealedBackend<B> {
    backend: B,
    sealer: SharedSealer,
}

impl<B: Clone> Clone for WalletSealedBackend<B> {
    fn clone(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            sealer: Arc::clone(&self.sealer),
        }
    }
}

impl<B> WalletSealedBackend<B> {
    pub fn new(backend: B, sealer: WalletEpochSealer) -> Self {
        Self::with_sealer(backend, Arc::new(sealer))
    }

    pub fn with_sealer(backend: B, sealer: Arc<dyn PayloadSealer + Send + Sync>) -> Self {
        Self { backend, sealer }
    }

    fn seal(&self, key: &str, bytes: &[u8]) -> Result<Vec<u8>, StoreError> {
        seal_value(self.sealer.as_ref(), key, bytes)
    }

    fn unseal(&self, key: &str, bytes: &[u8]) -> Result<Vec<u8>, StoreError> {
        unseal_value(self.sealer.as_ref(), key, bytes)
    }
}

fn seal_value(sealer: &dyn PayloadSealer, key: &str, bytes: &[u8]) -> Result<Vec<u8>, StoreError> {
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).map_err(|_| failure("wallet slot entropy unavailable"))?;
    let cleartext = serde_json::to_vec(&Value {
        key: key.to_owned(),
        salt,
        bytes: bytes.to_vec(),
    })
    .map_err(|_| failure("encode wallet slot value"))?;
    let hash = Hash::of(&cleartext);
    let (ciphertext, seal) = sealer
        .seal(&hash, &cleartext)
        .map_err(|_| failure("seal wallet slot value"))?;
    serde_json::to_vec(&Envelope {
        format: FORMAT.to_owned(),
        hash,
        seal,
        ciphertext,
    })
    .map_err(|_| failure("encode wallet slot envelope"))
}

fn unseal_value(
    sealer: &dyn PayloadSealer,
    key: &str,
    bytes: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| failure("decode wallet slot envelope"))?;
    if envelope.format != FORMAT {
        return Err(failure("unsupported wallet slot format"));
    }
    let cleartext = sealer
        .unseal(&envelope.hash, &envelope.seal, &envelope.ciphertext)
        .map_err(|_| failure("authenticate wallet slot value"))?;
    if Hash::of(&cleartext) != envelope.hash {
        return Err(failure("wallet slot content hash mismatch"));
    }
    let value: Value =
        serde_json::from_slice(&cleartext).map_err(|_| failure("decode wallet slot value"))?;
    if value.key != key {
        return Err(failure("wallet slot key mismatch"));
    }
    Ok(value.bytes)
}

#[cfg(not(target_arch = "wasm32"))]
type SealFn = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, StoreError> + Send>;
#[cfg(target_arch = "wasm32")]
type SealFn = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, StoreError>>;

struct SealedReader<'a> {
    raw: &'a dyn TransactionReader,
    sealer: &'a dyn PayloadSealer,
    error: &'a Mutex<Option<StoreError>>,
}

impl SealedReader<'_> {
    fn checked<T>(&self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if let Err(error) = &result {
            self.error
                .lock()
                .expect("wallet transaction error")
                .get_or_insert_with(|| error.clone());
        }
        result
    }
}

impl TransactionReader for SealedReader<'_> {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.checked(self.raw.get(key).and_then(|value| {
            value
                .map(|bytes| unseal_value(self.sealer, key, &bytes))
                .transpose()
        }))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.checked(self.raw.list(prefix))
    }
}

fn prepare_transaction(
    sealer: SharedSealer,
    caller: TransactFn,
    mut seal: SealFn,
) -> (TransactFn, Arc<Mutex<Option<StoreError>>>) {
    let error = Arc::new(Mutex::new(None));
    let rejected = Arc::clone(&error);
    let transaction = Box::new(move |raw: &dyn TransactionReader| {
        let reader = SealedReader {
            raw,
            sealer: sealer.as_ref(),
            error: &rejected,
        };
        let ops = caller(&reader);
        if rejected.lock().expect("wallet transaction error").is_some() {
            return Vec::new();
        }
        let sealed = ops
            .into_iter()
            .map(|op| match op {
                WriteOp::Put { key, value } => Ok(WriteOp::Put {
                    value: seal(&key, &value)?,
                    key,
                }),
                delete @ WriteOp::Delete { .. } => Ok(delete),
            })
            .collect::<Result<Vec<_>, StoreError>>();
        match sealed {
            Ok(ops) => ops,
            Err(error) => {
                *rejected.lock().expect("wallet transaction error") = Some(error);
                Vec::new()
            },
        }
    });
    (transaction, error)
}

fn failure(message: &str) -> StoreError {
    StoreError::Backend(message.to_owned())
}

macro_rules! implement_backend {
    ($($bounds:tt)+) => {
        #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
        #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
        impl<B: $($bounds)+> Backend for WalletSealedBackend<B> {
            async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
                self.backend
                    .get(key)
                    .await?
                    .map(|bytes| self.unseal(key, &bytes))
                    .transpose()
            }

            async fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
                self.backend.put(key, &self.seal(key, bytes)?).await
            }

            async fn delete(&self, key: &str) -> Result<(), StoreError> {
                self.backend.delete(key).await
            }

            async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
                self.backend.list(prefix).await
            }

            async fn scan(&self, start: &str, end: &str) -> Result<Vec<String>, StoreError> {
                self.backend.scan(start, end).await
            }

            async fn apply(&self, ops: &[WriteOp]) -> Result<(), StoreError> {
                let sealed = ops
                    .iter()
                    .map(|op| match op {
                        WriteOp::Put { key, value } => Ok(WriteOp::Put {
                            key: key.clone(),
                            value: self.seal(key, value)?,
                        }),
                        WriteOp::Delete { key } => Ok(WriteOp::Delete { key: key.clone() }),
                    })
                    .collect::<Result<Vec<_>, StoreError>>()?;
                self.backend.apply(&sealed).await
            }

            async fn transact(&self, caller: TransactFn) -> Result<(), StoreError> {
                let sealer = Arc::clone(&self.sealer);
                let writer = Arc::clone(&sealer);
                let (transaction, rejected) = prepare_transaction(
                    sealer,
                    caller,
                    Box::new(move |key, bytes| seal_value(writer.as_ref(), key, bytes)),
                );
                self.backend.transact(transaction).await?;
                let error = rejected.lock().expect("wallet transaction error").take();
                error.map_or(Ok(()), Err)
            }
        }
    };
}

#[cfg(not(target_arch = "wasm32"))]
implement_backend!(Backend + Sync);
#[cfg(target_arch = "wasm32")]
implement_backend!(Backend);

#[cfg(test)]
#[path = "wallet_sealed_backend_tests.rs"]
mod tests;
