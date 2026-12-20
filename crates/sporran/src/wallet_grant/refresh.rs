use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use personae::PersonaId;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::*;

pub const REMOTE_AUTH_REFRESH_SCHEMA_VERSION: u32 = 1;

const REFRESH_KEY_CONTEXT: &str = "dramatis.remote-auth.refresh.key.v1";
const REFRESH_AAD_LABEL: &[u8] = b"dramatis.remote-auth.refresh.v1";
const NONCE_LEN: usize = 24;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthRefreshBody {
    pub device_id: DeviceId,
    pub persona_id: PersonaId,
    pub rotation: u64,
    pub epoch_id: KeyEpochId,
    pub epoch: Option<WrappedEpochMaterial>,
    pub persona_document: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAuthRefresh {
    pub schema_version: u32,
    pub persona_id: PersonaId,
    pub sealed: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshError {
    UnsupportedVersion(u32),
    Encode,
    Sealed,
    Misaddressed,
}

impl fmt::Display for RefreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported refresh schema version {version}")
            },
            Self::Encode => write!(f, "refresh body does not encode or decode"),
            Self::Sealed => write!(f, "refresh does not open under this device's wrapping key"),
            Self::Misaddressed => write!(f, "refresh body names another device or persona"),
        }
    }
}

impl std::error::Error for RefreshError {}

fn refresh_aad(persona_id: PersonaId, device_id: DeviceId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(REFRESH_AAD_LABEL.len() + 4 + 16 + 16);
    aad.extend_from_slice(REFRESH_AAD_LABEL);
    aad.extend_from_slice(&REMOTE_AUTH_REFRESH_SCHEMA_VERSION.to_le_bytes());
    aad.extend_from_slice(persona_id.as_uuid().as_bytes());
    aad.extend_from_slice(device_id.as_uuid().as_bytes());
    aad
}

fn cipher(wrapping_key: [u8; 32]) -> XChaCha20Poly1305 {
    let mut key = blake3::derive_key(REFRESH_KEY_CONTEXT, &wrapping_key);
    let cipher =
        XChaCha20Poly1305::new(&Key::try_from(&key[..]).expect("fixed-length key material"));
    key.zeroize();
    cipher
}

pub fn seal_remote_auth_refresh(
    body: &RemoteAuthRefreshBody,
    wrapping_key: [u8; 32],
) -> Result<RemoteAuthRefresh, RefreshError> {
    let plain = encode_cbor(body).map_err(|_| RefreshError::Encode)?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).expect("the platform supplies entropy");
    let ciphertext = cipher(wrapping_key)
        .encrypt(
            &XNonce::try_from(&nonce[..]).expect("fixed-length key material"),
            Payload {
                msg: &plain,
                aad: &refresh_aad(body.persona_id, body.device_id),
            },
        )
        .map_err(|_| RefreshError::Encode)?;
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&ciphertext);
    Ok(RemoteAuthRefresh {
        schema_version: REMOTE_AUTH_REFRESH_SCHEMA_VERSION,
        persona_id: body.persona_id,
        sealed,
    })
}

pub fn open_remote_auth_refresh(
    refresh: &RemoteAuthRefresh,
    device_id: DeviceId,
    wrapping_key: [u8; 32],
) -> Result<RemoteAuthRefreshBody, RefreshError> {
    if refresh.schema_version != REMOTE_AUTH_REFRESH_SCHEMA_VERSION {
        return Err(RefreshError::UnsupportedVersion(refresh.schema_version));
    }
    if refresh.sealed.len() < NONCE_LEN {
        return Err(RefreshError::Sealed);
    }
    let (nonce, ciphertext) = refresh.sealed.split_at(NONCE_LEN);
    let plain = cipher(wrapping_key)
        .decrypt(
            &XNonce::try_from(nonce).expect("fixed-length key material"),
            Payload {
                msg: ciphertext,
                aad: &refresh_aad(refresh.persona_id, device_id),
            },
        )
        .map_err(|_| RefreshError::Sealed)?;
    let body: RemoteAuthRefreshBody = decode_cbor(&plain).map_err(|_| RefreshError::Encode)?;
    if body.device_id != device_id || body.persona_id != refresh.persona_id {
        return Err(RefreshError::Misaddressed);
    }
    Ok(body)
}

pub fn encode_remote_auth_refresh(refresh: &RemoteAuthRefresh) -> Result<Vec<u8>, RefreshError> {
    encode_cbor(refresh).map_err(|_| RefreshError::Encode)
}

pub fn decode_remote_auth_refresh(bytes: &[u8]) -> Result<RemoteAuthRefresh, RefreshError> {
    decode_cbor(bytes).map_err(|_| RefreshError::Encode)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use uuid::Uuid;

    const KEY: [u8; 32] = [9; 32];

    fn body() -> RemoteAuthRefreshBody {
        let wrapped =
            wrap_private_epoch_material(fixture_persona(), second_epoch(), b"secret", KEY).unwrap();
        RemoteAuthRefreshBody {
            device_id: fixture_device(),
            persona_id: fixture_persona(),
            rotation: 3,
            epoch_id: second_epoch(),
            epoch: Some(wrapped),
            persona_document: "{}".into(),
        }
    }

    #[test]
    fn a_refresh_opens_for_its_device_and_survives_the_carried_bytes() {
        let body = body();
        let sealed = seal_remote_auth_refresh(&body, KEY).unwrap();
        let carried = encode_remote_auth_refresh(&sealed).unwrap();
        let read = decode_remote_auth_refresh(&carried).unwrap();
        assert_eq!(read, sealed);
        let opened = open_remote_auth_refresh(&read, fixture_device(), KEY).unwrap();
        assert_eq!(opened, body);
        assert_ne!(seal_remote_auth_refresh(&body, KEY).unwrap().sealed, sealed.sealed);
    }

    #[test]
    fn another_device_key_persona_or_byte_does_not_open() {
        let sealed = seal_remote_auth_refresh(&body(), KEY).unwrap();
        let other = DeviceId::from_uuid(Uuid::from_u128(0xbbb1));
        let refused = |refresh: &RemoteAuthRefresh, device, key| {
            open_remote_auth_refresh(refresh, device, key).unwrap_err()
        };
        assert_eq!(refused(&sealed, other, KEY), RefreshError::Sealed);
        assert_eq!(refused(&sealed, fixture_device(), [8; 32]), RefreshError::Sealed);
        let mut renamed = sealed.clone();
        renamed.persona_id = second_persona();
        assert_eq!(refused(&renamed, fixture_device(), KEY), RefreshError::Sealed);
        for at in [0, NONCE_LEN, sealed.sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed.sealed[at] ^= 1;
            assert_eq!(refused(&changed, fixture_device(), KEY), RefreshError::Sealed);
        }
        let mut short = sealed.clone();
        short.sealed.truncate(NONCE_LEN - 1);
        assert_eq!(refused(&short, fixture_device(), KEY), RefreshError::Sealed);
        let mut versioned = sealed;
        versioned.schema_version = 2;
        assert_eq!(
            refused(&versioned, fixture_device(), KEY),
            RefreshError::UnsupportedVersion(2)
        );
    }

    #[test]
    fn a_wrapped_epoch_is_not_sealed_under_the_refresh_key() {
        let wrapped = wrap_private_epoch_material(fixture_persona(), second_epoch(), b"s", KEY);
        let as_refresh = RemoteAuthRefresh {
            schema_version: REMOTE_AUTH_REFRESH_SCHEMA_VERSION,
            persona_id: fixture_persona(),
            sealed: wrapped.unwrap().wrapped_key,
        };
        assert_eq!(
            open_remote_auth_refresh(&as_refresh, fixture_device(), KEY).unwrap_err(),
            RefreshError::Sealed
        );
    }
}
