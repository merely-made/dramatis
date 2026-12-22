use super::DocumentError;

const DID_KEY: &str = "did:key:";
const MULTIBASE_BASE58_BTC: char = 'z';
const ED25519_PREFIX: [u8; 2] = [0xed, 0x01];
const MULTIKEY_LENGTH: usize = 34;

pub fn ed25519_multikey(public_key: &[u8; 32]) -> String {
    let mut bytes = Vec::with_capacity(MULTIKEY_LENGTH);
    bytes.extend_from_slice(&ED25519_PREFIX);
    bytes.extend_from_slice(public_key);
    format!(
        "{MULTIBASE_BASE58_BTC}{}",
        bs58::encode(bytes).into_string()
    )
}

pub fn did_key(public_key: &[u8; 32]) -> String {
    format!("{DID_KEY}{}", ed25519_multikey(public_key))
}

pub fn verification_method(public_key: &[u8; 32]) -> String {
    let multikey = ed25519_multikey(public_key);
    format!("{DID_KEY}{multikey}#{multikey}")
}

pub fn public_key_from_multikey(multikey: &str) -> Result<[u8; 32], DocumentError> {
    let encoded = multikey
        .strip_prefix(MULTIBASE_BASE58_BTC)
        .ok_or(DocumentError::MultikeyEncoding)?;
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| DocumentError::MultikeyEncoding)?;
    if !bytes.starts_with(&ED25519_PREFIX) {
        return Err(DocumentError::MultikeyPrefix);
    }
    if bytes.len() != MULTIKEY_LENGTH {
        return Err(DocumentError::MultikeyLength);
    }
    let mut key = [0; 32];
    key.copy_from_slice(&bytes[ED25519_PREFIX.len()..]);
    Ok(key)
}

pub fn public_key_from_did_key(did: &str) -> Result<[u8; 32], DocumentError> {
    let multikey = did.strip_prefix(DID_KEY).ok_or(DocumentError::NotDidKey)?;
    if multikey.is_empty() || multikey.contains(['#', '?', '/', ':']) {
        return Err(DocumentError::NotDidKey);
    }
    public_key_from_multikey(multikey)
}

pub fn public_key_from_verification_method(url: &str) -> Result<[u8; 32], DocumentError> {
    let (did, fragment) = url.split_once('#').ok_or(DocumentError::NotDidKey)?;
    if did.strip_prefix(DID_KEY) != Some(fragment) {
        return Err(DocumentError::NotDidKey);
    }
    public_key_from_did_key(did)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::TypedKey;

    #[test]
    fn agrees_with_typed_key_and_round_trips() {
        for seed in [0_u8, 1, 0x7f, 0xff] {
            let key = [seed; 32];
            assert_eq!(did_key(&key), TypedKey::ed25519(key).to_text());
            assert_eq!(public_key_from_did_key(&did_key(&key)), Ok(key));
            assert_eq!(
                public_key_from_verification_method(&verification_method(&key)),
                Ok(key)
            );
        }
    }
}
