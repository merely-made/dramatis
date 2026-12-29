use core::fmt;
use core::str::FromStr;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::encoding::{hex_decode, hex_encode};

const DID_KEY: &str = "did:key:";
const ED25519_CODEC: [u8; 2] = [0xed, 0x01];
const SECP256K1_CODEC: [u8; 2] = [0xe7, 0x01];
const P256_CODEC: [u8; 2] = [0x80, 0x24];
const P384_CODEC: [u8; 2] = [0x81, 0x24];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypedKey {
    Ed25519([u8; 32]),
    Secp256k1([u8; 33]),
    P256([u8; 33]),
    Reticulum([u8; 64]),
    P384([u8; 49]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyAlgorithm {
    Ed25519,
    Secp256k1,
    P256,
    Reticulum,
    P384,
}

impl KeyAlgorithm {
    const fn tag(self) -> u8 {
        match self {
            Self::Ed25519 => 1,
            Self::Secp256k1 => 2,
            Self::P256 => 3,
            Self::Reticulum => 4,
            Self::P384 => 5,
        }
    }
}

impl TypedKey {
    pub const fn ed25519(bytes: [u8; 32]) -> Self {
        Self::Ed25519(bytes)
    }

    pub fn secp256k1(bytes: [u8; 33]) -> Result<Self, KeyParseError> {
        compressed(&bytes)?;
        Ok(Self::Secp256k1(bytes))
    }

    pub fn p256(bytes: [u8; 33]) -> Result<Self, KeyParseError> {
        compressed(&bytes)?;
        Ok(Self::P256(bytes))
    }

    pub fn p384(bytes: [u8; 49]) -> Result<Self, KeyParseError> {
        compressed(&bytes)?;
        Ok(Self::P384(bytes))
    }

    pub const fn reticulum(bytes: [u8; 64]) -> Self {
        Self::Reticulum(bytes)
    }

    pub fn from_nostr_x_only(x: [u8; 32]) -> Self {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        bytes[1..].copy_from_slice(&x);
        Self::Secp256k1(bytes)
    }

    pub const fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::Secp256k1(_) => KeyAlgorithm::Secp256k1,
            Self::P256(_) => KeyAlgorithm::P256,
            Self::Reticulum(_) => KeyAlgorithm::Reticulum,
            Self::P384(_) => KeyAlgorithm::P384,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(bytes) => bytes,
            Self::Secp256k1(bytes) | Self::P256(bytes) => bytes,
            Self::Reticulum(bytes) => bytes,
            Self::P384(bytes) => bytes,
        }
    }

    pub fn to_text(&self) -> String {
        match self {
            Self::Ed25519(bytes) => did_key(ED25519_CODEC, bytes),
            Self::Secp256k1(bytes) => did_key(SECP256K1_CODEC, bytes),
            Self::P256(bytes) => did_key(P256_CODEC, bytes),
            Self::Reticulum(bytes) => hex_encode(bytes),
            Self::P384(bytes) => did_key(P384_CODEC, bytes),
        }
    }

    pub fn short(&self) -> String {
        hex_encode(&self.as_bytes()[..4])
    }

    fn from_tagged(tagged: &[u8]) -> Result<Self, KeyParseError> {
        let Some((&tag, key)) = tagged.split_first() else {
            return Err(KeyParseError::Length {
                expected: 1,
                found: 0,
            });
        };
        match tag {
            1 => exact(key).map(Self::Ed25519),
            2 => Self::secp256k1(exact(key)?),
            3 => Self::p256(exact(key)?),
            4 => exact(key).map(Self::Reticulum),
            5 => Self::p384(exact(key)?),
            _ => Err(KeyParseError::Codec),
        }
    }

    fn to_tagged(self) -> Vec<u8> {
        let mut tagged = Vec::with_capacity(1 + self.as_bytes().len());
        tagged.push(self.algorithm().tag());
        tagged.extend_from_slice(self.as_bytes());
        tagged
    }
}

fn did_key(codec: [u8; 2], key: &[u8]) -> String {
    let mut payload = Vec::with_capacity(codec.len() + key.len());
    payload.extend_from_slice(&codec);
    payload.extend_from_slice(key);
    format!("{DID_KEY}z{}", bs58::encode(payload).into_string())
}

fn from_did_key(multibase: &str) -> Result<TypedKey, KeyParseError> {
    let encoded = multibase
        .strip_prefix('z')
        .ok_or(KeyParseError::Multibase)?;
    let payload = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| KeyParseError::Base58)?;
    let (codec, key) = payload.split_at_checked(2).ok_or(KeyParseError::Codec)?;
    match codec {
        [0xed, 0x01] => exact(key).map(TypedKey::Ed25519),
        [0xe7, 0x01] => TypedKey::secp256k1(exact(key)?),
        [0x80, 0x24] => TypedKey::p256(exact(key)?),
        [0x81, 0x24] => TypedKey::p384(exact(key)?),
        _ => Err(KeyParseError::Codec),
    }
}

fn exact<const N: usize>(bytes: &[u8]) -> Result<[u8; N], KeyParseError> {
    bytes.try_into().map_err(|_| KeyParseError::Length {
        expected: N,
        found: bytes.len(),
    })
}

fn compressed(bytes: &[u8]) -> Result<(), KeyParseError> {
    match bytes[0] {
        0x02 | 0x03 => Ok(()),
        _ => Err(KeyParseError::NotCompressed),
    }
}

impl FromStr for TypedKey {
    type Err = KeyParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Some(multibase) = text.strip_prefix(DID_KEY) {
            return from_did_key(multibase);
        }
        if text.len() == 128 {
            return hex_decode::<64>(text)
                .map(Self::Reticulum)
                .ok_or(KeyParseError::Hex);
        }
        Err(KeyParseError::Form)
    }
}

impl fmt::Display for TypedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl fmt::Debug for TypedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}({})", self.algorithm(), self.short())
    }
}

impl Serialize for TypedKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_text())
        } else {
            serializer.serialize_bytes(&self.to_tagged())
        }
    }
}

impl<'de> Deserialize<'de> for TypedKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            deserializer.deserialize_str(TextVisitor)
        } else {
            deserializer.deserialize_bytes(TaggedVisitor)
        }
    }
}

struct TextVisitor;

impl Visitor<'_> for TextVisitor {
    type Value = TypedKey;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a did:key, or a Reticulum identity in hex")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<TypedKey, E> {
        text.parse().map_err(E::custom)
    }
}

struct TaggedVisitor;

impl<'de> Visitor<'de> for TaggedVisitor {
    type Value = TypedKey;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key tag followed by the key bytes")
    }

    fn visit_bytes<E: de::Error>(self, tagged: &[u8]) -> Result<TypedKey, E> {
        TypedKey::from_tagged(tagged).map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TypedKey, A::Error> {
        let mut tagged = Vec::with_capacity(65);
        while let Some(byte) = seq.next_element::<u8>()? {
            tagged.push(byte);
        }
        TypedKey::from_tagged(&tagged).map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyParseError {
    Form,
    Multibase,
    Base58,
    Codec,
    Length { expected: usize, found: usize },
    NotCompressed,
    Hex,
}

impl fmt::Display for KeyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form => f.write_str("a key is a did:key or a 128-character Reticulum identity"),
            Self::Multibase => f.write_str("a did:key is base58btc multibase, starting with z"),
            Self::Base58 => f.write_str("a did:key holds base58btc characters only"),
            Self::Codec => f.write_str("not a key family insigne holds"),
            Self::Length { expected, found } => {
                write!(f, "this key family takes {expected} bytes, found {found}")
            },
            Self::NotCompressed => {
                f.write_str("a secp256k1, P-256 or P-384 key must be a compressed point")
            },
            Self::Hex => f.write_str("a Reticulum identity holds hex digits only"),
        }
    }
}

impl core::error::Error for KeyParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_ED25519: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const SPEC_ED25519_HEX: &str =
        "2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6";
    const BSKY_SECP256K1: &str = "did:key:zQ3shQo6TF2moaqMTrUZEM1jeuYRQXeHEx4evX9751y2qPqRA";
    const BSKY_SECP256K1_HEX: &str =
        "023249d921a1da482dc7117e9451bf2ae48ef641dc87bd9c9ea3648f3e81cce249";
    const W3C_P384: &str =
        "did:key:z82LkuBieyGShVBhvtE2zoiD6Kma4tJGFtkAhxR5pfkp5QPw4LutoYWhvQCnGjdVn14kujQ";

    #[test]
    fn the_p384_multikey_is_compressed_and_has_its_own_binary_tag() {
        let k: TypedKey = W3C_P384.parse().unwrap();
        assert_eq!(k.algorithm(), KeyAlgorithm::P384);
        assert_eq!(k.to_string(), W3C_P384);
        assert_eq!(k.to_tagged()[0], 5);
        assert_eq!(KeyAlgorithm::Reticulum.tag(), 4);
        let mut bad = k.as_bytes().to_vec();
        bad[0] = 4;
        assert_eq!(
            did_key(P384_CODEC, &bad).parse::<TypedKey>(),
            Err(KeyParseError::NotCompressed)
        );
        assert!(matches!(
            did_key(P384_CODEC, &bad[1..]).parse::<TypedKey>(),
            Err(KeyParseError::Length { .. })
        ));
    }

    const PLC_P256: &str = "did:key:zDnaeyxJYdUvhr4FR6YwqWXutZp6YzQP4wisXUFaftZpyB4wY";
    const PLC_P256_HEX: &str = "03f217243a9bb95f6c851b406f50c5a167b9fe81de8d470abbee15801120449cb7";
    const RNS_IDENTITY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

    fn from_hex<const N: usize>(text: &str) -> [u8; N] {
        hex_decode(text).unwrap()
    }

    #[test]
    fn live_did_keys_decode_to_the_right_family_and_bytes() {
        let cases = [
            (SPEC_ED25519, KeyAlgorithm::Ed25519, SPEC_ED25519_HEX),
            (BSKY_SECP256K1, KeyAlgorithm::Secp256k1, BSKY_SECP256K1_HEX),
            (PLC_P256, KeyAlgorithm::P256, PLC_P256_HEX),
        ];
        for (text, algorithm, hex) in cases {
            let key: TypedKey = text.parse().unwrap();
            assert_eq!(key.algorithm(), algorithm, "{text}");
            assert_eq!(hex_encode(key.as_bytes()), hex, "{text}");
            assert_eq!(key.to_text(), text, "{text} must re-encode byte for byte");
        }
    }

    const PRE_BS58: [(u8, &str, &str, &str); 4] = [
        (
            0,
            "did:key:z6MkeTG3bFFSLYVU7VqhgZxqr6YzpaGrQtFMh1uvqGy1vDnP",
            "did:key:zQ3shMQnkqiyfujhRPGFFqSEeD2yV9kUcmyBiu2fT2BXfFPMH",
            "did:key:zDnaehfHR8Q5U7ckmLQfuZ3eGEypooJ46zzjRQ1AR9asDvdnw",
        ),
        (
            1,
            "did:key:z6MkeXBLjYiSvqnhFb6D7sHm8yKm4jV45wwBFRaatf1cfZ76",
            "did:key:zQ3shMUi3z2SgW2zeXMVmGjZZVukFPugpT2sYTSL75ZaFzifz",
            "did:key:zDnaehjCiGhYUhv3zUVvQzLyBXrba3TGJg4RExQq5Cxupfy7e",
        ),
        (
            0x7f,
            "did:key:z6Mko2xamVPjSRDEpzcA5WPXoGZspjzQwxSVeqZGEYf6oXkA",
            "did:key:zQ3shVzVJ1y7y1cRC6m1iENfLACzN9vCBK3NrrrJnRTDk8hK4",
            "did:key:zDnaerEyxJeDmDVUY3uSMwz4xC9qgoTmfY4vZMpokYrZJowki",
        ),
        (
            0xff,
            "did:key:z6MkwgaR63138bEEgad7uk993KMX54vBA6KTB4sFhCPnSB2e",
            "did:key:zQ3shee78LWjGhnSBxM2g4cQwQFn1QF7wXBFpP5cmt6xRmLbY",
            "did:key:zDnaeztbndBq4ufVXuVTKnDpZSCdL3nhRkCoWt47k1WHzSb3C",
        ),
    ];

    #[test]
    fn every_family_writes_the_same_text_under_bs58() {
        for (seed, ed25519, secp256k1, p256) in PRE_BS58 {
            let mut point = [seed; 33];
            point[0] = 0x02;
            let k1 = TypedKey::secp256k1(point).unwrap();
            point[0] = 0x03;
            let p2 = TypedKey::p256(point).unwrap();
            let cases = [
                (TypedKey::ed25519([seed; 32]), ed25519),
                (k1, secp256k1),
                (p2, p256),
            ];
            for (key, text) in cases {
                assert_eq!(key.to_text(), text);
                assert_eq!(text.parse::<TypedKey>(), Ok(key));
            }
        }
        for text in [
            SPEC_ED25519,
            BSKY_SECP256K1,
            PLC_P256,
            W3C_P384,
            RNS_IDENTITY,
        ] {
            assert_eq!(text.parse::<TypedKey>().unwrap().to_text(), text);
        }
    }

    #[test]
    fn bs58_matches_the_draft_vectors() {
        let vectors: [(&[u8], &str); 3] = [
            (b"Hello World!", "2NEpo7TZRRrLZSi2U"),
            (
                b"The quick brown fox jumps over the lazy dog.",
                "USm3fpXnKG5EUBx2ndxBDMPVciP5hGey2Jh4NDv6gmeo1LkMeiKrLJUUBk6Z",
            ),
            (&[0x00, 0x00, 0x28, 0x7f, 0xb4, 0xcd], "11233QC4"),
        ];
        for (bytes, text) in vectors {
            assert_eq!(bs58::encode(bytes).into_string(), text);
            assert_eq!(bs58::decode(text).into_vec().unwrap(), bytes);
        }
    }

    #[test]
    fn an_ed25519_key_encodes_to_its_did_key() {
        let key = TypedKey::ed25519(from_hex(SPEC_ED25519_HEX));
        assert_eq!(key.to_string(), SPEC_ED25519);
    }

    #[test]
    fn a_reticulum_identity_reads_and_writes_as_rnid_hex() {
        let key: TypedKey = RNS_IDENTITY.parse().unwrap();
        assert_eq!(key, TypedKey::reticulum(from_hex(RNS_IDENTITY)));
        assert_eq!(key.to_text(), RNS_IDENTITY);

        let upper: TypedKey = RNS_IDENTITY.to_uppercase().parse().unwrap();
        assert_eq!(upper, key, "rnid input is case-insensitive");
        assert_eq!(upper.to_text(), RNS_IDENTITY, "insigne writes lowercase");
    }

    #[test]
    fn a_nostr_key_lifts_to_an_even_y_compressed_point() {
        let x = [7u8; 32];
        let key = TypedKey::from_nostr_x_only(x);
        assert_eq!(key.algorithm(), KeyAlgorithm::Secp256k1);
        assert_eq!(key.as_bytes()[0], 0x02);
        assert_eq!(&key.as_bytes()[1..], &x);
    }

    #[test]
    fn same_bytes_in_different_families_are_different_keys() {
        let ed = TypedKey::ed25519([7u8; 32]);
        let nostr = TypedKey::from_nostr_x_only([7u8; 32]);
        assert_ne!(ed, nostr);
    }

    #[test]
    fn malformed_text_is_refused_by_name() {
        let cases = [
            ("alice", KeyParseError::Form),
            ("did:key:f00", KeyParseError::Multibase),
            ("did:key:z0OIl", KeyParseError::Base58),
            ("did:key:z2NEpo7TZRRrLZSi2U", KeyParseError::Codec),
        ];
        for (text, error) in cases {
            assert_eq!(text.parse::<TypedKey>(), Err(error), "{text}");
        }
        let short = format!(
            "did:key:z{}",
            bs58::encode([0xed, 0x01, 1, 2, 3]).into_string()
        );
        assert_eq!(
            short.parse::<TypedKey>(),
            Err(KeyParseError::Length {
                expected: 32,
                found: 3
            })
        );
        assert_eq!("g".repeat(128).parse::<TypedKey>(), Err(KeyParseError::Hex));
    }

    #[test]
    fn an_uncompressed_prefix_is_refused() {
        let mut bytes = from_hex::<33>(BSKY_SECP256K1_HEX);
        bytes[0] = 0x04;
        assert_eq!(
            TypedKey::secp256k1(bytes),
            Err(KeyParseError::NotCompressed)
        );
        let text = did_key(SECP256K1_CODEC, &bytes);
        assert_eq!(text.parse::<TypedKey>(), Err(KeyParseError::NotCompressed));
    }

    #[test]
    fn debug_is_short_and_names_the_family() {
        let key: TypedKey = SPEC_ED25519.parse().unwrap();
        assert_eq!(format!("{key:?}"), "Ed25519(2e6fcce3)");
    }

    #[test]
    fn json_carries_the_text_form() {
        for text in [
            SPEC_ED25519,
            BSKY_SECP256K1,
            PLC_P256,
            W3C_P384,
            RNS_IDENTITY,
        ] {
            let key: TypedKey = text.parse().unwrap();
            let json = serde_json::to_string(&key).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(serde_json::from_str::<TypedKey>(&json).unwrap(), key);
        }
    }

    #[test]
    fn binary_carries_the_tag_and_raw_bytes() {
        for text in [
            SPEC_ED25519,
            BSKY_SECP256K1,
            PLC_P256,
            W3C_P384,
            RNS_IDENTITY,
        ] {
            let key: TypedKey = text.parse().unwrap();
            let bytes = postcard::to_allocvec(&key).unwrap();
            assert_eq!(bytes.len(), 2 + key.as_bytes().len(), "{text}");
            assert_eq!(bytes[1], key.algorithm().tag());
            assert_eq!(postcard::from_bytes::<TypedKey>(&bytes).unwrap(), key);
        }
    }

    #[test]
    fn a_bad_binary_tag_fails_to_deserialize() {
        let error = postcard::from_bytes::<TypedKey>(&[3, 9, 1, 2]).unwrap_err();
        assert!(
            matches!(error, postcard::Error::SerdeDeCustom),
            "must fail on the tag, not on framing: {error:?}"
        );
    }
}
