mod reader;
mod slot;
#[cfg(test)]
mod tests_profile;
#[cfg(test)]
mod tests_published;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use coset::{
    CoseEncrypt, CoseEncryptBuilder, HeaderBuilder, ProtectedHeader, TaggedCborSerializable,
};
use zeroize::Zeroizing;

use slot::Slot;

type Key32 = Zeroizing<[u8; 32]>;

pub const CONTENT_TYPE: &str = "mere.padlock/1";
pub const MAX_FILE_BYTES: usize = 16 * 1024;
pub const MAX_SLOTS: usize = 16;
pub const MAX_OS_BLOB_BYTES: usize = 2048;

pub const LABEL_KDF: i64 = -65537;
pub const LABEL_KDF_SALT: i64 = -65538;
pub const LABEL_KDF_M: i64 = -65539;
pub const LABEL_KDF_T: i64 = -65540;
pub const LABEL_KDF_P: i64 = -65541;
pub const LABEL_KDF_V: i64 = -65542;
pub const LABEL_OS_BLOB: i64 = -65543;

const BODY_PROTECTED: &[u8] = b"\xa2\x01\x18\x18\x03\x6emere.padlock/1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Argon2Params {
    pub const DEFAULT: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 4,
    };
    pub const FLOOR: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };
    pub const CEILING: Self = Self {
        m_kib: 1024 * 1024,
        t: 16,
        p: 16,
    };

    fn check(self) -> Result<(), PadlockError> {
        let (lo, hi) = (Self::FLOOR, Self::CEILING);
        let within = (lo.m_kib..=hi.m_kib).contains(&self.m_kib)
            && (lo.t..=hi.t).contains(&self.t)
            && (lo.p..=hi.p).contains(&self.p)
            && self.m_kib >= 8 * self.p;
        if within {
            Ok(())
        } else {
            Err(PadlockError::KdfBounds)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Passphrase,
    Kek,
    Foreign,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    pub kid: String,
    pub kind: SlotKind,
    pub os_blob: Option<Vec<u8>>,
}

pub enum SlotInput<'a> {
    Passphrase(&'a str),
    Kek {
        kid: &'a str,
        kek: &'a [u8; 32],
    },
}

pub enum NewSlot<'a> {
    Passphrase {
        kid: &'a str,
        passphrase: &'a str,
        params: Argon2Params,
    },
    Kek {
        kid: &'a str,
        kek: &'a [u8; 32],
        os_blob: Option<&'a [u8]>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PadlockError {
    TooLarge,
    Malformed,
    TrailingBytes,
    NotTagged,
    NotDeterministic,
    DuplicateLabel,
    LabelInBothBuckets,
    Critical,
    Structure,
    NoSlots,
    TooManySlots,
    Version,
    WrongAlg,
    BodyHeader,
    IvLength,
    CiphertextLength,
    SlotProtected,
    SlotLabel,
    WrappedKeyLength,
    KdfLabels,
    KdfBounds,
    SaltLength,
    Kid,
    DuplicateKid,
    OsBlob,
    NoMatchingSlot,
    WrongSecret,
    BodyAuthentication,
    BindingRefused,
    LastSlot,
    UnknownKid,
    KidExists,
    Randomness,
    Kdf,
}

impl std::fmt::Display for PadlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "padlock: {self:?}")
    }
}

impl std::error::Error for PadlockError {}

#[derive(Clone)]
pub struct Padlock {
    body: CoseEncrypt,
    slots: Vec<Slot>,
}

fn random<const N: usize>() -> Result<[u8; N], PadlockError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| PadlockError::Randomness)?;
    Ok(out)
}

impl Padlock {
    pub fn parse(bytes: &[u8]) -> Result<Self, PadlockError> {
        let (body, slots) = reader::parse(bytes)?;
        Ok(Self { body, slots })
    }

    pub fn create(root: &[u8; 32], first: &NewSlot<'_>) -> Result<Self, PadlockError> {
        let cek = Zeroizing::new(random::<32>()?);
        Self::create_with(root, &cek, random()?, first, random()?)
    }

    pub(crate) fn create_with(
        root: &[u8; 32],
        cek: &[u8; 32],
        iv: [u8; 12],
        first: &NewSlot<'_>,
        salt: [u8; 16],
    ) -> Result<Self, PadlockError> {
        let cipher = ChaCha20Poly1305::new_from_slice(cek).map_err(|_| PadlockError::Kdf)?;
        let protected = ProtectedHeader {
            original_data: Some(BODY_PROTECTED.to_vec()),
            header: HeaderBuilder::new()
                .algorithm(coset::iana::Algorithm::ChaCha20Poly1305)
                .content_type(CONTENT_TYPE.to_string())
                .build(),
        };
        let nonce = Nonce::from(iv);
        let body = CoseEncryptBuilder::new()
            .protected(protected.header.clone())
            .unprotected(HeaderBuilder::new().iv(iv.to_vec()).build())
            .try_create_ciphertext(root, b"", |msg, aad| {
                cipher
                    .encrypt(&nonce, Payload { msg, aad })
                    .map_err(|_| PadlockError::Kdf)
            })?
            .build();
        let body = CoseEncrypt { protected, ..body };
        let slot = slot::build(first, cek, salt)?;
        Self {
            body,
            slots: vec![slot],
        }
        .reparsed()
    }

    pub fn unlock(
        &self,
        input: &SlotInput<'_>,
        verify: impl FnOnce(&[u8; 32]) -> bool,
    ) -> Result<Zeroizing<[u8; 32]>, PadlockError> {
        self.open(input, verify).map(|(root, _)| root)
    }

    fn open(
        &self,
        input: &SlotInput<'_>,
        verify: impl FnOnce(&[u8; 32]) -> bool,
    ) -> Result<(Key32, Key32), PadlockError> {
        let cek = self.cek(input)?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(cek.as_ref()).map_err(|_| PadlockError::Kdf)?;
        let nonce =
            Nonce::try_from(&self.body.unprotected.iv[..]).map_err(|_| PadlockError::IvLength)?;
        let plain = Zeroizing::new(self.body.decrypt_ciphertext(
            b"",
            || PadlockError::CiphertextLength,
            |msg, aad| {
                cipher
                    .decrypt(&nonce, Payload { msg, aad })
                    .map_err(|_| PadlockError::BodyAuthentication)
            },
        )?);
        let mut root = Zeroizing::new([0u8; 32]);
        root.copy_from_slice(plain.get(..32).ok_or(PadlockError::BodyAuthentication)?);
        if !verify(&root) {
            return Err(PadlockError::BindingRefused);
        }
        Ok((root, cek))
    }

    fn cek(&self, input: &SlotInput<'_>) -> Result<Zeroizing<[u8; 32]>, PadlockError> {
        self.cek_at(input).map(|(_, cek)| cek)
    }

    pub fn opening_kid(&self, input: &SlotInput<'_>) -> Result<String, PadlockError> {
        self.cek_at(input).map(|(at, _)| self.slots[at].kid.clone())
    }

    fn cek_at(&self, input: &SlotInput<'_>) -> Result<(usize, Key32), PadlockError> {
        let wrapped = |s: &Slot| s.recipient.ciphertext.clone().unwrap_or_default();
        match input {
            SlotInput::Passphrase(passphrase) => {
                let mut tried = false;
                for (at, s) in self.slots.iter().enumerate() {
                    if s.kind != SlotKind::Passphrase {
                        continue;
                    }
                    tried = true;
                    let Some((salt, params)) = s.kdf else {
                        continue;
                    };
                    let kek = slot::passphrase_kek(passphrase, &salt, params)?;
                    if let Some(cek) = slot::unwrap(&kek, &wrapped(s)) {
                        return Ok((at, cek));
                    }
                }
                Err(if tried {
                    PadlockError::WrongSecret
                } else {
                    PadlockError::NoMatchingSlot
                })
            },
            SlotInput::Kek { kid, kek } => {
                let at = self
                    .slots
                    .iter()
                    .position(|s| s.kind == SlotKind::Kek && s.kid == *kid)
                    .ok_or(PadlockError::NoMatchingSlot)?;
                slot::unwrap(kek, &wrapped(&self.slots[at]))
                    .map(|cek| (at, cek))
                    .ok_or(PadlockError::WrongSecret)
            },
        }
    }

    pub fn add_slot(
        &mut self,
        with: &SlotInput<'_>,
        verify: impl FnOnce(&[u8; 32]) -> bool,
        new: &NewSlot<'_>,
    ) -> Result<(), PadlockError> {
        self.add_slot_with(with, verify, new, random()?)
    }

    pub(crate) fn add_slot_with(
        &mut self,
        with: &SlotInput<'_>,
        verify: impl FnOnce(&[u8; 32]) -> bool,
        new: &NewSlot<'_>,
        salt: [u8; 16],
    ) -> Result<(), PadlockError> {
        let kid = match new {
            NewSlot::Passphrase { kid, .. } | NewSlot::Kek { kid, .. } => *kid,
        };
        if self.slots.iter().any(|s| s.kid == kid) {
            return Err(PadlockError::KidExists);
        }
        if self.slots.len() >= MAX_SLOTS {
            return Err(PadlockError::TooManySlots);
        }
        let (_root, cek) = self.open(with, verify)?;
        let mut next = self.clone();
        next.slots.push(slot::build(new, &cek, salt)?);
        *self = next.reparsed()?;
        Ok(())
    }

    pub fn remove_slot(&mut self, kid: &str) -> Result<(), PadlockError> {
        let at = self
            .slots
            .iter()
            .position(|s| s.kid == kid)
            .ok_or(PadlockError::UnknownKid)?;
        let mut next = self.clone();
        next.slots.remove(at);
        if next.slots.iter().all(|s| s.kind == SlotKind::Foreign) {
            return Err(PadlockError::LastSlot);
        }
        *self = next.reparsed()?;
        Ok(())
    }

    #[must_use]
    pub fn slots(&self) -> Vec<SlotInfo> {
        self.slots
            .iter()
            .map(|s| SlotInfo {
                kid: s.kid.clone(),
                kind: s.kind,
                os_blob: s.os_blob.clone(),
            })
            .collect()
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, PadlockError> {
        let mut cose = self.body.clone();
        cose.recipients = self.slots.iter().map(|s| s.recipient.clone()).collect();
        cose.to_tagged_vec().map_err(|_| PadlockError::Structure)
    }

    fn reparsed(self) -> Result<Self, PadlockError> {
        Self::parse(&self.to_bytes()?)
    }
}
