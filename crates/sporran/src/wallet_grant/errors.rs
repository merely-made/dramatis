use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceGrantError {
    Encode,
    Decode,
    DelegatorMismatch,
    InvalidDelegatorPublicKey,
    InvalidSignatureLength,
}

impl fmt::Display for DeviceGrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode => write!(f, "device grant CBOR encoding failed"),
            Self::Decode => write!(f, "device grant CBOR decoding failed"),
            Self::DelegatorMismatch => write!(f, "delegator keypair does not match payload"),
            Self::InvalidDelegatorPublicKey => {
                write!(f, "device grant carries invalid delegator public key bytes")
            },
            Self::InvalidSignatureLength => {
                write!(f, "device grant signature is not 64 bytes")
            },
        }
    }
}

impl std::error::Error for DeviceGrantError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrappedEpochError {
    WrongEntry,
    UnsupportedWrapFormat(String),
    InvalidWrappedKeyLength,
    Encrypt,
    Decrypt,
}

impl fmt::Display for WrappedEpochError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongEntry => write!(
                f,
                "wrapped epoch material is not the entry for the requested persona and epoch"
            ),
            Self::UnsupportedWrapFormat(format) => {
                write!(f, "unsupported wrapped private epoch format: {format}")
            },
            Self::InvalidWrappedKeyLength => {
                write!(
                    f,
                    "wrapped private epoch bytes are shorter than an XChaCha20 nonce"
                )
            },
            Self::Encrypt => write!(f, "private epoch wrap encryption failed"),
            Self::Decrypt => write!(f, "private epoch wrap decryption failed"),
        }
    }
}

impl std::error::Error for WrappedEpochError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingError {
    Expired,
    Version,
    WrongTicket,
    Commitment,
    Key,
    Encode,
    Mac,
    Persona,
}

impl fmt::Display for PairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Expired => "the pairing's deadline has passed",
            Self::Version => "the pairing ticket is of another version",
            Self::WrongTicket => "the message names another pairing ticket",
            Self::Commitment => "the revealed key does not match the ticket's commitment",
            Self::Mac => "the message does not carry this pairing's MAC",
            Self::Persona => "the bundle names a persona the ticket did not",
            Self::Key => "the exchange refused a key",
            Self::Encode => "a pairing message would not encode",
        })
    }
}

impl std::error::Error for PairingError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingTicketError {
    Encode,
    Decode,
}

impl fmt::Display for PairingTicketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode => write!(f, "remote-auth pairing ticket encoding failed"),
            Self::Decode => write!(f, "remote-auth pairing ticket decoding failed"),
        }
    }
}

impl std::error::Error for PairingTicketError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnrollmentBundleError {
    Encode,
    Decode,
}

impl fmt::Display for EnrollmentBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode => write!(f, "remote-auth enrollment bundle encoding failed"),
            Self::Decode => write!(f, "remote-auth enrollment bundle decoding failed"),
        }
    }
}

impl std::error::Error for EnrollmentBundleError {}
