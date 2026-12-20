use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocumentError {
    Json(String),
    DuplicateKey(String),
    NotAnObject,
    NumberPresent,
    ProofMissing,
    ProofIsArray,
    ProofNotObject,
    AlreadySigned,
    PreviousProof,
    WrongProofType,
    WrongCryptosuite,
    MissingVerificationMethod,
    MissingProofPurpose,
    FieldNotString(&'static str),
    WrongPurpose,
    WrongDomain,
    WrongChallenge,
    InvalidCreated,
    ContextMismatch,
    MissingProofValue,
    ProofValueEncoding,
    ProofValueLength,
    NotDidKey,
    MultikeyEncoding,
    MultikeyPrefix,
    MultikeyLength,
    UnresolvedVerificationMethod,
    BadPublicKey,
    SignerKeyMismatch,
    BadSignature,
    Canonicalization(String),
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(message) => write!(f, "not JSON: {message}"),
            Self::DuplicateKey(key) => write!(f, "duplicate object key {key:?}"),
            Self::NotAnObject => f.write_str("document is not a JSON object"),
            Self::NumberPresent => f.write_str("document holds a JSON number"),
            Self::ProofMissing => f.write_str("document has no proof"),
            Self::ProofIsArray => f.write_str("proof sets are not accepted"),
            Self::ProofNotObject => f.write_str("proof is not an object"),
            Self::AlreadySigned => f.write_str("document already carries a proof"),
            Self::PreviousProof => f.write_str("proof chains are not accepted"),
            Self::WrongProofType => f.write_str("proof type is not DataIntegrityProof"),
            Self::WrongCryptosuite => f.write_str("cryptosuite is not eddsa-jcs-2022"),
            Self::MissingVerificationMethod => f.write_str("proof has no verificationMethod"),
            Self::MissingProofPurpose => f.write_str("proof has no proofPurpose"),
            Self::FieldNotString(name) => write!(f, "proof field {name} is not a string"),
            Self::WrongPurpose => f.write_str("proof purpose is not the expected one"),
            Self::WrongDomain => f.write_str("proof domain is not the expected one"),
            Self::WrongChallenge => f.write_str("proof challenge is not the expected one"),
            Self::InvalidCreated => f.write_str("created is not an XML Schema dateTimeStamp"),
            Self::ContextMismatch => {
                f.write_str("document @context does not begin with the proof's")
            },
            Self::MissingProofValue => f.write_str("proof has no proofValue"),
            Self::ProofValueEncoding => f.write_str("proofValue is not base58-btc multibase"),
            Self::ProofValueLength => f.write_str("proofValue is not 64 bytes"),
            Self::NotDidKey => f.write_str("verification method is not a did:key URL"),
            Self::MultikeyEncoding => f.write_str("Multikey is not base58-btc multibase"),
            Self::MultikeyPrefix => f.write_str("Multikey is not an Ed25519 key (0xed01)"),
            Self::MultikeyLength => f.write_str("Multikey is not 34 bytes"),
            Self::UnresolvedVerificationMethod => {
                f.write_str("verification method names no key the caller knows")
            },
            Self::BadPublicKey => f.write_str("key bytes are not an Ed25519 point"),
            Self::SignerKeyMismatch => {
                f.write_str("signing function's signature does not match the verification method")
            },
            Self::BadSignature => f.write_str("signature does not check"),
            Self::Canonicalization(message) => write!(f, "JCS refused the value: {message}"),
        }
    }
}

impl std::error::Error for DocumentError {}

#[derive(Debug)]
pub enum SignError<E> {
    Document(DocumentError),
    Signer(E),
}

impl<E> From<DocumentError> for SignError<E> {
    fn from(error: DocumentError) -> Self {
        Self::Document(error)
    }
}

impl<E: fmt::Display> fmt::Display for SignError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document(error) => error.fmt(f),
            Self::Signer(error) => write!(f, "signing function failed: {error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for SignError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Document(error) => Some(error),
            Self::Signer(error) => Some(error),
        }
    }
}
