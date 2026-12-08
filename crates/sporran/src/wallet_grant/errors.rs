// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The typed failures every grant, pairing, and enrollment path returns.

use std::fmt;

/// Wire/validation error for a signed device grant.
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

/// Crypto/format error for wrapped private-epoch material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrappedEpochError {
    /// The material is not the entry for the requested persona and epoch.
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

/// Why a pairing exchange stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingError {
    /// The pairing's deadline has passed.
    Expired,
    /// A ticket of a schema version this code does not read.
    Version,
    /// A response or reveal that names another ticket.
    WrongTicket,
    /// The revealed key is not the one the ticket committed to.
    Commitment,
    /// A key the exchange refuses.
    Key,
    /// A message that would not encode.
    Encode,
    /// Bytes that do not carry this pairing's MAC.
    Mac,
    /// A bundle that names a persona its ticket did not.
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

/// Encode/decode failure for remote-auth pairing tickets.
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

/// Encode/decode failure for a remote-auth enrollment bundle.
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
