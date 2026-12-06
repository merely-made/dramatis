// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! User certificates minted inside custody: the one path `mint` and the
//! custodian's `MintSshCertificate` share. The CA key is derived from the
//! profile's master here and never leaves this call.

use personae::enroll::device_id_for_host;
use personae::ssh_ca::{HostCertRequest, MAX_CERT_TTL_MS, SshCertAuthority, UserCertRequest};
use personae::ssh_face::FacePolicy;
use personae::InMemoryProvider;
use ssh_key::certificate::Certificate;
use ssh_key::public::PublicKey;

use crate::custody::vault::Profile;
use crate::custody::{ssh_face, ssh_krl};

/// What one certificate is for. Restrictions the face stores are applied on
/// top; a request may add one to an unrestricted face but never replace it.
pub struct MintInput<'a> {
    /// The key the holder will present.
    pub subject: &'a PublicKey,
    /// Accounts the certificate may name; each must be one the face carries.
    pub principals: &'a [String],
    /// Requested lifetime; the certificate never exceeds [`MAX_CERT_TTL_MS`].
    pub valid_for_ms: u64,
    /// The machine holding the credential (revocation is per device).
    pub device_name: &'a str,
    /// An extra forced command, when the face stores none.
    pub force_command: Option<String>,
    /// An extra source-address list, when the face stores none.
    pub source_address: Option<String>,
}

/// Mint a user certificate for `input` under `profile`'s face policy.
pub fn mint_user_certificate(
    profile: &Profile,
    policy: &FacePolicy,
    input: &MintInput<'_>,
    now_ms: u64,
) -> Result<Certificate, String> {
    if input.principals.is_empty() {
        return Err("a certificate needs at least one principal".into());
    }
    if let Some(bad) = input.principals.iter().find(|p| !policy.principals.contains(p)) {
        return Err(format!(
            "face {:?} may not name principal {bad:?} (it carries: {})",
            profile.id.0,
            policy.principals.join(", ")
        ));
    }
    let ledger = ssh_krl::load_ledger(profile).map_err(|e| e.to_string())?;
    let provider = InMemoryProvider::from_seed(profile.master.to_seed());
    let grant = personae::ssh_ca::self_grant(
        &provider,
        device_id_for_host(input.device_name),
        &policy.action_refs(),
        input.valid_for_ms,
        now_ms,
    )
    .map_err(|err| format!("issue the ssh grant: {err}"))?;
    let ca = SshCertAuthority::derive(&provider).map_err(|err| format!("derive the CA: {err}"))?;
    ca.mint_user_cert(
        &UserCertRequest {
            grant: &grant,
            subject: input.subject,
            principals: input.principals.to_vec(),
            force_command: input.force_command.clone().or_else(|| policy.force_command.clone()),
            source_address: input.source_address.clone().or_else(|| policy.source_address.clone()),
            ledger: &ledger,
        },
        now_ms,
    )
    .map_err(|err| err.to_string())
}

/// Mint a host certificate for `subject`, naming `hosts`, for `days`.
pub fn mint_host_certificate(
    profile: &Profile,
    subject: &PublicKey,
    hosts: &[String],
    days: u64,
    now_ms: u64,
) -> Result<Certificate, String> {
    if days == 0 {
        return Err("a host certificate needs at least one day".into());
    }
    let valid_for_ms = days.checked_mul(86_400_000).ok_or("--days is too large")?;
    let provider = InMemoryProvider::from_seed(profile.master.to_seed());
    let ca = SshCertAuthority::derive(&provider).map_err(|err| format!("derive the CA: {err}"))?;
    ca.mint_host_cert(
        &HostCertRequest { subject, principals: hosts.to_vec(), valid_for_ms },
        now_ms,
    )
    .map_err(|err| err.to_string())
}

/// Why a certificate request was refused; `code` is the wire refusal.
#[derive(Debug, PartialEq, Eq)]
pub enum MintRefusal {
    /// The vault is locked.
    Locked,
    /// The lifetime is zero or above twelve hours.
    Lifetime,
    /// The public key text is not an OpenSSH public key.
    PublicKey,
    /// No principals, or one the face does not carry.
    Principals(String),
    /// Anything else the mint refused.
    Other(String),
}

impl MintRefusal {
    /// A stable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Lifetime => "certificate-lifetime",
            Self::PublicKey => "certificate-public-key",
            Self::Principals(_) => "certificate-principals",
            Self::Other(_) => "certificate-refused",
        }
    }
}

/// The strict form the custodian serves: lifetime at most twelve hours (not
/// clamped), principals the face carries, key given as OpenSSH text. Returns
/// the certificate in OpenSSH text form.
pub fn mint_for_request(
    profile: &Profile,
    public_key: &str,
    principals: &[String],
    valid_for_secs: u64,
    device_name: &str,
    now_ms: u64,
) -> Result<String, MintRefusal> {
    if valid_for_secs == 0 || valid_for_secs > MAX_CERT_TTL_MS / 1000 {
        return Err(MintRefusal::Lifetime);
    }
    let subject = PublicKey::from_openssh(public_key.trim()).map_err(|_| MintRefusal::PublicKey)?;
    let policy = ssh_face::effective_policy(profile).map_err(|e| MintRefusal::Other(e.to_string()))?;
    if principals.is_empty() || principals.iter().any(|p| !policy.principals.contains(p)) {
        return Err(MintRefusal::Principals(format!(
            "face {:?} carries: {}",
            profile.id.0,
            policy.principals.join(", ")
        )));
    }
    let input = MintInput {
        subject: &subject,
        principals,
        valid_for_ms: valid_for_secs * 1000,
        device_name,
        force_command: None,
        source_address: None,
    };
    let cert = mint_user_certificate(profile, &policy, &input, now_ms).map_err(MintRefusal::Other)?;
    cert.to_openssh().map_err(|e| MintRefusal::Other(e.to_string()))
}
