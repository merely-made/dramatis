use insigne::CheckFault;
use ssh_key::certificate::{Builder, CertType, Certificate};
use ssh_key::private::{Ed25519Keypair as SshEd25519Keypair, PrivateKey};
use ssh_key::public::PublicKey;
use ssh_key::{Fingerprint, HashAlg};

use crate::carry::{
    ACTION_SSH_AGENT_FORWARD, ACTION_SSH_LOGIN, ACTION_SSH_PORT_FORWARD, ACTION_SSH_PTY,
    DEVICE_AUTHORITY_DOMAIN,
};
use crate::{IdentityError, IdentityProvider};
use insigne::DerivedKeyAttestation;
use insigne::delegation::{DelegationId, SignedDelegationCertificate};

pub const SSH_CA_MOD_ID: &str = "ssh-ca";

const SSH_CA_SALT_DOMAIN: &[u8] = b"personae/ssh-certificate-authority/v1";

pub const MAX_CERT_TTL_MS: u64 = 12 * 60 * 60 * 1000;

pub fn ssh_ca_salt() -> Vec<u8> {
    SSH_CA_SALT_DOMAIN.to_vec()
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CertMintError {
    #[error("the delegation grant does not check: {0}")]
    UnverifiedGrant(CheckFault),
    #[error("expected a {DEVICE_AUTHORITY_DOMAIN} grant, found domain {0:?}")]
    WrongDomain(String),
    #[error("the grant does not carry the {ACTION_SSH_LOGIN} action")]
    NoLoginAction,
    #[error("the grant is not valid at {at_ms}ms")]
    OutsideGrantWindow {
        at_ms: u64,
    },
    #[error("refusing to mint a certificate with no principals")]
    NoPrincipals,
    #[error("device serial {serial} is revoked; this vault will not certify it")]
    RevokedDevice {
        serial: u64,
    },
    #[error("could not derive the certificate authority key")]
    Identity,
    #[error("openssh certificate encoding: {0}")]
    Encoding(String),
}

pub struct UserCertRequest<'a> {
    pub grant: &'a SignedDelegationCertificate,
    pub subject: &'a PublicKey,
    pub principals: Vec<String>,
    pub force_command: Option<String>,
    pub source_address: Option<String>,
    pub ledger: &'a crate::ssh_krl::RevocationLedger,
}

pub struct HostCertRequest<'a> {
    pub subject: &'a PublicKey,
    pub principals: Vec<String>,
    pub valid_for_ms: u64,
}

pub struct SshCertAuthority {
    private: PrivateKey,
    attestation: DerivedKeyAttestation,
}

impl SshCertAuthority {
    pub fn derive<P: IdentityProvider>(provider: &P) -> Result<Self, IdentityError> {
        let salt = ssh_ca_salt();
        let attestation = provider.attest_derived_key(&salt)?;
        let derived = provider.derive_keypair(&salt)?;
        let mut seed = derived.to_seed();
        let keypair = SshEd25519Keypair::from_seed(&seed);
        seed.fill(0);
        let mut private = PrivateKey::from(keypair);
        private.set_comment("personae ssh certificate authority");
        Ok(Self {
            private,
            attestation,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::from(&self.private)
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.public_key().fingerprint(HashAlg::Sha256)
    }

    pub fn attestation(&self) -> &DerivedKeyAttestation {
        &self.attestation
    }

    pub fn trusted_user_ca_line(&self) -> Result<String, CertMintError> {
        self.public_key()
            .to_openssh()
            .map_err(|err| CertMintError::Encoding(err.to_string()))
    }

    pub fn known_hosts_ca_line(&self, patterns: &str) -> Result<String, CertMintError> {
        Ok(format!(
            "@cert-authority {patterns} {}",
            self.trusted_user_ca_line()?
        ))
    }

    pub fn mint_user_cert(
        &self,
        request: &UserCertRequest<'_>,
        now_ms: u64,
    ) -> Result<Certificate, CertMintError> {
        let grant = check_grant(request.grant, now_ms)?;
        if request.principals.is_empty() {
            return Err(CertMintError::NoPrincipals);
        }
        let serial = device_serial(&request.grant.certificate.scope.resource);
        if request.ledger.is_revoked(serial) {
            return Err(CertMintError::RevokedDevice { serial });
        }

        let (valid_after, valid_before) = user_cert_window(request.grant, now_ms);
        let mut builder = Builder::new(
            nonce(&grant, now_ms),
            request.subject.key_data().clone(),
            valid_after,
            valid_before,
        )
        .map_err(encoding)?;
        builder.cert_type(CertType::User).map_err(encoding)?;
        builder.key_id(key_id_for(&grant)).map_err(encoding)?;
        builder.serial(serial).map_err(encoding)?;
        builder.comment("personae").map_err(encoding)?;
        for principal in &request.principals {
            builder.valid_principal(principal).map_err(encoding)?;
        }

        let actions = &request.grant.certificate.scope.actions;
        if actions.contains(ACTION_SSH_PTY) {
            builder.extension("permit-pty", "").map_err(encoding)?;
        }
        if actions.contains(ACTION_SSH_AGENT_FORWARD) {
            builder
                .extension("permit-agent-forwarding", "")
                .map_err(encoding)?;
        }
        if actions.contains(ACTION_SSH_PORT_FORWARD) {
            builder
                .extension("permit-port-forwarding", "")
                .map_err(encoding)?;
        }

        if let Some(command) = &request.force_command {
            builder
                .critical_option("force-command", command.as_str())
                .map_err(encoding)?;
        }
        if let Some(addresses) = &request.source_address {
            builder
                .critical_option("source-address", addresses.as_str())
                .map_err(encoding)?;
        }

        builder.sign(&self.private).map_err(encoding)
    }

    pub fn mint_host_cert(
        &self,
        request: &HostCertRequest<'_>,
        now_ms: u64,
    ) -> Result<Certificate, CertMintError> {
        if request.principals.is_empty() {
            return Err(CertMintError::NoPrincipals);
        }
        let valid_after = now_ms / 1000;
        let valid_before = (now_ms.saturating_add(request.valid_for_ms)) / 1000;
        let mut builder = Builder::new(
            nonce_bytes(now_ms, request.principals.len() as u64),
            request.subject.key_data().clone(),
            valid_after,
            valid_before,
        )
        .map_err(encoding)?;
        builder.cert_type(CertType::Host).map_err(encoding)?;
        builder
            .key_id(format!("personae-host-{}", request.principals[0]))
            .map_err(encoding)?;
        for principal in &request.principals {
            builder.valid_principal(principal).map_err(encoding)?;
        }
        builder.sign(&self.private).map_err(encoding)
    }
}

pub fn self_grant<P: IdentityProvider>(
    provider: &P,
    device: crate::carry::DeviceId,
    actions: &[&str],
    valid_for_ms: u64,
    now_ms: u64,
) -> Result<SignedDelegationCertificate, crate::delegation::DelegationError> {
    crate::carry::issue_self_grant(provider, device, actions, valid_for_ms, now_ms)
}

pub fn device_serial(device_resource: &[u8]) -> u64 {
    let digest = blake3::hash(device_resource);
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(bytes).max(1)
}

pub fn serial_for_device(device: crate::carry::DeviceId) -> u64 {
    device_serial(device.as_uuid().as_bytes())
}

pub fn key_id_for(grant: &DelegationId) -> String {
    let mut out = String::with_capacity(2 * grant.0.len());
    for byte in grant.0 {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn check_grant(
    grant: &SignedDelegationCertificate,
    now_ms: u64,
) -> Result<DelegationId, CertMintError> {
    let checked = grant.check().map_err(CertMintError::UnverifiedGrant)?;
    let certificate = checked.certificate();
    if certificate.scope.domain != DEVICE_AUTHORITY_DOMAIN {
        return Err(CertMintError::WrongDomain(certificate.scope.domain.clone()));
    }
    if !certificate.scope.actions.contains(ACTION_SSH_LOGIN) {
        return Err(CertMintError::NoLoginAction);
    }
    if !certificate.covers(&certificate.scope.path_prefix, ACTION_SSH_LOGIN, now_ms) {
        return Err(CertMintError::OutsideGrantWindow { at_ms: now_ms });
    }
    Ok(checked.id())
}

fn user_cert_window(grant: &SignedDelegationCertificate, now_ms: u64) -> (u64, u64) {
    let ceiling = now_ms.saturating_add(MAX_CERT_TTL_MS);
    let end_ms = match grant.certificate.expires_at_ms {
        Some(expires) => expires.min(ceiling),
        None => ceiling,
    };
    let start_ms = now_ms.max(grant.certificate.not_before_ms);
    (start_ms / 1000, end_ms / 1000)
}

fn nonce(grant: &DelegationId, now_ms: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(24);
    bytes.extend_from_slice(&grant.0[..16]);
    bytes.extend_from_slice(&now_ms.to_le_bytes());
    bytes
}

fn nonce_bytes(now_ms: u64, salt: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16);
    bytes.extend_from_slice(&now_ms.to_le_bytes());
    bytes.extend_from_slice(&salt.to_le_bytes());
    bytes
}

fn encoding(err: ssh_key::Error) -> CertMintError {
    CertMintError::Encoding(err.to_string())
}

#[cfg(test)]
mod tests;
