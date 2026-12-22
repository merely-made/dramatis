use insigne::delegation::{
    CapabilityScope, DelegationCertificate, DelegationRevocation, SignedDelegationCertificate,
    SignedDelegationRevocation, delegation_signing_salt,
};
use thiserror::Error;

use crate::IdentityProvider;

pub trait Issue: Sized {
    type Statement;

    fn issue<P: IdentityProvider>(
        provider: &P,
        statement: Self::Statement,
    ) -> Result<Self, DelegationError>;
}

impl Issue for SignedDelegationCertificate {
    type Statement = DelegationCertificate;

    fn issue<P: IdentityProvider>(
        provider: &P,
        certificate: DelegationCertificate,
    ) -> Result<Self, DelegationError> {
        if !certificate.is_well_formed() {
            return Err(DelegationError::MalformedCertificate);
        }
        if provider.master_public_key().to_bytes() != certificate.issuer {
            return Err(DelegationError::WrongIssuer);
        }
        let (signer, signature) =
            sign_scoped(provider, &certificate.scope, &certificate.signing_bytes())?;
        Ok(Self::from_parts(certificate, signer, signature))
    }
}

impl Issue for SignedDelegationRevocation {
    type Statement = DelegationRevocation;

    fn issue<P: IdentityProvider>(
        provider: &P,
        revocation: DelegationRevocation,
    ) -> Result<Self, DelegationError> {
        if !revocation.is_well_formed() {
            return Err(DelegationError::MalformedRevocation);
        }
        if provider.master_public_key().to_bytes() != revocation.issuer {
            return Err(DelegationError::WrongIssuer);
        }
        let (signer, signature) =
            sign_scoped(provider, &revocation.scope, &revocation.signing_bytes())?;
        Ok(Self::from_parts(revocation, signer, signature))
    }
}

fn sign_scoped<P: IdentityProvider>(
    provider: &P,
    scope: &CapabilityScope,
    message: &[u8],
) -> Result<(insigne::DerivedKeyAttestation, Vec<u8>), DelegationError> {
    let salt = delegation_signing_salt(scope);
    let signer = provider
        .attest_derived_key(&salt)
        .map_err(|_| DelegationError::Identity)?;
    let (public_key, signature) = provider
        .sign_derived(&salt, message)
        .map_err(|_| DelegationError::Identity)?;
    if public_key != *signer.derived() {
        return Err(DelegationError::Identity);
    }
    Ok((signer, signature.to_vec()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum DelegationError {
    #[error("delegation certificate is malformed")]
    MalformedCertificate,
    #[error("delegation revocation is malformed")]
    MalformedRevocation,
    #[error("signing identity does not match delegation issuer")]
    WrongIssuer,
    #[error("identity provider could not derive delegation signer")]
    Identity,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InMemoryProvider;
    use insigne::delegation::{DelegationId, DelegationParent};

    fn scope(path: &str, actions: &[&str]) -> CapabilityScope {
        CapabilityScope {
            domain: "moot".into(),
            resource: vec![9; 32],
            path_prefix: path.into(),
            actions: actions.iter().map(|action| (*action).into()).collect(),
        }
    }

    fn certificate(
        provider: &InMemoryProvider,
        parent: DelegationParent,
        subject: [u8; 32],
        path: &str,
        actions: &[&str],
        depth: u16,
    ) -> DelegationCertificate {
        DelegationCertificate::new(
            parent,
            provider.master_public_key().to_bytes(),
            subject,
            scope(path, actions),
            5,
            10,
            Some(100),
            depth,
            [depth as u8 + 1; 32],
        )
    }

    #[test]
    fn certificate_verifies_and_binds_every_signed_field() {
        let issuer = InMemoryProvider::from_seed([1; 32]);
        let subject = InMemoryProvider::from_seed([2; 32]);
        let signed = SignedDelegationCertificate::issue(
            &issuer,
            certificate(
                &issuer,
                DelegationParent::Root([7; 32]),
                subject.master_public_key().to_bytes(),
                "moot/fauna",
                &["read", "write"],
                2,
            ),
        )
        .unwrap();
        signed.check().expect("an issued certificate checks");

        let mut tampered = signed.clone();
        tampered.certificate.scope.path_prefix = "moot/secret".into();
        assert_eq!(tampered.check(), Err(insigne::CheckFault::BadSignature));
    }

    #[test]
    fn child_must_narrow_scope_time_and_delegation_depth() {
        let root_holder = InMemoryProvider::from_seed([1; 32]);
        let child_holder = InMemoryProvider::from_seed([2; 32]);
        let leaf = InMemoryProvider::from_seed([3; 32]);
        let parent = certificate(
            &root_holder,
            DelegationParent::Root([7; 32]),
            child_holder.master_public_key().to_bytes(),
            "moot/fauna",
            &["read", "write"],
            2,
        );
        let child = certificate(
            &child_holder,
            DelegationParent::Certificate(parent.id()),
            leaf.master_public_key().to_bytes(),
            "moot/fauna/research",
            &["read"],
            1,
        );
        assert!(child.attenuates(&parent));

        let mut widened = child.clone();
        widened.scope.path_prefix = "moot".into();
        assert!(!widened.attenuates(&parent));
        let mut endless = child.clone();
        endless.expires_at_ms = None;
        assert!(!endless.attenuates(&parent));
        let mut deep = child;
        deep.remaining_delegation_depth = 2;
        assert!(!deep.attenuates(&parent));
    }

    #[test]
    fn revocation_is_bound_to_issuer_scope_and_target() {
        let issuer = InMemoryProvider::from_seed([1; 32]);
        let signed = SignedDelegationRevocation::issue(
            &issuer,
            DelegationRevocation::new(
                DelegationId([8; 32]),
                issuer.master_public_key().to_bytes(),
                scope("moot/fauna", &["write"]),
                50,
                [5; 32],
            ),
        )
        .unwrap();
        signed.check().expect("an issued revocation checks");

        let mut tampered = signed;
        tampered.revocation.certificate = DelegationId([9; 32]);
        assert_eq!(tampered.check(), Err(insigne::CheckFault::BadSignature));
    }
}
