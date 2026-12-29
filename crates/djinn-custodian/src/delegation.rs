use insigne::delegation::{
    CapabilityScope, DelegationCertificate, DelegationId, DelegationParent, DelegationRevocation,
    delegation_signing_salt,
};

use crate::Refusal;

pub(crate) mod reading;

const CERTIFICATE_DOMAIN: &[u8] = b"personae/delegation-certificate/v1";
const REVOCATION_DOMAIN: &[u8] = b"personae/delegation-revocation/v1";
const MAX_STATEMENT_BYTES: usize = 64 * 1024;

pub fn check(audience: &str, master: &[u8; 32], salt: &[u8], message: &[u8]) -> Result<(), Refusal> {
    if message.len() > MAX_STATEMENT_BYTES {
        return Err(Refusal("statement-too-large"));
    }
    let mut reader = Reader(message);
    let domain = reader.bytes().map_err(|_| Refusal("not-a-delegation"))?;
    let (scope, issuer, canonical) = if domain == CERTIFICATE_DOMAIN {
        let certificate = certificate(&mut reader)?;
        if !certificate.is_well_formed() {
            return Err(Refusal("statement-malformed"));
        }
        (certificate.scope.clone(), certificate.issuer, certificate.signing_bytes())
    } else if domain == REVOCATION_DOMAIN {
        let revocation = revocation(&mut reader)?;
        if !revocation.is_well_formed() {
            return Err(Refusal("statement-malformed"));
        }
        (revocation.scope.clone(), revocation.issuer, revocation.signing_bytes())
    } else {
        return Err(Refusal("not-a-delegation"));
    };
    if !reader.0.is_empty() || canonical != message {
        return Err(Refusal("statement-not-canonical"));
    }
    if scope.domain != audience {
        return Err(Refusal("audience-denied"));
    }
    if &issuer != master {
        return Err(Refusal("issuer-not-profile"));
    }
    if delegation_signing_salt(&scope) != salt {
        return Err(Refusal("salt-not-statement-scope"));
    }
    Ok(())
}

/// Device signatures that need the same question as the main key (D27, D29).
/// A co-op withdrawal is a separate decision. Other withdrawals keep their own policy.
pub fn invitation_audience(
    message: &[u8],
    own_place_transport: impl FnOnce(&DelegationCertificate) -> Result<bool, Refusal>,
) -> Result<Option<String>, Refusal> {
    let mut reader = Reader(message);
    let Ok(domain) = reader.bytes() else {
        return Ok(None);
    };
    let (scope, canonical) = if domain == CERTIFICATE_DOMAIN {
        let value = certificate(&mut reader)?;
        if !value.is_well_formed() {
            return Err(Refusal("statement-malformed"));
        }
        let canonical = value.signing_bytes();
        if !reader.0.is_empty() || canonical != message {
            return Err(Refusal("statement-not-canonical"));
        }
        // A machine binding an existing invitation to its own carrier
        // invites nobody. The holder still verifies the entire parent chain.
        if matches!(value.parent, DelegationParent::Certificate(_))
            && value.remaining_delegation_depth == 0
            && value.scope.domain == "mere.graphshell"
            && value.scope.path_prefix == "/services/projection"
            && value.scope.actions.len() == 1
            && value.scope.actions.contains("connect")
            && own_place_transport(&value)?
        {
            return Ok(None);
        }
        return Ok(Some(value.scope.domain));
    } else if domain == REVOCATION_DOMAIN {
        let value = revocation(&mut reader)?;
        if !value.is_well_formed() {
            return Err(Refusal("statement-malformed"));
        }
        if value.scope.domain != "mere.graphshell"
            || !value.scope.path_prefix.starts_with("/services/projection/coop/")
        {
            return Ok(None);
        }
        (value.scope.clone(), value.signing_bytes())
    } else {
        return Ok(None);
    };
    if !reader.0.is_empty() || canonical != message {
        return Err(Refusal("statement-not-canonical"));
    }
    Ok(Some(scope.domain))
}

fn certificate(reader: &mut Reader<'_>) -> Result<DelegationCertificate, Refusal> {
    if reader.u16()? != 1 {
        return Err(Refusal("statement-version"));
    }
    let parent = match reader.u8()? {
        0 => DelegationParent::Root(reader.array()?),
        1 => DelegationParent::Certificate(DelegationId(reader.array()?)),
        _ => return Err(Refusal("statement-malformed")),
    };
    let issuer = reader.array()?;
    let subject = reader.array()?;
    let scope = scope(reader)?;
    let issued_at = reader.u64()?;
    let not_before = reader.u64()?;
    let expires = match reader.u8()? {
        0 => None,
        1 => Some(reader.u64()?),
        _ => return Err(Refusal("statement-malformed")),
    };
    let depth = reader.u16()?;
    let nonce = reader.array()?;
    Ok(DelegationCertificate::new(
        parent, issuer, subject, scope, issued_at, not_before, expires, depth, nonce,
    ))
}

fn revocation(reader: &mut Reader<'_>) -> Result<DelegationRevocation, Refusal> {
    if reader.u16()? != 1 {
        return Err(Refusal("statement-version"));
    }
    let certificate = DelegationId(reader.array()?);
    let issuer = reader.array()?;
    let scope = scope(reader)?;
    let at = reader.u64()?;
    let nonce = reader.array()?;
    Ok(DelegationRevocation::new(certificate, issuer, scope, at, nonce))
}

fn scope(reader: &mut Reader<'_>) -> Result<CapabilityScope, Refusal> {
    let domain = reader.string()?;
    let resource = reader.bytes()?.to_vec();
    let path_prefix = reader.string()?;
    let count = reader.u64()?;
    if count > 256 {
        return Err(Refusal("statement-malformed"));
    }
    let mut actions = std::collections::BTreeSet::new();
    for _ in 0..count {
        actions.insert(reader.string()?);
    }
    Ok(CapabilityScope {
        domain,
        resource,
        path_prefix,
        actions,
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refusal> {
        if self.0.len() < n {
            return Err(Refusal("statement-truncated"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, Refusal> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Refusal> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("two bytes")))
    }

    fn u64(&mut self) -> Result<u64, Refusal> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("eight bytes")))
    }

    fn array(&mut self) -> Result<[u8; 32], Refusal> {
        Ok(self.take(32)?.try_into().expect("thirty-two bytes"))
    }

    fn bytes(&mut self) -> Result<&'a [u8], Refusal> {
        let len = usize::try_from(self.u64()?).map_err(|_| Refusal("statement-malformed"))?;
        self.take(len)
    }

    fn string(&mut self) -> Result<String, Refusal> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| Refusal("statement-malformed"))
    }
}
