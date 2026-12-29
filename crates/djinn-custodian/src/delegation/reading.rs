//! Machine joining D19, D23 and D32. A previous consent is demonstrated by
//! a checked main-key certificate, never by the caller's description of it.
use std::time::{SystemTime, UNIX_EPOCH};

use custody_wire::contract::ReadingProof;
use insigne::document::{
    Role, device::DeviceDocument, directory::Directory, persona::PersonaDocument,
};
use notochord::permits::{ListedMachines, Permit, Rules, admit_reader};

use crate::{Refusal, policy::Consent, wallet::publish::Documents};

const WRONG: Refusal = Refusal("reading-grant-mismatch");

pub(crate) fn check(
    held: Documents,
    master: &[u8; 32],
    proof: &ReadingProof,
    salt: &[u8],
    message: &[u8],
) -> Result<(Consent, String), Refusal> {
    super::check("mere.graphshell", master, salt, message)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| WRONG)?;
    let now = u64::try_from(now.as_millis()).map_err(|_| WRONG)?;
    let mut reader = super::Reader(message);
    if reader.bytes()? != super::CERTIFICATE_DOMAIN {
        return Err(WRONG);
    }
    let grant = super::certificate(&mut reader)?;
    let text = held.persona.as_deref().ok_or(WRONG)?;
    let signed = PersonaDocument::parse_signed(text).map_err(|_| WRONG)?;
    let list = signed.document();
    if list.signing_key() != master {
        return Err(WRONG);
    }
    let machine = DeviceDocument::parse_signed(list, &proof.device).map_err(|_| WRONG)?;
    let machine = machine.document();
    let own = held.tag.ok_or(WRONG)?;
    if machine.tag() == own {
        return Err(WRONG);
    }
    let key = |role, label: &str| machine.keys(role).get(label).copied().ok_or(WRONG);
    let endpoint = key(Role::Carrier, "friend-reading")?;
    let signer = key(Role::Author, "friend-reading-signing")?;
    if signer == *master {
        return Err(WRONG);
    }
    let mut directory = Directory::default();
    directory.take_persona(text).map_err(|_| WRONG)?;
    // Take only the local device and this applicant. A stale cached copy of the
    // applicant must not act as evidence for a different set of service keys.
    for local in held.devices {
        if DeviceDocument::parse_signed(list, &local).is_ok_and(|d| d.document().tag() == own) {
            directory.take_device(&local).map_err(|_| WRONG)?;
        }
    }
    directory.take_device(&proof.device).map_err(|_| WRONG)?;
    let persona = insigne::persona_uuid(list.controller());
    let permit = Permit::from_bytes(&proof.permit.0).map_err(|_| WRONG)?;
    let mut chain = permit.holders();
    let giver = directory
        .author_of(&persona, &chain.next().ok_or(WRONG)?)
        .map_err(|_| WRONG)?;
    let writer = chain.next().ok_or(WRONG)?;
    let label = giver.label();
    if chain.next().is_some()
        || giver.tag() != own
        || !label
            .strip_prefix("graph-")
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        || key(Role::Author, label)? != writer
        || directory
            .author_of(&persona, &writer)
            .map_err(|_| WRONG)?
            .tag()
            != machine.tag()
    {
        return Err(WRONG);
    }
    let machines = ListedMachines::new(&directory, persona);
    let reach =
        admit_reader(writer, &permit, &machines, Rules::OWN_MACHINES, now).map_err(|_| WRONG)?;
    let make = |start, end| {
        ReadingProof::certificate(
            *master,
            *machine.signing_key(),
            signer,
            endpoint,
            start,
            end,
        )
    };
    let end = reach.until_ms.ok_or(WRONG)?;
    if grant.issued_at_ms > now
        || grant.issued_at_ms < reach.from_ms
        || grant != make(grant.issued_at_ms, end)
    {
        return Err(WRONG);
    }
    let consent = match &proof.previous {
        None => Consent::PerOperation,
        Some(previous) => {
            previous.check().map_err(|_| WRONG)?;
            let prior = &previous.certificate;
            let prior_end = prior.expires_at_ms.ok_or(WRONG)?;
            if prior != &make(prior.issued_at_ms, prior_end)
                || prior_end >= end
                || grant.issued_at_ms < prior.issued_at_ms
            {
                return Err(WRONG);
            }
            Consent::None
        },
    };
    Ok((
        consent,
        format!("friend-reading:{}:until-{end}", machine.tag()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use custody_wire::Bytes;
    use insigne::{
        DerivedKeyAttestation,
        delegation::{SignedDelegationCertificate, delegation_signing_salt},
    };
    use notochord::permits::{Access, Place, Reach, SHARED_DATA_KEY, can_own, open_space};
    use personae::Ed25519Keypair;
    use serde_json::Value;

    fn key(n: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_seed([n; 32])
    }

    fn pk(k: &Ed25519Keypair) -> [u8; 32] {
        k.public_key().to_bytes()
    }

    #[test]
    fn the_first_grant_asks_and_only_the_same_machine_and_service_can_renew() {
        const HERE: &str = "aaaaaaaaaaaaaaaa";
        const THERE: &str = "bbbbbbbbbbbbbbbb";
        const AT: &str = "2026-12-21T10:00:00Z";
        let graph = format!("graph-{}", "13".repeat(32));
        let (main, local, remote, giver, writer, signer, endpoint) =
            (key(1), key(2), key(3), key(4), key(5), key(6), key(7));
        let space = (10..=255).map(key).find(|k| can_own(&pk(k))).unwrap();
        let list = PersonaDocument::new(pk(&main))
            .with_purpose_key(SHARED_DATA_KEY, pk(&space))
            .unwrap()
            .with_device(HERE, pk(&local))
            .unwrap();
        let listed = list.clone().with_device(THERE, pk(&remote)).unwrap();
        let signed = |p: &PersonaDocument| {
            Value::Object(
                p.sign(AT, |h| Ok::<_, ()>(main.sign(h).to_bytes()))
                    .unwrap(),
            )
            .to_string()
        };
        let device = |d: DeviceDocument, k: &Ed25519Keypair| {
            Value::Object(d.sign(AT, |h| Ok::<_, ()>(k.sign(h).to_bytes())).unwrap()).to_string()
        };
        let own = DeviceDocument::new(&listed, HERE)
            .unwrap()
            .with_key(Role::Author, &graph, pk(&giver))
            .unwrap();
        let peer = DeviceDocument::new(&listed, THERE)
            .unwrap()
            .with_key(Role::Author, &graph, pk(&writer))
            .unwrap()
            .with_key(Role::Author, "friend-reading-signing", pk(&signer))
            .unwrap();
        let serving = |to| {
            device(
                peer.clone()
                    .with_key(Role::Carrier, "friend-reading", to)
                    .unwrap(),
                &remote,
            )
        };
        let held = Documents {
            persona: Some(signed(&listed)),
            devices: vec![device(own, &local)],
            tag: Some(HERE.into()),
        };
        let open = open_space(pk(&space), Access::Read, pk(&giver)).unwrap();
        let sig = space.sign(open.message()).to_bytes();
        let first = open.signed(sig).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let end = now + 90_000;
        let reach = Reach {
            writer: None,
            place: Place::everything(),
            from_ms: now - 10,
            until_ms: Some(end),
        };
        let narrow = first.narrow(&reach, pk(&writer)).unwrap();
        let sig = giver.sign(narrow.message()).to_bytes();
        let permit = narrow.signed(sig).unwrap();
        let mut proof = ReadingProof {
            device: serving(pk(&endpoint)),
            permit: Bytes(permit.to_bytes()),
            previous: None,
        };
        let make =
            |to, end| ReadingProof::certificate(pk(&main), pk(&remote), pk(&signer), to, now, end);
        let grant = make(pk(&endpoint), end);
        let salt = delegation_signing_salt(&grant.scope);
        let ask = |held: &Documents, proof: &ReadingProof, grant: &insigne::delegation::DelegationCertificate| {
            check(
                held.clone(),
                &pk(&main),
                proof,
                &salt,
                &grant.signing_bytes(),
            )
            .map(|v| v.0)
        };
        assert_eq!(ask(&held, &proof, &grant), Ok(Consent::PerOperation));
        let prev = make(pk(&endpoint), end - 1_000);
        let derived = key(8);
        let attested = DerivedKeyAttestation::message(&pk(&main), &pk(&derived), &salt);
        let signer = DerivedKeyAttestation::from_parts(
            pk(&main),
            pk(&derived),
            main.sign(&attested).to_bytes().to_vec(),
        );
        let signature = derived.sign(&prev.signing_bytes()).to_bytes().to_vec();
        proof.previous = Some(SignedDelegationCertificate::from_parts(
            prev, signer, signature,
        ));
        assert_eq!(ask(&held, &proof, &grant), Ok(Consent::None));
        let mut removed = held.clone();
        removed.persona = Some(signed(&list));
        assert!(ask(&removed, &proof, &grant).is_err());
        assert!(ask(&held, &proof, &make(pk(&endpoint), end + 1)).is_err());
        let mut wider = grant.clone();
        wider.scope.actions.insert("edit".into());
        let other_salt = delegation_signing_salt(&wider.scope);
        assert!(
            check(
                held.clone(),
                &pk(&main),
                &proof,
                &other_salt,
                &wider.signing_bytes()
            )
            .is_err()
        );
        let other = make(pk(&key(9)), end);
        let other_salt = delegation_signing_salt(&other.scope);
        let mut changed = proof.clone();
        changed.device = serving(pk(&key(9)));
        assert!(
            check(
                held.clone(),
                &pk(&main),
                &changed,
                &other_salt,
                &other.signing_bytes()
            )
            .is_err()
        );
        proof.previous.as_mut().unwrap().certificate.nonce[0] ^= 1;
        assert!(ask(&held, &proof, &grant).is_err());
        proof.previous = None;
        proof.permit.0[0] ^= 1;
        assert!(ask(&held, &proof, &grant).is_err());
    }
}
