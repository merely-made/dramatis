//! The keys a persona's machines share (machine joining plan, D21 and D25).

use std::io::{Error, ErrorKind};
use std::path::Path;

use castellan::custody::wallet::{self, SharedKeyTaken};
use custody_wire::contract::{SharedKeyAct, SharedKeyEntry, SharedKeyOutcome};
use custody_wire::secret::{Bytes, Secret};
use personae::shared_key::is_shared_salt;
use personae::{Ed25519Keypair, IdentityError, IdentityProvider, PersonaId};
use zeroize::Zeroizing;

use crate::Refusal;

fn refused(error: Error) -> Refusal {
    match error.kind() {
        ErrorKind::PermissionDenied => Refusal("shared-key-no-epoch"),
        ErrorKind::NotFound => Refusal("shared-key-unknown"),
        ErrorKind::InvalidData => Refusal("shared-key-invalid"),
        _ => Refusal("vault-storage"),
    }
}

/// Local use and transfer are distinct from already having seen a secret (D18).
/// An enrolled profile with no main key must still be listed. Missing, damaged
/// and stale documents never turn it into a main machine.
pub fn require_listed(
    wallet: &Path,
    named: &[u8; 32],
    holds_master: bool,
) -> Result<(), Refusal> {
    if holds_master || super::documents::lists_this_machine(wallet, named)? == Some(true) {
        Ok(())
    } else {
        Err(Refusal("device-not-listed"))
    }
}

fn persona_of(provider: &dyn IdentityProvider) -> PersonaId {
    PersonaId::for_master(&provider.persona_public_key().to_bytes())
}

fn random() -> Result<Ed25519Keypair, Refusal> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *seed).map_err(|_| Refusal("no-entropy"))?;
    Ok(Ed25519Keypair::from_seed(*seed))
}

/// The key every machine uses under `salt`. The main machine's is the one it always
/// derived, kept and passed on from its first use here; a joined machine has only what
/// it was passed or made.
pub fn key(root: &Path, provider: &dyn IdentityProvider, salt: &[u8]) -> Result<Ed25519Keypair, Refusal> {
    let persona = persona_of(provider);
    if let Some(key) = wallet::shared_key(root, persona, salt).map_err(refused)? {
        return Ok(key);
    }
    let derived = provider.derive_keypair(salt).map_err(|error| match error {
        IdentityError::NoMaster => Refusal("shared-key-missing"),
        IdentityError::Locked => Refusal("locked"),
        _ => Refusal("identity-refused"),
    })?;
    match wallet::keep_shared_key(root, persona, salt, &derived) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(derived),
        kept => kept.map_err(refused),
    }
}

pub type SharedReply = (Option<[u8; 32]>, Vec<[u8; 32]>, Option<(Secret, Secret)>);

/// The public key in use after `act`, and any made apart from it.
pub fn act(
    root: &Path,
    provider: &dyn IdentityProvider,
    salt: &[u8],
    act: &SharedKeyAct,
) -> Result<SharedReply, Refusal> {
    if !is_shared_salt(salt) {
        return Err(Refusal("operation-or-scope"));
    }
    let persona = persona_of(provider);
    let mut login = None;
    match act {
        SharedKeyAct::OpenLogin {} => {
            if !salt.starts_with(b"personae/gemini-client-identity/v1/gemini://") {
                return Err(Refusal("operation-or-scope"));
            }
            login = wallet::gemini_login(root, persona, salt).map_err(refused)?
                .map(|pair| (Secret::copy_from(&pair.certificate), Secret::copy_from(&pair.pkcs8)));
        },
        SharedKeyAct::BringLogin { certificate, pkcs8 } => {
            let imported = wallet::GeminiLogin {
                certificate: certificate.expose().to_vec(),
                pkcs8: pkcs8.expose().to_vec(),
            };
            wallet::bring_gemini_login(root, persona, salt, imported).map_err(refused)?;
        },
        SharedKeyAct::Look {} | SharedKeyAct::Make {}
            if wallet::shared_key_view(root, persona, salt).map_err(refused)?.is_some() => {},
        SharedKeyAct::Look {} => match key(root, provider, salt) {
            Ok(_) => {},
            Err(Refusal("shared-key-missing")) => return Ok((None, Vec::new(), None)),
            Err(other) => return Err(other),
        },
        SharedKeyAct::Make {} => match key(root, provider, salt) {
            Err(Refusal("shared-key-missing")) => {
                wallet::keep_shared_key(root, persona, salt, &random()?).map_err(refused)?;
            },
            made => drop(made?),
        },
        SharedKeyAct::Bring { secret } => {
            let seed: &[u8; 32] = secret.expose().try_into().map_err(|_| Refusal("shared-key-invalid"))?;
            wallet::bring_shared_key(root, persona, salt, &Ed25519Keypair::from_seed(*seed)).map_err(refused)?;
        },
        SharedKeyAct::Choose { public_key } => {
            let public = public_key.0.as_slice().try_into().map_err(|_| Refusal("operation-or-scope"))?;
            wallet::choose_shared_key(root, persona, salt, public).map_err(refused)?;
        },
    }
    let held = wallet::shared_key_view(root, persona, salt).map_err(refused)?;
    match held {
        Some(view) => Ok((Some(view.public_key), view.rivals, login)),
        None if matches!(act, SharedKeyAct::OpenLogin {}) => Ok((None, Vec::new(), None)),
        None => Ok((Some(key(root, provider, salt)?.public_key().to_bytes()), Vec::new(), None)),
    }
}

pub fn list(root: &Path, persona: PersonaId) -> Result<Vec<SharedKeyEntry>, Refusal> {
    let keys = wallet::shared_keys(root, persona).map_err(refused)?.into_iter();
    Ok(keys
        .map(|key| SharedKeyEntry {
            salt: Bytes(key.salt),
            public_key: key.public_key,
            rivals: key.rivals,
            copy: Bytes(key.copy),
        })
        .collect())
}

pub fn take(root: &Path, persona: PersonaId, copy: &[u8]) -> Result<SharedKeyOutcome, Refusal> {
    let taken = wallet::take_shared_key(root, persona, copy).map_err(refused)?;
    Ok(match taken {
        SharedKeyTaken::Used => SharedKeyOutcome::Used,
        SharedKeyTaken::Nothing => SharedKeyOutcome::Nothing,
        SharedKeyTaken::Rival => SharedKeyOutcome::Rival,
    })
}
