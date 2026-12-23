use std::path::Path;

use insigne::document::root::{RootRecord, SignedRoot};
use personae::recovery_phrase::RecoveryPhrase;
use personae::{Ed25519Keypair, IdentityError, PersonaId};
use sporran::wallet_store::{load_document, root_record_path, save_document};

use crate::custody::vault::{IdentityStorage, Profile, ProfileId, ProfileMaster};
use crate::custody::wallet::ensure_profile_record;

pub fn seat_new_root(
    storage: &dyn IdentityStorage,
    wallet: &Path,
    id: &ProfileId,
    display_name: &str,
    phrase: &RecoveryPhrase,
    created: &str,
) -> Result<Profile, IdentityError> {
    let named = phrase.keypair();
    let persona = named.public_key();
    let enrolled = crate::custody::roster::enrollable(storage, id, persona)?;
    let root = Ed25519Keypair::generate();
    let record = RootRecord::new(persona.to_bytes(), root.public_key().to_bytes())
        .map_err(|error| backend(&error))?;
    let signed = record
        .sign(created, |hash| Ok::<_, std::convert::Infallible>(named.sign(hash).to_bytes()))
        .map_err(|error| backend(&error))?;
    let signed = SignedRoot::from_object(signed).map_err(|error| backend(&error))?;

    let path = root_record_path(wallet, PersonaId::for_master(&persona.to_bytes()));
    let before = load_document(&path).map_err(|error| backend(&error))?;
    if let Some(before) = &before {
        let before = SignedRoot::parse(before).map_err(|error| backend(&error))?;
        if !signed.replaces(&before).map_err(|error| backend(&error))? {
            return Err(IdentityError::Backend(
                "this machine's clock is behind the root record it holds".into(),
            ));
        }
    }
    let mut profile = enrolled.unwrap_or_else(|| Profile::elsewhere(id.clone(), display_name, persona));
    profile.master = ProfileMaster::Under { root, persona };
    ensure_profile_record(wallet, &persona).map_err(|error| backend(&error))?;
    save_document(&path, &signed.to_string()).map_err(|error| backend(&error))?;
    if let Err(error) = storage.save_profile(&profile) {
        let undone = match &before {
            Some(before) => save_document(&path, before),
            None => std::fs::remove_file(&path),
        };
        if let Err(undo) = undone {
            tracing::warn!(%undo, "the root record of an unsaved profile was left behind");
        }
        return Err(error);
    }
    Ok(profile)
}

fn backend(error: &dyn std::fmt::Display) -> IdentityError {
    IdentityError::Backend(format!("recovery phrase: {error}"))
}
