use std::path::Path;

use insigne::document::root::RootRecord;
use personae::recovery_phrase::{RECOVERY_PHRASE_WORDS, RecoveryPhrase};
use personae::{Ed25519Keypair, IdentityError, PersonaId};
use sporran::wallet_store::{load_document, root_record_path, save_document};

use crate::custody::vault::{IdentityStorage, Profile, ProfileId, ProfileMaster};
use crate::custody::wallet::ensure_profile_record;

const ASKED: usize = 3;

pub struct ShownPhrase {
    phrase: RecoveryPhrase,
    asked: [usize; ASKED],
}

impl ShownPhrase {
    pub fn make() -> Result<Self, IdentityError> {
        let mut places: Vec<usize> = (0..RECOVERY_PHRASE_WORDS).collect();
        let mut picks = [0u8; ASKED * 8];
        getrandom::fill(&mut picks).map_err(|error| backend(&error))?;
        let mut asked = [0; ASKED];
        for (place, pick) in asked.iter_mut().zip(picks.chunks_exact(8)) {
            let pick = pick.iter().fold(0u64, |all, byte| (all << 8) | u64::from(*byte));
            *place = places.remove((pick % places.len() as u64) as usize) + 1;
        }
        asked.sort_unstable();
        Ok(Self { phrase: RecoveryPhrase::generate(), asked })
    }

    pub fn words(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.phrase.words()
    }

    pub const fn asked(&self) -> [usize; ASKED] {
        self.asked
    }

    pub fn confirm(self, answers: [&str; ASKED]) -> Result<RecoveryPhrase, Self> {
        let right = self.asked.iter().zip(answers).all(|(place, answer)| {
            self.phrase.words().nth(place - 1) == Some(answer.trim().to_lowercase().as_str())
        });
        if right { Ok(self.phrase) } else { Err(self) }
    }
}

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
    let signed = serde_json::Value::Object(signed).to_string();
    let read = RootRecord::parse_signed(&signed).map_err(|error| backend(&error))?;

    let path = root_record_path(wallet, PersonaId::for_master(&persona.to_bytes()));
    let before = load_document(&path).map_err(|error| backend(&error))?;
    if let Some(before) = &before {
        let before = RootRecord::parse_signed(before).map_err(|error| backend(&error))?;
        if !read.replaces(&before).map_err(|error| backend(&error))? {
            return Err(IdentityError::Backend(
                "this machine's clock is behind the root record it holds".into(),
            ));
        }
    }
    let mut profile = enrolled.unwrap_or_else(|| Profile::elsewhere(id.clone(), display_name, persona));
    profile.master = ProfileMaster::Under { root, persona };
    ensure_profile_record(wallet, &persona).map_err(|error| backend(&error))?;
    save_document(&path, &signed).map_err(|error| backend(&error))?;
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
