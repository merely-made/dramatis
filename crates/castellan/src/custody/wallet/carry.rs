// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Carrying an existing persona into the wallet beside the vault (persona
//! document D25 as ruled). Looked for before a fresh record is made:
//! - case a, carry: no wallet beside the vault, one named old directory
//!   holding one that opens unattended, one persona with nothing signed or
//!   sealed to it outside its epoch record, and one profile;
//! - case b, hold: an old wallet is named but any of that fails. Nothing is
//!   written and the profile gets no record; the reason is kept for status;
//! - case c, fresh: no named old directory holds a wallet.
//!
//! A carry is built in a staging directory beside the wallet place and moved
//! in whole, so a failure leaves no wallet there. The old directory is only
//! read.

use std::path::{Path, PathBuf};
use std::{fs, io};

use personae::carry::PersonaChainRoot;
use personae::{Ed25519PublicKey, PersonaId};
use sporran::wallet_store::{
    identity_dir, identity_grants_dir, identity_seed_path, identity_wallet_path, list_personas,
    load_identity_wallet, load_persona_wallet, persona_epoch_bridge_path, save_identity_wallet,
    save_persona_wallet,
};

use super::at_rest::refuse_raw;
use super::bootstrap::ensure_profile_record;
use super::secrets::{io_backend_error, load_identity_seed_read_only, wallet_secret_store_from_seed};
use personae::carry::PersonaEpochBridge;

/// What looking for a carry found, for status to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarryStatus {
    /// No named old directory holds a wallet: the record was made fresh.
    Fresh,
    /// The persona was carried, now or at an earlier open.
    Carried {
        /// The old wallet directory it came from.
        from: PathBuf,
        /// Its id now, computed from the profile master.
        persona: PersonaId,
    },
    /// The vault profile opened but its wallet record could not be prepared.
    /// Only a fixed explanation crosses the status wire.
    RecordUnavailable {
        /// A public explanation, never a raw I/O error.
        reason: &'static str,
    },
    /// Case b: nothing was written and the profile has no record.
    Held {
        /// Why, for status.
        reason: String,
    },
    /// The wallet place already held a wallet; these were not brought.
    NotBrought {
        /// The old wallet directories left where they are.
        old: Vec<PathBuf>,
    },
}

impl CarryStatus {
    /// A sentence a host can show, or `None` when there is nothing to say.
    pub fn reason(&self) -> Option<String> {
        match self {
            Self::Fresh => None,
            Self::RecordUnavailable { reason } => Some((*reason).into()),
            Self::Carried { from, .. } => Some(format!("the persona was carried from the wallet in {}", from.display())),
            Self::Held { reason } => Some(format!("the old wallet was not carried and this profile has no wallet record: {reason}")),
            Self::NotBrought { old } => Some(format!(
                "the wallet beside the vault already holds a wallet; the old wallet in {} was not brought",
                old.iter().map(|dir| dir.display().to_string()).collect::<Vec<_>>().join(", ")
            )),
        }
    }
}

/// Where a carry is built before it is moved into `wallet_dir`.
pub fn carry_staging_dir(wallet_dir: &Path) -> PathBuf {
    let name = wallet_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    wallet_dir.with_file_name(format!("{name}.carrying"))
}

fn holds_wallet(dir: &Path) -> bool {
    identity_seed_path(dir).is_file() || identity_wallet_path(dir).is_file()
}

/// Make the record for the profile whose master is `master`, carrying an
/// old persona when the case allows (see the module text). `profiles` is how
/// many profiles the vault holds.
///
/// # Errors
/// The fresh record's own refusal (no sealed store, a locked wallet). A
/// carry that cannot be made is `Held`, not an error.
pub fn carry_or_fresh(
    wallet_dir: &Path,
    old_dirs: &[PathBuf],
    profiles: usize,
    master: &Ed25519PublicKey,
) -> io::Result<CarryStatus> {
    let olds: Vec<&PathBuf> = old_dirs.iter().filter(|dir| holds_wallet(dir)).collect();
    if holds_wallet(wallet_dir) {
        ensure_profile_record(wallet_dir, master)?;
        let seed = fs::read(identity_seed_path(wallet_dir)).ok();
        let (carried, others): (Vec<&PathBuf>, Vec<&PathBuf>) =
            olds.iter().partition(|old| seed.is_some() && fs::read(identity_seed_path(old)).ok() == seed);
        return Ok(match (carried.first(), others.is_empty()) {
            (_, false) => CarryStatus::NotBrought { old: others.into_iter().cloned().collect() },
            (Some(from), true) => CarryStatus::Carried {
                from: (*from).clone(),
                persona: PersonaId::for_master(&master.to_bytes()),
            },
            (None, true) => CarryStatus::Fresh,
        });
    }
    let old = match olds.as_slice() {
        [] => {
            ensure_profile_record(wallet_dir, master)?;
            return Ok(CarryStatus::Fresh);
        },
        [old] => *old,
        many => {
            return Ok(held(format!(
                "{} named old directories hold a wallet, so which is this persona's is not clear",
                many.len()
            )));
        },
    };
    if profiles != 1 {
        return Ok(held(format!("the vault holds {profiles} profiles, so which one the old persona is is not clear")));
    }
    let plan = match Plan::read(old) {
        Ok(plan) => plan,
        Err(reason) => return Ok(held(reason)),
    };
    match plan.write(old, wallet_dir, master) {
        Ok(persona) => Ok(CarryStatus::Carried { from: old.clone(), persona }),
        Err(error) => Ok(held(format!("the carry failed and nothing was written ({error})"))),
    }
}

fn held(reason: String) -> CarryStatus {
    CarryStatus::Held { reason }
}

/// What a carry brings, read and checked before anything is written.
struct Plan {
    seed: [u8; 32],
    persona: PersonaId,
    bridge: PersonaEpochBridge,
}

impl Plan {
    fn read(old: &Path) -> Result<Self, String> {
        let personas = list_personas(old).map_err(|e| format!("its personas could not be read ({e})"))?;
        let [persona] = personas.as_slice() else {
            return Err(format!("it holds {} personas, not one", personas.len()));
        };
        if let Some(reason) = persona_grants(old) {
            return Err(reason);
        }
        let seed = match load_identity_seed_read_only(old) {
            Ok(Some(seed)) => seed,
            Ok(None) => return Err("it did not open: it is locked, and opens only with its own passphrase".into()),
            Err(error) => return Err(format!("it did not open ({error})")),
        };
        let manifest = load_persona_wallet(old, *persona)
            .map_err(|e| format!("its persona manifest could not be read ({e})"))?
            .ok_or("its persona manifest is missing")?;
        if !manifest.capability_slots.is_empty() {
            return Err("its persona manifest holds capability slots, which name device grants".into());
        }
        if manifest.private_roots != Default::default() || manifest.epoch_history_ref.is_some() {
            return Err("its persona manifest names private content sealed under the old persona id".into());
        }
        let path = persona_epoch_bridge_path(old, *persona);
        refuse_raw(&path).map_err(|e| format!("its epoch record did not open ({e})"))?;
        let bridge: PersonaEpochBridge = wallet_secret_store_from_seed(old, seed)
            .load_record(path.strip_prefix(old).map_err(|e| e.to_string())?)
            .map_err(|e| format!("its epoch record did not open ({e})"))?
            .ok_or("its epoch record is missing")?;
        Ok(Self { seed, persona: *persona, bridge })
    }

    /// Build the carried wallet in the staging directory, check it opens,
    /// and move it into `wallet_dir`. On any failure the staging is removed.
    fn write(self, old: &Path, wallet_dir: &Path, master: &Ed25519PublicKey) -> io::Result<PersonaId> {
        let staging = carry_staging_dir(wallet_dir);
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }
        let result = self.stage(old, &staging, master).and_then(|persona| {
            if wallet_dir.exists() {
                fs::remove_dir(wallet_dir)?;
            }
            fs::rename(&staging, wallet_dir)?;
            Ok(persona)
        });
        if result.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        result
    }

    fn stage(self, old: &Path, staging: &Path, master: &Ed25519PublicKey) -> io::Result<PersonaId> {
        let chain_root = PersonaChainRoot(master.to_bytes());
        let persona = chain_root.persona_id();
        copy_tree(&identity_dir(old), &identity_dir(staging))?;
        // This machine's startup policy for the wallet goes with it.
        let device = |root: &Path| root.join(sporran::DEVICE_SETTINGS_DIR);
        if device(old).is_dir() {
            copy_tree(&device(old), &device(staging))?;
        }
        let mut identity = load_identity_wallet(staging)?.unwrap_or_default();
        for known in &mut identity.personas {
            if known.persona_id == self.persona {
                known.persona_id = persona;
            }
        }
        save_identity_wallet(staging, &identity)?;
        let mut manifest = load_persona_wallet(old, self.persona)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "persona manifest"))?;
        manifest.persona_id = persona;
        manifest.chain_root = chain_root;
        save_persona_wallet(staging, &manifest)?;
        let mut bridge = self.bridge;
        bridge.persona_id = persona;
        let path = persona_epoch_bridge_path(staging, persona);
        wallet_secret_store_from_seed(staging, self.seed)
            .save_record(path.strip_prefix(staging).expect("under staging"), &bridge)
            .map_err(io_backend_error)?;
        let settings = |root: &Path, id: PersonaId| root.join(sporran::PERSONAS_DIR).join(id.as_uuid().to_string()).join("settings");
        if settings(old, self.persona).is_dir() {
            copy_tree(&settings(old, self.persona), &settings(staging, persona))?;
        }
        // The staged wallet opens to the same seed before it is moved in.
        if load_identity_seed_read_only(staging)? != Some(self.seed) {
            return Err(io::Error::other("the staged wallet did not open to the old seed"));
        }
        Ok(persona)
    }
}

/// Why the wallet's grants bind it to the old persona id, if they do: a
/// certificate for a persona, or an epoch wrapped for a delegated device.
fn persona_grants(old: &Path) -> Option<String> {
    let grants = identity_grants_dir(old);
    let Ok(entries) = fs::read_dir(&grants) else {
        return None;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "epochs" {
            if fs::read_dir(&path).is_ok_and(|mut files| files.next().is_some()) {
                return Some("it holds private epochs wrapped for a delegated device".into());
            }
            continue;
        }
        if !path.is_dir() {
            continue;
        }
        let persona_cert = fs::read_dir(&path).into_iter().flatten().flatten().any(|cert| {
            let cert = cert.path();
            cert.extension().is_some_and(|e| e == "cert")
                && cert.file_stem().is_some_and(|stem| stem.to_string_lossy().parse::<uuid::Uuid>().is_ok())
        });
        if persona_cert {
            return Some(format!("it holds a persona grant for delegated device {name}"));
        }
    }
    None
}

/// Copy every regular file under `from` to the same place under `to`.
fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), target)?;
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} is not a regular file", entry.path().display())));
        }
    }
    Ok(())
}
