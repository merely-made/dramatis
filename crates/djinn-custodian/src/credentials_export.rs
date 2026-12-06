// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The one-time credential export (custody D14, fork 2): the whole catalog,
//! every namespace and quarantined items included, written as Bitwarden's
//! unencrypted JSON for the owner to import into KeePassXC. Run by the
//! owner, on their own host, with the vault passphrase on stdin.
//!
//! Mapping: a basic-auth or generated-password credential makes a login
//! (type 1; scope URLs are `uris`; a TOTP item's `otpauth://` URI is
//! `totp`, a Steam Guard item's `steam://SECRET`, an HOTP item's URI a hidden
//! custom field `otpauth-hotp`); a credit card a card (3); a person name or
//! address an identity (4); an OTP-only item a login; everything else a
//! secure note (2). Fields without a Bitwarden slot are custom fields, and
//! each item carries its `castellan-persona`. Collections become folders.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use castellan::export::ExportedCatalog;
use chatelaine::{Collection, ItemState};

use crate::host::HostCustody;

pub mod bitwarden;
mod map;

/// One persona's catalog.
pub struct Gathered {
    pub persona: String,
    pub catalog: ExportedCatalog,
}

/// Every namespace of every credential store, secrets included.
pub fn gather(custody: &HostCustody) -> Result<Vec<Gathered>, String> {
    let mut all = Vec::new();
    for (profile, store) in custody.credential_stores() {
        let mut personas = store.profile_personas(profile).map_err(|e| e.to_string())?;
        personas.extend(store.unassigned_items().map_err(|e| e.to_string())?.into_iter().map(|(persona, _)| persona));
        personas.sort();
        personas.dedup();
        for persona in personas {
            let catalog = store.items(persona).export_all().map_err(|e| e.to_string())?;
            all.push(Gathered { persona: persona.as_uuid().to_string(), catalog });
        }
    }
    Ok(all)
}

/// The catalogs as a Bitwarden export.
pub fn build(gathered: &[Gathered]) -> bitwarden::Export {
    let mut export = bitwarden::Export::default();
    for g in gathered {
        let mut folder_of = BTreeMap::new();
        folders(&g.catalog.collections, "", &mut export.folders, &mut folder_of);
        for exported in &g.catalog.items {
            let folder = folder_of.get(&exported.item.id.to_string()).cloned();
            export.items.push(map::entry(exported, &g.persona, folder));
        }
    }
    export
}

fn folders(collections: &[Collection], parent: &str, out: &mut Vec<bitwarden::Folder>, of: &mut BTreeMap<String, String>) {
    for c in collections {
        let name = if parent.is_empty() { c.title.clone() } else { format!("{parent}/{}", c.title) };
        let id = c.id.to_string();
        out.push(bitwarden::Folder { id: id.clone(), name: name.clone() });
        for link in &c.items {
            of.entry(link.item.to_string()).or_insert_with(|| id.clone());
        }
        folders(&c.sub_collections, &name, out, of);
    }
}

/// Item counts per kind, with no item content.
pub fn counts(gathered: &[Gathered]) -> String {
    let (mut kinds, mut items, mut quarantined) = (BTreeMap::<String, usize>::new(), 0, 0);
    for exported in gathered.iter().flat_map(|g| &g.catalog.items) {
        items += 1;
        quarantined += usize::from(exported.item.state == ItemState::Quarantined);
        for credential in &exported.item.credentials {
            *kinds.entry(credential.kind.cxf_type().unwrap_or("secret").to_string()).or_default() += 1;
        }
    }
    let mut text = format!("items: {items}\nquarantined items: {quarantined}\n");
    for (kind, n) in kinds {
        text.push_str(&format!("credential {kind}: {n}\n"));
    }
    text
}

/// Write the export to a new file, owner-only where the OS allows. An
/// existing file is never overwritten; a failed write leaves no file.
pub fn write(path: &Path, export: &bitwarden::Export) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    let done = serde_json::to_writer_pretty(&mut file, export).map_err(|e| e.to_string()).and_then(|()| file.flush().and_then(|()| file.sync_all()).map_err(|e| e.to_string()));
    if let Err(error) = done {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(format!("write {}: {error}", path.display()));
    }
    Ok(())
}

/// Open the catalog with `passphrase`, then print counts or write `out`.
/// Returns the text to print: counts, or the path and item count.
pub fn run(config: &crate::policy::Config, passphrase: &[u8], out: Option<&Path>, count: bool) -> Result<String, String> {
    if let Some(out) = out
        && !count
        && out.exists()
    {
        return Err(format!("{} already exists; it is not overwritten", out.display()));
    }
    let vault = &config.vault;
    let mut custody = HostCustody::locked(&vault.directory, vault.profile.as_deref(), vault.data_root.as_deref()).map_err(|r| r.to_string())?;
    if vault.data_root.is_none() {
        return Err("the configuration names no vault.data_root".into());
    }
    custody.unlock(passphrase).map_err(|r| format!("unlock: {r}"))?;
    let gathered = gather(&custody);
    custody.lock();
    let gathered = gathered?;
    if count {
        return Ok(counts(&gathered));
    }
    let out = out.ok_or("credentials-export needs --out or --count")?;
    let export = build(&gathered);
    write(out, &export)?;
    Ok(format!("wrote {} items to {}\n", export.items.len(), out.display()))
}
