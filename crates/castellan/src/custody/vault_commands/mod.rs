// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Terminal vault operations executed inside djinn custody.

use std::io::Write;

use crate::custody::bootstrap;
use crate::custody::vault::{
    IdentitySlot, IdentityStorage, Profile, ProfileId, ProtocolKey, UnlockTier,
};
mod certs;
use certs::{cmd_ca, cmd_enroll_host, cmd_face, cmd_krl, cmd_mint, cmd_mint_host, cmd_revoke};

/// A public CA installation script. Executed by the terminal after custody
/// returns, so the terminal does not wait on the vault mutex.
pub(crate) struct Enrollment {
    pub target: String,
    pub script: String,
    pub confirmation: String,
}

/// Execute a known vault command against the resident's already-open storage.
/// Only public text and certificates are written to `out`.
pub(crate) fn execute(
    storage: &dyn IdentityStorage,
    profile: &ProfileId,
    description: &str,
    command: &str,
    rest: &[String],
    out: &mut dyn Write,
) -> Result<Option<Enrollment>, String> {
    if command == "enroll-host" && !rest.iter().any(|arg| arg == "--system") {
        return certs::prepare_enrollment(&load(storage, profile)?, rest).map(Some);
    }
    match command {
        "profiles" => cmd_profiles(out, storage, description),
        "new-profile" => cmd_new_profile(out, storage, rest),
        "list" => cmd_list(out, storage, profile, description),
        "show" => cmd_show(out, storage, profile, rest),
        "ca" => cmd_ca(out, &load(storage, profile)?, rest),
        "mint" => cmd_mint(out, &load(storage, profile)?, rest),
        "mint-host" => cmd_mint_host(out, &load(storage, profile)?, rest),
        "enroll-host" => cmd_enroll_host(out, &load(storage, profile)?, rest),
        "face" => cmd_face(out, storage, profile, rest),
        "revoke" => cmd_revoke(out, storage, profile, rest),
        "krl" => cmd_krl(out, &load(storage, profile)?, rest),
        other => Err(format!("unknown command {other:?}\n\n")),
    }?;
    Ok(None)
}
fn load(storage: &dyn IdentityStorage, id: &ProfileId) -> Result<Profile, String> {
    storage.load_profile(id).map_err(|err| {
        let known = match storage.list_profiles() {
            Ok(known) => known,
            Err(list_err) => {
                return format!("load profile {:?}: {err}; list profiles: {list_err}", id.0);
            },
        };
        if known.iter().any(|summary| &summary.id == id) {
            return format!("load profile {:?}: {err}", id.0);
        }
        let names: Vec<&str> = known.iter().map(|summary| summary.id.0.as_str()).collect();
        let existing = if names.is_empty() {
            "this vault has no profiles yet".to_string()
        } else {
            format!("this vault has: {}", names.join(", "))
        };
        format!(
            "no profile {:?} ({existing})\ncreate it with: personae-vault new-profile {}",
            id.0, id.0
        )
    })
}

// ─── commands ─────────────────────────────────────────────────────────────

fn cmd_profiles(
    out: &mut dyn Write,
    storage: &dyn IdentityStorage,
    description: &str,
) -> Result<(), String> {
    writeln!(out, "storage: {description}").map_err(|error| error.to_string())?;
    let mut summaries = storage
        .list_profiles()
        .map_err(|err| format!("list profiles: {err}"))?;
    if summaries.is_empty() {
        writeln!(
            out,
            "\nno profiles yet (`personae-vault new-profile default` creates one)"
        )
        .map_err(|error| error.to_string())?;
        return Ok(());
    }
    summaries.sort_by(|a, b| a.id.cmp(&b.id));
    writeln!(out, "").map_err(|error| error.to_string())?;
    for summary in summaries {
        let plural = if summary.slot_count == 1 { "" } else { "s" };
        writeln!(
            out,
            "{}  \"{}\", {} slot{plural}",
            summary.id.0, summary.display_name, summary.slot_count
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn cmd_new_profile(
    out: &mut dyn Write,
    storage: &dyn IdentityStorage,
    rest: &[String],
) -> Result<(), String> {
    let id = ProfileId(rest.first().ok_or("new-profile needs an id")?.clone());
    let (profile, created) = bootstrap::load_or_create_profile(storage, &id)
        .map_err(|err| format!("create profile: {err}"))?;
    if created {
        writeln!(out, "created profile {:?}", profile.id.0).map_err(|error| error.to_string())?;
    } else {
        writeln!(out, "profile {:?} already exists", profile.id.0)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn cmd_list(
    out: &mut dyn Write,
    storage: &dyn IdentityStorage,
    id: &ProfileId,
    description: &str,
) -> Result<(), String> {
    let profile = load(storage, id)?;
    let plural = if profile.slots.len() == 1 { "" } else { "s" };
    writeln!(
        out,
        "profile {:?} ({}), {} slot{plural}",
        profile.id.0,
        profile.display_name,
        profile.slots.len()
    )
    .map_err(|error| error.to_string())?;
    writeln!(out, "storage: {description}").map_err(|error| error.to_string())?;
    if profile.slots.is_empty() {
        writeln!(out, "\nno slots yet").map_err(|error| error.to_string())?;
        return Ok(());
    }

    let mut keys: Vec<&ProtocolKey> = profile.slots.keys().collect();
    keys.sort();
    writeln!(out, "").map_err(|error| error.to_string())?;
    for key in keys {
        let slot = &profile.slots[key];
        writeln!(out, "{}", format_key(key)).map_err(|error| error.to_string())?;
        writeln!(
            out,
            "  {}, {}, {} unlock",
            slot.kind(),
            category(slot),
            tier_label(slot.unlock_tier())
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn cmd_show(
    out: &mut dyn Write,
    storage: &dyn IdentityStorage,
    id: &ProfileId,
    rest: &[String],
) -> Result<(), String> {
    let profile = load(storage, id)?;
    let key = resolve_key(&profile, rest.first().ok_or("show needs a slot key")?)?;
    let slot = &profile.slots[&key];

    writeln!(out, "{}", format_key(&key)).map_err(|error| error.to_string())?;
    writeln!(out, "  kind:      {}", slot.kind()).map_err(|error| error.to_string())?;
    writeln!(out, "  category:  {}", category(slot)).map_err(|error| error.to_string())?;
    writeln!(out, "  unlock:    {}", tier_label(slot.unlock_tier()))
        .map_err(|error| error.to_string())?;
    writeln!(out, "  payload:   {} bytes (not shown)", payload_len(slot))
        .map_err(|error| error.to_string())?;
    if let IdentitySlot::Bootstrap { state_dir, .. } = slot {
        writeln!(out, "  state dir: {}", state_dir.display()).map_err(|error| error.to_string())?;
    }
    writeln!(out, "  lineage:   {:?}", slot.lineage()).map_err(|error| error.to_string())?;
    writeln!(
        out,
        "  losing this device: {}",
        slot.lineage().device_loss_note()
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

// ─── formatting helpers ───────────────────────────────────────────────────

pub(crate) fn format_key(key: &ProtocolKey) -> String {
    match &key.instance {
        Some(instance) => format!("{}:{instance}", key.mod_id),
        None => key.mod_id.clone(),
    }
}

fn category(slot: &IdentitySlot) -> &'static str {
    match slot {
        IdentitySlot::Direct { .. } => "direct",
        IdentitySlot::Bootstrap { .. } => "bootstrap",
    }
}

fn payload_len(slot: &IdentitySlot) -> usize {
    match slot {
        IdentitySlot::Direct { payload, .. } => payload.len(),
        IdentitySlot::Bootstrap { bootstrap, .. } => bootstrap.len(),
    }
}

fn tier_label(tier: UnlockTier) -> String {
    match tier {
        UnlockTier::Session => "session".to_string(),
        UnlockTier::ShortTtl { idle_seconds } => {
            format!("short-ttl ({idle_seconds}s idle; not enforced yet)")
        },
        UnlockTier::PerUse => "per-use".to_string(),
    }
}

/// Resolve a user-typed slot key against the profile, accepting a unique
/// prefix so full fingerprints need not be typed.
fn resolve_key(profile: &Profile, typed: &str) -> Result<ProtocolKey, String> {
    let exact = match typed.split_once(':') {
        Some((mod_id, instance)) => ProtocolKey::new(mod_id, Some(instance.to_string())),
        None => ProtocolKey::new(typed, None),
    };
    if profile.slots.contains_key(&exact) {
        return Ok(exact);
    }

    let mut matches: Vec<&ProtocolKey> = profile
        .slots
        .keys()
        .filter(|key| format_key(key).starts_with(typed))
        .collect();
    match matches.len() {
        1 => Ok(matches.remove(0).clone()),
        0 => Err(format!(
            "no slot matches {typed:?} (`personae-vault list` shows what is there)"
        )),
        _ => {
            matches.sort();
            let candidates: Vec<String> = matches.iter().map(|key| format_key(key)).collect();
            Err(format!(
                "{typed:?} is ambiguous; it matches:\n  {}",
                candidates.join("\n  ")
            ))
        },
    }
}

#[cfg(test)]
mod tests;
