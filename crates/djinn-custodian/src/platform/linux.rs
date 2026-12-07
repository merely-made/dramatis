// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Linux: a process under the owner's account, started by Djinn (custody
//! D11), binding its own 0600 socket under the owner's profile, with
//! `SO_PEERCRED` principals. Before any input the process sets
//! `no_new_privs`, turns off dumping and core files, and installs Landlock
//! through the `landlock` crate (ABI 6 in protected mode: the state
//! directory read-write, the configuration read-only, no execution, no TCP,
//! abstract sockets and signals scoped; pathname socket connects too where
//! the kernel has ABI 9). Landlock binds the calling thread, so the recipe
//! runs while the process is single-threaded, and refuses to run otherwise.
//! The confined custodian executes nothing: polkit consent is a D-Bus call
//! over a socket connected before confinement (`consent::Polkit`).

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, make_bitflags,
};

use super::{Applied, Confinement};

/// Apply the recipe.
pub fn confine(plan: &Confinement) -> Result<Applied, String> {
    let mut applied = Applied::default();
    harden()?;
    applied.notes.push("no_new_privs, not dumpable, no core files".into());
    one_thread(plan.required)?;
    match landlock(plan) {
        Ok(status) => applied.notes.push(format!("landlock {status:?}")),
        Err(error) if plan.required => return Err(error),
        Err(error) => applied.notes.push(format!("landlock not applied: {error}")),
    }
    Ok(applied)
}

fn harden() -> Result<(), String> {
    // SAFETY: plain prctl/setrlimit calls with constant arguments.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(format!("no_new_privs: {}", std::io::Error::last_os_error()));
        }
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(format!("not dumpable: {}", std::io::Error::last_os_error()));
        }
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &none) != 0 {
            return Err(format!("no core files: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Landlock confines the calling thread and its descendants. A thread
/// started earlier would stay free, so in protected mode more than one (or
/// an unreadable count) is a refusal.
fn one_thread(required: bool) -> Result<(), String> {
    match std::fs::read_dir("/proc/self/task").map(|tasks| tasks.count()) {
        Ok(1) => Ok(()),
        Ok(count) if required => Err(format!("{count} threads exist before confinement")),
        Err(error) if required => Err(format!("count threads: {error}")),
        _ => Ok(()),
    }
}

fn landlock(plan: &Confinement) -> Result<RulesetStatus, String> {
    let fail = |what: &str| {
        let what = what.to_string();
        move |error: landlock::RulesetError| format!("{what}: {error}")
    };
    let level = if plan.required { CompatLevel::HardRequirement } else { CompatLevel::BestEffort };
    // ABI 6 is the protected minimum; the newer right is taken where present.
    let mut created = Ruleset::default()
        .set_compatibility(level)
        .handle_access(AccessFs::from_all(ABI::V6))
        .map_err(fail("filesystem rights"))?
        .handle_access(AccessNet::from_all(ABI::V6))
        .map_err(fail("network rights"))?
        .scope(make_bitflags!(Scope::{AbstractUnixSocket | Signal}))
        .map_err(fail("scopes"))?
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::ResolveUnix)
        .map_err(fail("pathname socket lookups"))?
        .create()
        .map_err(fail("create ruleset"))?;
    let state = make_bitflags!(AccessFs::{
        ReadFile | WriteFile | ReadDir | RemoveFile | RemoveDir | MakeDir | MakeReg | Refer | Truncate
    });
    let mut places = vec![(&plan.state, state)];
    if let Some(root) = plan.data_root.as_ref().filter(|root| *root != &plan.state) {
        places.push((root, state));
    }
    places.push((&plan.config, make_bitflags!(AccessFs::{ReadFile})));
    // A carry only reads; an old wallet that is absent now has nothing to carry.
    for old in plan.carried_from.iter().filter(|dir| dir.is_dir()) {
        places.push((old, make_bitflags!(AccessFs::{ReadFile | ReadDir})));
    }
    for (path, access) in places {
        let fd = PathFd::new(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        created = created
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|e| format!("rule for {}: {e}", path.display()))?;
    }
    let status = created.restrict_self().map_err(fail("restrict self"))?;
    if plan.required && status.ruleset != RulesetStatus::FullyEnforced {
        return Err(format!("Landlock was {:?}, not fully enforced", status.ruleset));
    }
    Ok(status.ruleset)
}
