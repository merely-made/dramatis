// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! macOS: a process under the owner's account, started by Djinn from the
//! signed bundle (custody D11), binding its own 0600 socket under the owner's
//! profile. Both ends of the custody socket identify each other by team and
//! identifier through the socket's audit token. The process refuses debugger
//! attachment and core files before input. Protected mode also requires the
//! running code to be validly signed with the hardened runtime and without
//! `get-task-allow`, which is what keeps another same-user process out of its
//! memory, and with the data-protection Keychain envelope ([`envelope`]).
//! Consent is its own LocalAuthentication prompt ([`consent`]), as Windows
//! Hello and polkit are on the other platforms. `testing/macos-castellan-custodian-h1`
//! keeps the synthetic fixture's earlier evidence.

use super::{Applied, Confinement};

pub mod consent;
pub mod envelope;

pub use consent::Presence;

unsafe extern "C" {
    fn ptrace(request: libc::c_int, pid: libc::pid_t, addr: *mut libc::c_char, data: libc::c_int) -> libc::c_int;
    fn csops(pid: libc::pid_t, ops: libc::c_uint, useraddr: *mut libc::c_void, usersize: libc::size_t) -> libc::c_int;
}

const PT_DENY_ATTACH: libc::c_int = 31;
const CS_OPS_STATUS: libc::c_uint = 0;
const CS_VALID: u32 = 0x1;
const CS_GET_TASK_ALLOW: u32 = 0x4;
const CS_RUNTIME: u32 = 0x1_0000;

/// Apply the recipe.
pub fn confine(plan: &Confinement) -> Result<Applied, String> {
    let mut applied = Applied::default();
    // SAFETY: constant arguments; PT_DENY_ATTACH affects only this process.
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &none) != 0 {
            return Err(format!("no core files: {}", std::io::Error::last_os_error()));
        }
        if ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) != 0 {
            return Err(format!("deny attach: {}", std::io::Error::last_os_error()));
        }
    }
    applied.notes.push("no core files, debugger attachment denied".into());
    let mut flags: u32 = 0;
    // SAFETY: a status query into a u32 for this process.
    let rc = unsafe { csops(0, CS_OPS_STATUS, (&mut flags as *mut u32).cast(), 4) };
    let hardened = rc == 0 && flags & CS_VALID != 0 && flags & CS_RUNTIME != 0 && flags & CS_GET_TASK_ALLOW == 0;
    if hardened {
        applied.notes.push("signed with the hardened runtime".into());
    } else if plan.required {
        return Err("protected mode requires a valid hardened-runtime signature without get-task-allow".into());
    } else {
        applied.notes.push(format!("not hardened-runtime signed (code-signing flags {flags:#x}); development only"));
    }
    if plan.envelope {
        applied.notes.push("data-protection Keychain envelope installed".into());
    } else if plan.required {
        return Err("protected mode requires the data-protection Keychain envelope (the configuration names none)".into());
    } else {
        applied.notes.push("no Keychain envelope; development only".into());
    }
    Ok(applied)
}
