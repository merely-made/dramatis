// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Windows: a process under the owner's account, started by Djinn (custody
//! D11), serving a named pipe whose DACL admits only the vault owner and
//! whose peers are identified by token SID (`custody-wire`). Before input
//! the process disables extension points, dynamic code and remote or
//! low-label image loads. It is not a service and has no account of its own;
//! it asks the owner through Windows Hello itself ([`super::hello`]).

use windows_sys::Win32::System::Threading::{
    ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
    SetProcessMitigationPolicy,
};

use super::{Applied, Confinement};

/// Apply the recipe.
pub fn confine(plan: &Confinement) -> Result<Applied, String> {
    let mut applied = Applied::default();
    for (policy, flags, name) in [
        (ProcessExtensionPointDisablePolicy, 0b1u32, "extension points disabled"),
        (ProcessImageLoadPolicy, 0b111u32, "remote and low-label image loads refused"),
        (ProcessDynamicCodePolicy, 0b1u32, "dynamic code prohibited"),
    ] {
        // SAFETY: each policy's structure is a single u32 of flag bits.
        let ok = unsafe { SetProcessMitigationPolicy(policy, (&flags as *const u32).cast(), 4) } != 0;
        if ok {
            applied.notes.push(name.into());
        } else if plan.required {
            return Err(format!("{name}: {}", std::io::Error::last_os_error()));
        } else {
            applied.notes.push(format!("{name}: not applied"));
        }
    }
    Ok(applied)
}
