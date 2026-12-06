// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Consent mechanisms the custodian runs itself. A same-user process cannot
//! answer these: on Linux the custodian asks polkit over D-Bus to
//! authenticate the requesting process's session user (`auth_self`, never
//! cached), and polkit's authentication agent, not a socket client,
//! collects the password. On Windows the mechanism is Windows Hello and on macOS
//! LocalAuthentication, each asked in the custodian's own desktop session
//! ([`crate::platform`]); the macOS host may instead answer through its own
//! native dialog via the C ABI. Cancellation, a missing agent, a timeout or any failure
//! to run the mechanism is a refusal.

use crate::core::Prompt;

/// One way to obtain the owner's decision on a petition.
pub trait Mechanism: Send + Sync {
    /// Block until the owner decides; `false` unless they approved.
    fn present(&self, prompt: &Prompt) -> bool;
}

/// What the owner is asked, in the words the operating system's dialog shows.
/// A long namespace is cut: the dialog is small and the digest identifies it.
pub fn message(petition: &custody_wire::Petition) -> String {
    let mut text = format!("Djinn custodian: allow {} to {}", petition.principal, petition.operation);
    for (label, value) in [("profile", &petition.profile), ("namespace", &petition.namespace)] {
        if !value.is_empty() {
            let shown: String = value.chars().take(48).collect();
            let cut = if shown.len() < value.len() { "…" } else { "" };
            text.push_str(&format!(" ({label} {shown}{cut})"));
        }
    }
    if !petition.payload_digest.is_empty() {
        text.push_str(&format!(" [{}]", petition.payload_digest.chars().take(12).collect::<String>()));
    }
    text
}

/// The action the installed policy file declares.
pub const POLKIT_ACTION: &str = "com.merely.djinn.custody.petition";

#[cfg(target_os = "linux")]
mod polkit;
#[cfg(target_os = "linux")]
pub use polkit::Polkit;

/// A scripted mechanism for tests.
pub struct Scripted(pub std::sync::Mutex<std::collections::VecDeque<bool>>);

impl Mechanism for Scripted {
    fn present(&self, _prompt: &Prompt) -> bool {
        self.0.lock().map(|mut q| q.pop_front().unwrap_or(false)).unwrap_or(false)
    }
}
