// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The macOS consent mechanism: the custodian, signed as
//! `com.merely.djinn.custodian` and running in the owner's Aqua session, puts
//! each petition to the owner through LocalAuthentication's
//! `deviceOwnerAuthentication` (Touch ID where enrolled, else the account
//! password), the macOS counterpart of Windows Hello and polkit `auth_self`.
//! A message box is not presence and is not used: only the OS's own
//! authentication result approves. A session with no GUI login,
//! unavailability, cancellation, timeout and every error are a refusal, like
//! the other platforms.

use std::sync::mpsc;
use std::time::Duration;

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};

use crate::consent::{Mechanism, message};
use crate::core::Prompt;

/// The owner's presence, asked of the OS.
pub struct Presence {
    /// How long the owner has; the custody consent expiry by default.
    pub deadline: Duration,
}

impl Default for Presence {
    fn default() -> Self {
        Self {
            deadline: custody_wire::limits::CONSENT,
        }
    }
}

impl Mechanism for Presence {
    fn present(&self, prompt: &Prompt) -> bool {
        authenticate(&message(&prompt.petition), self.deadline)
    }
}

/// Whether the OS can authenticate this session's owner at all (a logged-in
/// GUI session with a password or Touch ID). Never shows a prompt.
pub fn available() -> bool {
    let context = unsafe { LAContext::new() };
    unsafe { context.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication) }.is_ok()
}

/// Ask the OS to authenticate the owner for `reason`; `true` only on success.
pub fn authenticate(reason: &str, deadline: Duration) -> bool {
    let policy = LAPolicy::DeviceOwnerAuthentication;
    let context = unsafe { LAContext::new() };
    if unsafe { context.canEvaluatePolicy_error(policy) }.is_err() {
        return false;
    }
    let (sender, receiver) = mpsc::channel::<bool>();
    let reply = RcBlock::new(move |success: Bool, _error: *mut NSError| {
        let _ = sender.send(success.as_bool());
    });
    let reason = NSString::from_str(reason);
    unsafe { context.evaluatePolicy_localizedReason_reply(policy, &reason, &reply) };
    let accepted = receiver.recv_timeout(deadline).unwrap_or(false);
    // A timeout or a decided prompt: either way the context is finished.
    unsafe { context.invalidate() };
    accepted
}

#[cfg(test)]
mod tests {
    /// The one native fact checkable without a person: the policy query runs
    /// and shows nothing. Whether a dialog appears and is answered is the
    /// signed receiving run's.
    #[test]
    fn the_presence_policy_can_be_queried_without_a_prompt() {
        eprintln!("deviceOwnerAuthentication evaluable here: {}", super::available());
    }
}
