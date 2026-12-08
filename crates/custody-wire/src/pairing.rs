// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The steps of enrolling a second machine (persona document D40). Custody
//! makes and takes each pairing message as opaque bytes and holds the
//! pairing between steps; an app carries the bytes between machines.
//!
//! The first machine opens, accepts and confirms. The second answers, takes
//! the reveal, confirms and installs. A custodian holds one pairing at a
//! time.

use serde::{Deserialize, Serialize};

use crate::secret::Bytes;

/// One step of a pairing; answered as [`crate::Answer::Pairing`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PairingStep {
    /// First machine: open a pairing for the open persona. Answers the
    /// ticket to show the second machine. `pair_by_ms` closes the pairing
    /// (D42); `expires_at_ms` is the expiry of the grant it issues, which
    /// must have one. `scopes` name at least one action a persona grants.
    Open {
        pair_by_ms: u64,
        expires_at_ms: u64,
        scopes: Vec<String>,
        attenuations: Vec<String>,
    },
    /// Second machine: read a ticket. Answers the response to send back. A
    /// `device_label` mints this machine's device identity when it has none;
    /// `exposed` says it is reachable and may serve as egress.
    Answer {
        ticket: Bytes,
        device_label: Option<String>,
        exposed: bool,
    },
    /// First machine: take the response. Answers the reveal to send back
    /// and the code to compare.
    Accept { response: Bytes },
    /// Second machine: take the reveal. Answers the code to compare.
    Reveal { reveal: Bytes },
    /// Either machine: the owner compared the codes and they are `code`.
    /// Custody asks the owner itself, every time, and its prompt shows the
    /// code (D43). The first machine then issues and answers the bundle to
    /// send; the second waits for it.
    Confirm { code: String },
    /// Second machine: install the bundle and make the profile that stands
    /// here for the enrolled persona (D41), without switching to it.
    Install {
        bundle: Bytes,
        profile: String,
        display_name: String,
    },
    /// Either machine: drop the open pairing. One dropped before its owner
    /// confirmed has issued and listed nothing.
    Cancel {},
}
