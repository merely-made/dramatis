// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A persona's signed documents on the custody route (persona document plan,
//! phase Pub): what an application names for this device, and the documents
//! as djinn's custodian holds them.

use serde::{Deserialize, Serialize};

/// What one label lists in this device's document (D34). `label` is a plain
/// name (lowercase letters, digits and `-`); its bytes are the device-key
/// label, and the app's declared and granted device labels must cover it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEntry {
    pub label: String,
    /// List the author key custody derives for this label.
    pub author: bool,
    /// List the carrier key custody derives for this label.
    pub carrier: bool,
    /// List the X25519 key-agreement key custody derives for this label.
    pub agree: bool,
    /// The addresses this label is reached at.
    pub services: Vec<DeviceService>,
}

/// One address under a label: the carrier's plain name, the service `type`
/// and the `serviceEndpoint`, the last two the application's own text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceService {
    pub carrier: String,
    pub kind: String,
    pub endpoint: String,
}

/// A persona's signed documents: its own, each device's, and this machine's
/// tag while custody is unlocked. Each is the JSON text that was signed and
/// carries its own proof; whoever uses one checks it (`insigne::document`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaDocuments {
    pub persona: Option<String>,
    pub devices: Vec<String>,
    pub tag: Option<String>,
}

/// What custody did with a persona document handed to it: whether it
/// replaced the one held, and whether the one now held lists this machine
/// (not known while custody is locked).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakenDocument {
    pub stored: bool,
    pub listed: Option<bool>,
}

/// What an installed refresh left (persona document D47 to D49): the
/// persona, the rotation count now held, and of the persona document it
/// carried what [`TakenDocument`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshInstalled {
    pub persona: uuid::Uuid,
    pub rotation: u64,
    pub stored: bool,
    pub listed: Option<bool>,
}
