// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use serde::{Deserialize, Serialize};

use crate::secret::Bytes;

/// What a principal may do with an unassociated key. The master stays out of
/// reach: the key shares nothing with it, and the store is sealed under a key
/// only the unlocked custodian derives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum UnassociatedAction {
    /// Mint a fresh key; answers its public key.
    Create {},
    /// Sign inside custody with the key `public_key` names.
    Sign { public_key: Bytes, message: Bytes },
}
