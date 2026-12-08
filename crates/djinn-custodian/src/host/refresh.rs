// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The refresh after a rotation (persona document D47 to D49), on either
//! machine. Both ends need custody open.

use personae::{IdentityProvider as _, PersonaId};

use super::{HostCustody, Refusal};
use crate::wallet::documents;
use crate::wallet::refresh::{self, Installed};

impl HostCustody {
    /// The refresh message for `device_id`, a device this machine enrolled
    /// for the open persona.
    ///
    /// # Errors
    ///
    /// `locked`, `operation-or-scope` for a malformed id, then as
    /// [`refresh::make`].
    pub fn make_refresh(&self, device_id: &str) -> Result<Vec<u8>, Refusal> {
        let host = self.unlocked()?;
        let root = self.wallet()?;
        let device = uuid::Uuid::parse_str(device_id).map_err(|_| Refusal("operation-or-scope"))?;
        let persona = PersonaId::for_master(&host.master_public_key().to_bytes());
        refresh::make(root, persona, device)
    }

    /// Install a refresh message made for this machine: what it left, and
    /// whether the persona document that stands lists this machine.
    ///
    /// # Errors
    ///
    /// `locked`, then as [`refresh::install`].
    pub fn install_refresh(&self, message: &[u8]) -> Result<(Installed, Option<bool>), Refusal> {
        self.unlocked()?;
        let root = self.wallet()?;
        let installed = refresh::install(root, message)?;
        let listed = documents::lists_this_machine(root, &installed.master)?;
        Ok((installed, listed))
    }
}
