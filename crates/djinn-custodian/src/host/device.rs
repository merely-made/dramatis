// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A device's keys in custody (persona document D3, D4, D6). Each refuses
//! while locked; the author key signs here and is never returned.

use personae::{DeviceAgreement, DeviceKeypair};

use super::{HostCustody, Refusal, Signed, persona_id};

impl HostCustody {
    /// This machine's carrier key for wallet `persona` under `label`.
    ///
    /// # Errors
    ///
    /// `locked`, `no-wallet`, `no-persona`, `no-device-identity` or
    /// `operation-or-scope` for an empty or malformed label.
    pub fn device_carrier_key(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<DeviceKeypair, Refusal> {
        self.unlocked()?;
        crate::wallet::device_carrier_key(self.wallet()?, persona_id(persona)?, device_label, label)
    }

    /// This machine's key-agreement key for wallet `persona` under `label`.
    ///
    /// # Errors
    ///
    /// As [`Self::device_carrier_key`].
    pub fn device_agreement_key(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<DeviceAgreement, Refusal> {
        self.unlocked()?;
        crate::wallet::device_agreement(self.wallet()?, persona_id(persona)?, device_label, label)
    }

    /// The public key of this machine's author key for `persona` under `label`.
    ///
    /// # Errors
    ///
    /// `locked`, `no-wallet`, `no-persona`, `no-device-identity` or
    /// `operation-or-scope` for an empty or malformed label.
    pub fn device_author_key(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<[u8; 32], Refusal> {
        self.unlocked()?;
        let author = crate::wallet::device_author(
            self.wallet()?,
            persona_id(persona)?,
            device_label,
            label,
        )?;
        Ok(author.public_key().to_bytes())
    }

    /// Sign with this machine's author key for `persona` under `label`.
    ///
    /// # Errors
    ///
    /// `locked`, `no-wallet`, `no-persona`, `no-device-identity` or
    /// `operation-or-scope` for an empty or malformed label.
    pub fn device_author_sign(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
        message: &[u8],
    ) -> Result<Signed, Refusal> {
        self.unlocked()?;
        let author = crate::wallet::device_author(
            self.wallet()?,
            persona_id(persona)?,
            device_label,
            label,
        )?;
        Ok(Signed {
            public_key: author.public_key().to_bytes(),
            signature: author.sign(message).to_bytes(),
            attestation: None,
        })
    }
}
