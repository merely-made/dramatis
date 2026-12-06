// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use super::*;

impl<S: IdentityStorage + 'static> PersonaeHost<S> {
    #[cfg(feature = "cxf")]
    pub(crate) fn with_cxf_vault<R>(
        &self,
        act: impl FnOnce(&mut IdentityVault<S>) -> R,
    ) -> Result<R, IdentityError> {
        let mut vault = self.vault.lock().unwrap();
        vault.current_profile()?;
        Ok(act(&mut vault))
    }

    /// The private-lane payload sealer for one persona.
    ///
    /// Eidetic sits below the wallet and owns no keys, so its seal seam stays
    /// inert until a host supplies a `PayloadSealer`; its own header says
    /// landing the seam "changes no runtime behavior" for exactly that reason.
    /// This is the supply point. The keeper already holds the carry root, which
    /// is the only thing beyond the persona that building one needs, so no
    /// other component has to learn where the wallet lives.
    ///
    /// `None` twice over, and deliberately not an error either time: a host
    /// with no carry root has no wallet to seal under, and a persona with no
    /// staged epoch has nothing to seal with. Eidetic's own posture is that "a
    /// keyless host stays in the cleartext lane, which is a host policy
    /// decision, not this seam's to enforce", so the decision is returned to
    /// the caller rather than taken here. A caller that requires sealing
    /// refuses on `None`; one that does not writes cleartext, which is what
    /// every caller does today.
    pub fn payload_sealer(&self, persona: PersonaId) -> io::Result<Option<WalletEpochSealer>> {
        if self.is_locked() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the vault is locked",
            ));
        }
        let Some(data_root) = self.data_root.as_deref() else {
            return Ok(None);
        };
        epoch_sealer_for_persona(data_root, persona)
    }
}
