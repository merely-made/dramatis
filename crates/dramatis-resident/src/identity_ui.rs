// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Native identity callbacks and command execution; host-owned dialogs are injected.

use zeroize::Zeroizing;
#[cfg(feature = "in-process-custody")]
use castellan::custody::OsPresence;
use crate::custody_host::ResidentCustody;
use crate::native::{NativeIdentityAction, NativeIdentityResult, NativeIdentityFailure};

/// Secret-bearing desktop interactions required by native identity actions.
///
/// Implementations own the selected path and passphrase. Neither appears in
/// the browser request or response types.
pub trait NativeIdentityUi: Send + Sync {
    /// Resident-owned confirmation; apps cannot supply the answer.
    fn confirm_quarantine(
        &self,
        _profile: &str,
        _title: &str,
        _action: &str,
    ) -> Result<bool, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }
    /// Ask the owner whether `app` may have what `grant` describes, the
    /// first time it connects (capability door D25). Djinn writes the text;
    /// the application supplies only its name and declaration.
    fn confirm_application(&self, _app: &str, _grant: &str) -> Result<bool, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }
    /// Ask the OS to verify the user (Windows Hello). `Ok(None)` when it is
    /// unavailable, cancelled or not verified: the passphrase box follows.
    /// Only an in-process, OS-sealed vault takes this proof.
    #[cfg(feature = "in-process-custody")]
    fn verify_presence(&self) -> Result<Option<OsPresence>, NativeIdentityFailure> {
        Ok(None)
    }

    /// Ask for the vault passphrase in a native box; `Ok(None)` if cancelled.
    fn prompt_vault_passphrase(&self) -> Result<Option<Zeroizing<String>>, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }

    /// The same box in the host's own words: a resident's start prompt, a
    /// first-run choice, a retry after an error (vault lock rulings 63, 64).
    fn ask_vault_passphrase(
        &self,
        _message: &str,
    ) -> Result<Option<Zeroizing<String>>, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UnavailableNativeIdentityUi;

impl NativeIdentityUi for UnavailableNativeIdentityUi {
}

/// Apply one fixed native interaction against custody.
pub fn apply_native_identity_action<U>(
    host: &dyn ResidentCustody,
    ui: &U,
    action: NativeIdentityAction,
) -> NativeIdentityResult
where
    U: NativeIdentityUi + ?Sized,
{
    match action {
        NativeIdentityAction::UnlockVault => unlock_vault(host, ui),
    }
}

/// Local owner action. No caller supplies a credential, path, or prompt text.
pub(crate) fn change_passphrase<U: NativeIdentityUi + ?Sized>(
    host: &dyn ResidentCustody,
    ui: &U,
) -> dramatis::authentication::PassphraseChangeReceiptV1 {
    use dramatis::authentication::{
        PassphraseChangeFailureV1 as F, PassphraseChangeReceiptV1 as R,
    };
    let rejected = |reason| R::Rejected { reason };
    if host.is_locked() {
        return rejected(F::Locked);
    }
    let prompt = |message| match ui.ask_vault_passphrase(message) {
        Ok(Some(secret)) => Ok(secret),
        Ok(None) => Err(R::Cancelled),
        Err(_) => Err(rejected(F::UiUnavailable)),
    };
    let old = match prompt("Change vault passphrase: enter the current passphrase.") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let new = match prompt("Enter the new vault passphrase.") {
        Ok(v) => v,
        Err(r) => return r,
    };
    if new.is_empty() {
        return rejected(F::InvalidNewPassphrase);
    }
    let confirmation = match prompt("Enter the new vault passphrase again.") {
        Ok(v) => v,
        Err(r) => return r,
    };
    if *new != *confirmation {
        return rejected(F::ConfirmationMismatch);
    }
    match host.change_passphrase(old.as_bytes(), new.as_bytes()) {
        Ok(()) => R::Changed,
        Err(failure) => rejected(failure),
    }
}

/// OS presence first where an in-process vault takes it, then the
/// passphrase box. Toward a custodian the passphrase is sent once over the
/// checked channel (the documented terminal-unlock exception) and dropped.
fn unlock_vault<U>(host: &dyn ResidentCustody, ui: &U) -> NativeIdentityResult
where
    U: NativeIdentityUi + ?Sized,
{
    if !host.is_locked() {
        return NativeIdentityResult::UnlockedVault;
    }
    let ui_object: &dyn NativeIdentityUi = &Delegate(ui);
    match host.unlock_with_presence(ui_object) {
        Some(Ok(())) => return NativeIdentityResult::UnlockedVault,
        Some(Err(error)) => tracing::warn!(%error, "presence unlock refused; asking for the passphrase"),
        None => {},
    }
    let passphrase = match ui.prompt_vault_passphrase() {
        Ok(Some(passphrase)) => passphrase,
        Ok(None) => return NativeIdentityResult::Cancelled,
        Err(reason) => return NativeIdentityResult::Rejected { reason },
    };
    let unlocked = host.unlock_with_passphrase(passphrase.as_bytes());
    drop(passphrase);
    match unlocked {
        Ok(()) => NativeIdentityResult::UnlockedVault,
        Err(_) if host.is_locked() => NativeIdentityResult::Rejected {
            reason: NativeIdentityFailure::IncorrectPassphrase,
        },
        Err(_) => NativeIdentityResult::Rejected {
            reason: NativeIdentityFailure::UnlockRejected,
        },
    }
}

/// A sized native surface as a trait object.
struct Delegate<'a, U: NativeIdentityUi + ?Sized>(&'a U);

impl<U: NativeIdentityUi + ?Sized> NativeIdentityUi for Delegate<'_, U> {
    #[cfg(feature = "in-process-custody")]
    fn verify_presence(&self) -> Result<Option<OsPresence>, NativeIdentityFailure> {
        self.0.verify_presence()
    }
}
