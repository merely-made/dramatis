use zeroize::Zeroizing;
#[cfg(feature = "in-process-custody")]
use castellan::custody::OsPresence;
use crate::custody_host::ResidentCustody;
use crate::native::{NativeIdentityAction, NativeIdentityResult, NativeIdentityFailure};

pub trait NativeIdentityUi: Send + Sync {
    fn confirm_application(&self, _app: &str, _grant: &str) -> Result<bool, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }
    #[cfg(feature = "in-process-custody")]
    fn verify_presence(&self) -> Result<Option<OsPresence>, NativeIdentityFailure> {
        Ok(None)
    }

    fn prompt_vault_passphrase(&self) -> Result<Option<Zeroizing<String>>, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }

    fn ask_vault_passphrase(
        &self,
        _message: &str,
    ) -> Result<Option<Zeroizing<String>>, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }

    fn ask_persona_name(&self, _message: &str) -> Result<Option<String>, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }

    fn show_recovery_words(&self, _words: &[&str]) -> Result<bool, NativeIdentityFailure> {
        Err(NativeIdentityFailure::UiUnavailable)
    }

    fn ask_recovery_words(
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

struct Delegate<'a, U: NativeIdentityUi + ?Sized>(&'a U);

impl<U: NativeIdentityUi + ?Sized> NativeIdentityUi for Delegate<'_, U> {
    #[cfg(feature = "in-process-custody")]
    fn verify_presence(&self) -> Result<Option<OsPresence>, NativeIdentityFailure> {
        self.0.verify_presence()
    }
}
