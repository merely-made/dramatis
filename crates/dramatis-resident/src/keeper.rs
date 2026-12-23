use std::path::PathBuf;
use std::sync::Arc;

use crate::custody_host::ResidentCustody;
use crate::native::{NativeIdentityAction, NativeIdentityResult};
use crate::identity::IdentityAuthority;
use ostiary::app_admission::AppId;
use castellan_client::custody::{CustodyAnswer, CustodyCall, CustodyRefusal};
use ostiary::declaration::AppAuthority;
use dramatis::view::IdentitySurfaceSnapshot;

use crate::identity_ui::{
    NativeIdentityUi, UnavailableNativeIdentityUi, apply_native_identity_action,
};

pub struct Keeper {
    host: Arc<dyn ResidentCustody>,
    ui: Arc<dyn NativeIdentityUi>,
    payload_custody: std::sync::OnceLock<crate::custody::payload::PayloadCustody>,
}

impl Keeper {
    pub fn new(host: Arc<dyn ResidentCustody>) -> Self {
        Self {
            host,
            ui: Arc::new(UnavailableNativeIdentityUi),
            payload_custody: std::sync::OnceLock::new(),
        }
    }

    pub fn with_ui(mut self, ui: Arc<dyn NativeIdentityUi>) -> Self {
        self.ui = ui;
        self
    }

    pub fn configure_payload_custody(
        &self,
        profile: personae::ProfileId,
        persona: personae::PersonaId,
        root: PathBuf,
    ) -> Result<(), String> {
        self.payload_custody
            .set(crate::custody::payload::PayloadCustody {
                profile,
                persona,
                root,
            })
            .map_err(|_| "retained-content custody is already configured".into())
    }

    pub(crate) fn payload_custody(&self) -> Option<&crate::custody::payload::PayloadCustody> {
        self.payload_custody.get()
    }

    pub fn host(&self) -> &Arc<dyn ResidentCustody> {
        &self.host
    }

    pub(crate) fn ui(&self) -> &dyn NativeIdentityUi {
        self.ui.as_ref()
    }

    pub(crate) fn change_passphrase_native(
        &self,
    ) -> dramatis::authentication::PassphraseChangeReceiptV1 {
        crate::identity_ui::change_passphrase(self.host.as_ref(), self.ui.as_ref())
    }

    pub(crate) fn unlock_native(&self) -> Result<CustodyAnswer, CustodyRefusal> {
        match apply_native_identity_action(
            self.host.as_ref(),
            self.ui.as_ref(),
            NativeIdentityAction::UnlockVault,
        ) {
            NativeIdentityResult::UnlockedVault => Ok(CustodyAnswer::Done),
            _ => Err(CustodyRefusal::Refused {
                reason: "Unlock was cancelled or unavailable.".into(),
            }),
        }
    }

    pub(crate) fn wallet_root(&self) -> Option<PathBuf> {
        self.host.wallet_dir()
    }
}

impl std::ops::Deref for Keeper {
    type Target = dyn ResidentCustody;

    fn deref(&self) -> &dyn ResidentCustody {
        self.host.as_ref()
    }
}

impl IdentityAuthority for Keeper {
    fn snapshot(&self) -> std::io::Result<IdentitySurfaceSnapshot> {
        self.host.snapshot()
    }

    fn apply_intent(&self, intent: &str, payload: &[u8]) -> Result<(), String> {
        self.host.apply_intent(intent, payload)
    }
}

impl Keeper {
    pub fn native_action(&self, action: NativeIdentityAction) -> NativeIdentityResult {
        apply_native_identity_action(self.host.as_ref(), self.ui.as_ref(), action)
    }

    pub fn answer_custody(self: Arc<Self>, app: AppId, authority: Option<AppAuthority>, call: CustodyCall)
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<castellan_client::custody::CustodyAnswer, castellan_client::custody::CustodyRefusal>> + Send + 'static>>
    {
        Box::pin(crate::custody::answer(self, app, authority, call))
    }
}
