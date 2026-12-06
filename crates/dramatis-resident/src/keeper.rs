// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The keeper djinn hands Graphshell's doors: custody behind graphshell's
//! `ResidentIdentity` (dramatis repo plan, D15).
//!
//! Graphshell names no castellan; its identity endpoint, browser door,
//! application door and custody route are generic over `ResidentIdentity`,
//! and this is the one implementation. It also answers the custody route
//! ([`crate::custody`]): the calls every application makes instead of opening
//! a vault, storage or wallet (D5). Custody itself is
//! [`ResidentCustody`]: the independently launched custodian in a
//! production build, so root-level acts happen there and only namespaced
//! derived keys reach this process (custody isolation plan, H2).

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

/// Custody, as Graphshell's doors and the custody route see it.
pub struct Keeper {
    host: Arc<dyn ResidentCustody>,
    ui: Arc<dyn NativeIdentityUi>,
    payload_custody: std::sync::OnceLock<crate::custody::payload::PayloadCustody>,
}

impl Keeper {
    /// Keep `host`, with no native surface and no wallet. What it releases
    /// is each declared application's grant (capability door D24).
    pub fn new(host: Arc<dyn ResidentCustody>) -> Self {
        Self {
            host,
            ui: Arc::new(UnavailableNativeIdentityUi),
            payload_custody: std::sync::OnceLock::new(),
        }
    }

    /// The native surface unlock prompts and the SSH key picker appear on.
    pub fn with_ui(mut self, ui: Arc<dyn NativeIdentityUi>) -> Self {
        self.ui = ui;
        self
    }

    /// Bind retained-content custody to the owner's explicit wallet namespace.
    /// This does not create a wallet, epoch or secret. Configure before serving.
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

    /// Custody itself, for the resident's own composition.
    pub fn host(&self) -> &Arc<dyn ResidentCustody> {
        &self.host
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

    /// The wallet the host holds, beside its vault (persona document D24);
    /// nobody hands one in. A custodian answers for its own and names none.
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
    /// Execute a native identity action through the host's injected surface.
    pub fn native_action(&self, action: NativeIdentityAction) -> NativeIdentityResult {
        apply_native_identity_action(self.host.as_ref(), self.ui.as_ref(), action)
    }

    /// Answer a custody operation under the admitted application's authority.
    pub fn answer_custody(self: Arc<Self>, app: AppId, authority: Option<AppAuthority>, call: CustodyCall)
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<castellan_client::custody::CustodyAnswer, castellan_client::custody::CustodyRefusal>> + Send + 'static>>
    {
        Box::pin(crate::custody::answer(self, app, authority, call))
    }
}
