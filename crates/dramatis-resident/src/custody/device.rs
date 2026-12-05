// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! This device's keys for an application (persona document D3, D4, D6).
//! The declaration and grant admitted the label; the custodian checks its
//! own device grant. The carrier key crosses; an author key never does.

use super::*;

/// Answer one device-key call. `call` is one of the three device calls.
pub(super) async fn answer(
    keeper: &Keeper,
    app: &AppId,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    unlocked(keeper)?;
    let root = keeper
        .wallet_root()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let host = Arc::clone(keeper.host());
    let answer = tokio::task::spawn_blocking(move || match call {
        CustodyCall::DeviceCarrierKey {
            persona,
            device_label,
            label,
        } => host
            .device_carrier_key(&root, persona_of(persona), device_label.as_deref(), &label)
            .map(CustodyAnswer::DeviceCarrierKey),
        CustodyCall::DeviceAuthorKey {
            persona,
            device_label,
            label,
        } => host
            .device_author_key(&root, persona_of(persona), device_label.as_deref(), &label)
            .map(|public_key| CustodyAnswer::DeviceAuthorKey { public_key }),
        CustodyCall::DeviceAuthorSign {
            persona,
            device_label,
            label,
            message,
        } => host
            .device_author_sign(
                &root,
                persona_of(persona),
                device_label.as_deref(),
                &label,
                &message,
            )
            .map(|(public_key, signature)| CustodyAnswer::Signature {
                public_key,
                signature,
            }),
        _ => Err(CustodyRefusal::NotReleasable),
    })
    .await
    .map_err(failed)??;
    tracing::info!(app = %app, "answered a device key call");
    Ok(answer)
}

fn persona_of(persona: uuid::Uuid) -> personae::PersonaId {
    personae::PersonaId::from_uuid(persona)
}
