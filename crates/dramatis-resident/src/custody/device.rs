// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! This device's keys for an application (persona document D3, D4, D6),
//! and its entries in the device's signed document (D34). The declaration
//! and grant admitted each label; the custodian checks its own device
//! grant. The carrier key crosses; an author key never does. The signed
//! documents are public: read, and a newer persona document taken, while
//! locked.

use super::*;

/// Answer one device call: a device key, or the persona's documents.
pub(super) async fn answer(
    keeper: &Keeper,
    app: &AppId,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    let public = matches!(
        call,
        CustodyCall::Documents { .. } | CustodyCall::TakePersonaDocument { .. }
    );
    if !public {
        unlocked(keeper)?;
    }
    let root = keeper
        .wallet_root()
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
        CustodyCall::DeviceAgreementKey {
            persona,
            device_label,
            label,
        } => host
            .device_agreement_key(&root, persona_of(persona), device_label.as_deref(), &label)
            .map(CustodyAnswer::DeviceAgreementKey),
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
        CustodyCall::Documents { persona } => host
            .documents(&root, persona.map(persona_of))
            .map(CustodyAnswer::Documents),
        CustodyCall::PublishDeviceEntries {
            persona,
            device_label,
            entries,
        } => host
            .publish_device_entries(
                &root,
                persona_of(persona),
                device_label.as_deref(),
                &entries,
            )
            .map(CustodyAnswer::Documents),
        CustodyCall::TakePersonaDocument { document } => host
            .take_persona_document(&root, &document)
            .map(CustodyAnswer::DocumentTaken),
        _ => Err(CustodyRefusal::NotReleasable),
    })
    .await
    .map_err(failed)??;
    tracing::info!(app = %app, "answered a device call");
    Ok(answer)
}

fn persona_of(persona: uuid::Uuid) -> personae::PersonaId {
    personae::PersonaId::from_uuid(persona)
}
