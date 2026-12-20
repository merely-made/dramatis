use super::*;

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
