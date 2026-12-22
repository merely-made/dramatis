use super::*;

pub(super) async fn answer(
    keeper: &Keeper,
    app: &AppId,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    unlocked(keeper)?;
    let (host, owner) = (Arc::clone(keeper.host()), app.to_string());
    tokio::task::spawn_blocking(move || match call {
        CustodyCall::UnassociatedKey => host
            .unassociated_key(&owner)
            .map(|public_key| CustodyAnswer::UnassociatedKey { public_key }),
        CustodyCall::UnassociatedSign {
            public_key,
            message,
        } => host
            .unassociated_sign(&owner, public_key, &message)
            .map(|signature| CustodyAnswer::Signature {
                public_key,
                signature: signature.to_vec(),
            }),
        _ => Err(CustodyRefusal::NotReleasable),
    })
    .await
    .map_err(failed)?
}
