use super::*;

pub(super) async fn answer(
    keeper: &Keeper,
    app: &AppId,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    unlocked(keeper)?;
    let name = call.operation().name();
    let host = Arc::clone(keeper.host());
    let answer = tokio::task::spawn_blocking(move || match call {
        CustodyCall::MakeRefresh { device_id } => host
            .make_refresh(device_id)
            .map(|message| CustodyAnswer::Refresh { message }),
        CustodyCall::InstallRefresh { message } => host
            .install_refresh(&message)
            .map(CustodyAnswer::Refreshed),
        _ => Err(CustodyRefusal::NotReleasable),
    })
    .await
    .map_err(failed)??;
    tracing::info!(app = %app, step = name, "answered a refresh call");
    Ok(answer)
}
