use castellan_client::custody::PairingCall;

use super::*;

pub(super) async fn answer(
    keeper: &Keeper,
    app: &AppId,
    step: PairingCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    unlocked(keeper)?;
    let name = step.operation().name();
    let host = Arc::clone(keeper.host());
    let made = tokio::task::spawn_blocking(move || host.pairing(step))
        .await
        .map_err(failed)??;
    tracing::info!(app = %app, step = name, "answered a pairing step");
    Ok(CustodyAnswer::Pairing(made))
}
