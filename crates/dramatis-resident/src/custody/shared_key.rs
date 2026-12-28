use castellan_client::custody::SharedKeyAct;

use super::*;

pub(super) async fn answer(
    keeper: &Arc<Keeper>,
    app: &AppId,
    profile: Option<ProfileId>,
    salt: Vec<u8>,
    act: SharedKeyAct,
) -> Result<CustodyAnswer, CustodyRefusal> {
    let kept = Arc::clone(keeper);
    let look = matches!(act, SharedKeyAct::Look);
    let changes = !matches!(act, SharedKeyAct::Look | SharedKeyAct::OpenLogin);
    let state = tokio::task::spawn_blocking(move || {
        kept.host().shared_key(profile.as_ref(), &salt, &act)
    })
    .await
    .map_err(failed)??;
    // Looking up a legacy, derived login can be its first use as a passed key.
    if changes || (look && state.public_key.is_some()) {
        keeper.shared_keys_moved();
    }
    if changes {
        tracing::info!(app = %app, rivals = state.rivals.len(), "changed a shared key");
    }
    Ok(CustodyAnswer::SharedKey(state))
}
