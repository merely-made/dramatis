use crate::keeper::Keeper;
use ostiary::app_admission::AppId;
use ostiary::declaration::AppAuthority;
use castellan_client::custody::{CustodyAnswer, CustodyRefusal};
use castellan_client::custody_payload::PayloadRequest;
use personae::{PersonaId, ProfileId};
use std::path::PathBuf;

pub(crate) struct PayloadCustody {
    pub profile: ProfileId,
    pub persona: PersonaId,
    pub root: PathBuf,
}

pub(super) fn answer(
    keeper: &Keeper,
    authority: &AppAuthority,
    request: PayloadRequest,
) -> Result<CustodyAnswer, CustodyRefusal> {
    let app_scope = match authority.payload_scope() {
        Ok(scope) => scope,
        Err(_) => label_scope(authority.app())?,
    };
    request.validate().map_err(super::refused)?;
    if let Some(expected) = request.custody_epoch.as_ref() {
        if keeper.host().custody_epoch()?.as_ref() != Some(expected) {
            return Err(super::refused(
                "retained-content custody generation changed",
            ));
        }
    }
    let binding = keeper.payload_custody().ok_or_else(|| {
        super::refused("retained-content custody has no configured wallet namespace")
    })?;
    if request.profile != binding.profile {
        return Err(super::refused("retained-content profile is not admitted"));
    }
    let scope = serde_json::to_vec(&(app_scope, &request.profile.0, &request.master))
        .map_err(super::failed)?;
    let result = keeper
        .host()
        .payload(&binding.root, binding.persona, request, scope)?;
    Ok(CustodyAnswer::Payload { result })
}

fn label_scope(app: &AppId) -> Result<&'static str, CustodyRefusal> {
    match app.as_str() {
        "turnstone" => Ok("turnstone.retained-clips/custody-v1"),
        "graphshell" => Ok("graphshell.retained-content/custody-v1"),
        _ => Err(CustodyRefusal::NotServed),
    }
}
