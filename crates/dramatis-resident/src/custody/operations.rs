use super::*;
use personae::shared_key::is_shared_salt;

#[cfg(feature = "in-process-custody")]
pub fn epoch_keys(
    policy: &ReleasePolicy,
    data_root: &std::path::Path,
    persona: personae::PersonaId,
    device_label: Option<&str>,
    requests: &[EpochKeyRequest],
) -> Result<Vec<ReleasedEpochKey>, CustodyRefusal> {
    if requests.is_empty() || requests.iter().any(|request| !policy.allows_epoch(request)) {
        return Err(CustodyRefusal::NotReleasable);
    }
    let wire: Vec<_> = requests
        .iter()
        .map(|r| custody_wire::EpochKeyRequest {
            context: r.context.clone(),
            device_bound: r.device_bound,
            public_only: r.public_only,
        })
        .collect();
    let keys = djinn_custodian::wallet::epoch_keys(data_root, persona, device_label, &wire)
        .map_err(|r| crate::custody_host::refusal(r.0))?;
    keys.into_iter()
        .zip(requests)
        .map(|(key, request)| {
            Ok(ReleasedEpochKey {
                request: request.clone(),
                key: <[u8; 32]>::try_from(key.key.expose()).map_err(failed)?,
            })
        })
        .collect()
}

pub(super) async fn release(
    keeper: &Keeper,
    app: &AppId,
    authority: &AppAuthority,
    source: KeySource,
    profile: Option<ProfileId>,
    salts: Vec<Vec<u8>>,
) -> Result<CustodyAnswer, CustodyRefusal> {
    if salts.is_empty()
        || salts
            .iter()
            .any(|salt| salt.is_empty() || !station_floor(authority, salt))
    {
        return Err(CustodyRefusal::NotReleasable);
    }
    let shared = source == KeySource::Persona && salts.iter().any(|salt| is_shared_salt(salt));
    let host = Arc::clone(keeper.host());
    let (master, secrets) =
        tokio::task::spawn_blocking(move || host.release(source, profile.as_ref(), &salts))
            .await
            .map_err(failed)??;
    if shared {
        keeper.shared_keys_moved();
    }
    tracing::info!(app = %app, secrets = secrets.len(), ?source, "released secrets");
    Ok(CustodyAnswer::Secrets { master, secrets })
}

pub(super) async fn attest(
    keeper: &Keeper,
    source: KeySource,
    profile: Option<ProfileId>,
    salt: Vec<u8>,
) -> Result<CustodyAnswer, CustodyRefusal> {
    if salt.is_empty() {
        return Err(CustodyRefusal::NotReleasable);
    }
    let host = Arc::clone(keeper.host());
    tokio::task::spawn_blocking(move || host.attest(source, profile.as_ref(), &salt))
        .await
        .map_err(failed)?
        .map(CustodyAnswer::Attestation)
}

pub(super) async fn sign(
    keeper: &Keeper,
    source: KeySource,
    profile: Option<ProfileId>,
    salt: Vec<u8>,
    message: Vec<u8>,
) -> Result<CustodyAnswer, CustodyRefusal> {
    if salt.is_empty() {
        return Err(CustodyRefusal::NotReleasable);
    }
    let shared = source == KeySource::Persona && is_shared_salt(&salt);
    let host = Arc::clone(keeper.host());
    let (public_key, signature) = tokio::task::spawn_blocking(move || {
        if source == KeySource::Persona && crate::custodian::is_graphshell_delegation(&salt) {
            let audience = crate::custodian::GRAPHSHELL_AUDIENCE;
            match profile.as_ref() {
                Some(named) => host.sign_named_delegation(named, audience, &salt, &message),
                None => host.sign_delegation(audience, &salt, &message),
            }
        } else {
            host.sign(source, profile.as_ref(), &salt, &message)
        }
    })
    .await
    .map_err(failed)??;
    if shared {
        keeper.shared_keys_moved();
    }
    Ok(CustodyAnswer::Signature {
        public_key,
        signature,
    })
}

pub(super) fn unlocked(keeper: &Keeper) -> Result<(), CustodyRefusal> {
    match keeper.is_locked() {
        true => Err(CustodyRefusal::Locked),
        false => Ok(()),
    }
}

pub(super) fn status(keeper: &Keeper) -> Result<ResidentStatus, CustodyRefusal> {
    keeper.host().application_status(keeper.wallet_root().as_deref())
}

pub(super) fn roster(keeper: &Keeper) -> Result<Roster, CustodyRefusal> {
    let snapshot = keeper.snapshot().map_err(failed)?;
    let mut entries: Vec<RosterEntry> = snapshot
        .profiles
        .iter()
        .map(|profile| RosterEntry {
            id: ProfileId(profile.id.clone()),
            display_name: profile.display_name.clone(),
            slot_count: profile.slot_count,
            chosen: profile.selected,
        })
        .collect();
    entries.sort_by(|left, right| left.id.cmp(&right.id));
    let chosen = entries
        .iter()
        .find(|entry| entry.chosen)
        .map(|entry| entry.id.clone())
        .or_else(dramatis::authentication::env_profile)
        .unwrap_or_else(|| ProfileId("default".into()));
    Ok(Roster {
        entries,
        chosen,
        description: format!("{:?}", snapshot.vault.protection),
    })
}

pub(super) fn refused(error: impl std::fmt::Display) -> CustodyRefusal {
    CustodyRefusal::Refused {
        reason: error.to_string(),
    }
}

pub(super) fn failed(error: impl std::fmt::Display) -> CustodyRefusal {
    CustodyRefusal::Failed {
        reason: error.to_string(),
    }
}
