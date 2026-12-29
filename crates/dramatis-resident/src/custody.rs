use std::sync::Arc;

#[cfg(feature = "in-process-custody")]
use castellan_client::custody::ReleasedEpochKey;
use castellan_client::custody::{
    CustodyAnswer, CustodyCall, CustodyRefusal, EpochKeyRequest, KeySource, ResidentStatus,
};
use dramatis::intents::{CreateProfileIntentV1, SwitchProfileIntentV1};
use dramatis::roster::{Roster, RosterEntry};
use ostiary::app_admission::AppId;
use ostiary::declaration::{AppAuthority, SaltPattern};
use personae::ProfileId;

use crate::custody_host::VaultOutput;
use crate::keeper::Keeper;
mod device;
mod pairing;
mod refresh;
mod shared_key;
mod unassociated;
pub(crate) mod payload;

#[derive(Clone)]
pub struct ReleasePolicy {
    rules: Vec<(KeySource, SaltRule)>,
    epoch: Vec<EpochRule>,
    acts: Vec<(KeySource, SaltRule)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochRule {
    pub context: String,
    pub device_bound: bool,
    pub secret: bool,
}

impl EpochRule {
    fn allows(&self, request: &EpochKeyRequest) -> bool {
        self.context == request.context
            && self.device_bound == request.device_bound
            && (self.secret || request.public_only)
    }
}

#[derive(Clone)]
pub enum SaltRule {
    Exact(Vec<u8>),
    Prefix(Vec<u8>),
    Matches(fn(&[u8]) -> bool),
}

impl SaltRule {
    fn allows(&self, salt: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => salt == exact.as_slice(),
            Self::Prefix(prefix) => salt.len() > prefix.len() && salt.starts_with(prefix),
            Self::Matches(test) => test(salt),
        }
    }
}

impl ReleasePolicy {
    pub fn none() -> Self {
        Self {
            rules: Vec::new(),
            epoch: Vec::new(),
            acts: Vec::new(),
        }
    }

    pub fn with_act(mut self, source: KeySource, rule: SaltRule) -> Self {
        self.acts.push((source, rule));
        self
    }

    pub fn allows_act(&self, source: KeySource, salt: &[u8]) -> bool {
        self.allows(source, salt)
            || (!salt.is_empty()
                && self
                    .acts
                    .iter()
                    .any(|(from, rule)| *from == source && rule.allows(salt)))
    }

    pub fn with_epoch(mut self, rule: EpochRule) -> Self {
        self.epoch.push(rule);
        self
    }

    pub fn with_declared_epochs(self, uses: &[ostiary::declaration::EpochUse]) -> Self {
        uses.iter().fold(self, |policy, used| {
            policy.with_epoch(EpochRule {
                context: used.context.clone(),
                device_bound: used.device_bound,
                secret: used.secret,
            })
        })
    }

    pub fn allows_epoch(&self, request: &EpochKeyRequest) -> bool {
        !request.context.is_empty() && self.epoch.iter().any(|rule| rule.allows(request))
    }

    pub fn with(mut self, source: KeySource, rule: SaltRule) -> Self {
        self.rules.push((source, rule));
        self
    }

    pub fn allows(&self, source: KeySource, salt: &[u8]) -> bool {
        !salt.is_empty()
            && self
                .rules
                .iter()
                .any(|(from, rule)| *from == source && rule.allows(salt))
    }
}

pub(crate) async fn answer(
    keeper: Arc<Keeper>,
    app: AppId,
    authority: Option<AppAuthority>,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    tracing::debug!(app = %app, call = call_name(&call), declared = authority.is_some(), "custody call");
    let Some(authority) = authority else {
        return Err(CustodyRefusal::Undeclared {
            what: "a declaration".into(),
        });
    };
    call.admitted_by(&authority)?;
    match call {
        CustodyCall::Payload(request) => payload::answer(&keeper, &authority, request),
        CustodyCall::LockVault => {
            keeper.host().lock_vault().map_err(refused)?;
            Ok(CustodyAnswer::Done)
        },
        CustodyCall::ChangePassphraseNative(_) => {
            let receipt = tokio::task::spawn_blocking(move || keeper.change_passphrase_native())
                .await
                .map_err(failed)?;
            Ok(CustodyAnswer::PassphraseChange { receipt })
        },
        CustodyCall::UnlockNative => tokio::task::spawn_blocking(move || keeper.unlock_native())
            .await
            .map_err(failed)?,
        CustodyCall::VaultCommand {
            profile,
            command,
            args,
        } => {
            unlocked(&keeper)?;
            tokio::task::spawn_blocking(move || {
                keeper
                    .host()
                    .vault_command(&profile, &command, &args)
                    .map(|output| match output {
                        VaultOutput::Text(text) => CustodyAnswer::VaultOutput { text },
                        VaultOutput::Enrollment {
                            target,
                            script,
                            confirmation,
                        } => CustodyAnswer::VaultEnrollment {
                            target,
                            script,
                            confirmation,
                        },
                    })
            })
            .await
            .map_err(failed)?
        },
        CustodyCall::Status => status(&keeper).map(CustodyAnswer::Status),
        CustodyCall::Roster => roster(&keeper).map(CustodyAnswer::Roster),
        CustodyCall::ChooseProfile { profile } => {
            unlocked(&keeper)?;
            keeper
                .switch_profile(SwitchProfileIntentV1 { profile: profile.0 })
                .map_err(refused)?;
            Ok(CustodyAnswer::Done)
        },
        CustodyCall::CreateProfile {
            profile,
            display_name,
        } => {
            unlocked(&keeper)?;
            keeper
                .create_profile(CreateProfileIntentV1 {
                    id: profile.0.clone(),
                    display_name,
                })
                .map_err(refused)?;
            keeper
                .switch_profile(SwitchProfileIntentV1 { profile: profile.0 })
                .map_err(refused)?;
            Ok(CustodyAnswer::Done)
        },
        CustodyCall::CreatePersonaWithWords { profile, display_name } => {
            unlocked(&keeper)?;
            words(keeper, profile, display_name, crate::persona_words::create).await
        },
        CustodyCall::RestorePersonaFromWords { profile, display_name } => {
            unlocked(&keeper)?;
            words(keeper, profile, display_name, crate::persona_words::restore).await
        },
        CustodyCall::Release { source, salts } => {
            unlocked(&keeper)?;
            release(&keeper, &app, &authority, source, None, salts).await
        },
        CustodyCall::Attest { source, salt } => {
            if !station_floor(&authority, &salt) {
                return Err(CustodyRefusal::NotReleasable);
            }
            unlocked(&keeper)?;
            attest(&keeper, source, None, salt).await
        },
        CustodyCall::Sign {
            source,
            salt,
            message,
        } => {
            if !station_floor(&authority, &salt) {
                return Err(CustodyRefusal::NotReleasable);
            }
            unlocked(&keeper)?;
            sign(&keeper, source, None, salt, message).await
        },
        CustodyCall::AsProfile { profile, inner } => {
            unlocked(&keeper)?;
            let source = KeySource::Persona;
            match *inner {
                CustodyCall::Status => {
                    let mut status = status(&keeper)?;
                    let host = Arc::clone(keeper.host());
                    let named = profile.clone();
                    let keys = tokio::task::spawn_blocking(move || host.persona_keys(Some(&named)))
                        .await
                        .map_err(failed)??;
                    status.persona_public_key = Some(keys.persona);
                    status.root_public_key = (keys.root != keys.persona).then_some(keys.root);
                    status.profile = Some(profile);
                    Ok(CustodyAnswer::Status(status))
                },
                CustodyCall::Release {
                    source: KeySource::Persona,
                    salts,
                } => release(&keeper, &app, &authority, source, Some(profile), salts).await,
                CustodyCall::Attest {
                    source: KeySource::Persona,
                    salt,
                } => attest(&keeper, source, Some(profile), salt).await,
                CustodyCall::Sign {
                    source: KeySource::Persona,
                    salt,
                    message,
                } => sign(&keeper, source, Some(profile), salt, message).await,
                CustodyCall::SharedKey { salt, act } => {
                    shared_key::answer(&keeper, &app, Some(profile), salt, act).await
                },
                _ => Err(CustodyRefusal::Refused {
                    reason: "only a status, or a persona release, attestation or signature, answers as a named persona".into(),
                }),
            }
        },
        CustodyCall::IssueStationGrant {
            request,
            issuer_public_key,
        } => {
            unlocked(&keeper)?;
            let root = keeper
                .wallet_root()
                .unwrap_or_default();
            let host = Arc::clone(keeper.host());
            tokio::task::spawn_blocking(move || {
                host.station_grant(&root, &request, issuer_public_key)
            })
            .await
            .map_err(failed)?
            .map(CustodyAnswer::StationGrant)
        },
        CustodyCall::RevokeDevice { device_id } => {
            unlocked(&keeper)?;
            let root = keeper
                .wallet_root()
                .unwrap_or_default();
            let host = Arc::clone(keeper.host());
            tokio::task::spawn_blocking(move || host.revoke_device(&root, device_id))
                .await
                .map_err(failed)?
                .map(CustodyAnswer::Revoked)
        },
        CustodyCall::ReleaseEpochKeys {
            persona,
            device_label,
            keys,
        } => {
            unlocked(&keeper)?;
            if keys.is_empty() || authority.app() != &app {
                return Err(CustodyRefusal::NotReleasable);
            }
            let root = keeper
                .wallet_root()
                .unwrap_or_default();
            let host = Arc::clone(keeper.host());
            let released = tokio::task::spawn_blocking(move || {
                let named = host.application_status(Some(&root))?.persona_public_key;
                let persona = personae::PersonaId::from_uuid(persona);
                if named.as_ref().map(personae::PersonaId::for_master) != Some(persona) {
                    return Err(CustodyRefusal::NotReleasable);
                }
                host.epoch_keys(
                    &root,
                    persona,
                    device_label.as_deref(),
                    &keys,
                )
            })
            .await
            .map_err(failed)??;
            tracing::info!(app = %app, keys = released.len(), "released epoch keys");
            Ok(CustodyAnswer::EpochKeys { keys: released })
        },
        CustodyCall::RosterDeviceId => {
            unlocked(&keeper)?;
            let root = keeper.wallet_root().unwrap_or_default();
            let host = Arc::clone(keeper.host());
            let device_id = tokio::task::spawn_blocking(move || host.roster_device_id(&root))
                .await
                .map_err(failed)??;
            Ok(CustodyAnswer::RosterDeviceId { device_id })
        },
        call @ (CustodyCall::UnassociatedKey | CustodyCall::UnassociatedSign { .. }) => {
            unassociated::answer(&keeper, &app, call).await
        },
        call @ (CustodyCall::DeviceCarrierKey { .. }
        | CustodyCall::DeviceAgreementKey { .. }
        | CustodyCall::DeviceAuthorKey { .. }
        | CustodyCall::DeviceAuthorSign { .. }
        | CustodyCall::Documents { .. }
        | CustodyCall::TakePersonaDocument { .. }
        | CustodyCall::PublishDeviceEntries { .. }) => device::answer(&keeper, &app, call).await,
        call @ (CustodyCall::MakeRefresh { .. } | CustodyCall::InstallRefresh { .. }) => {
            refresh::answer(&keeper, &app, call).await
        },
        CustodyCall::Pairing(step) => pairing::answer(&keeper, &app, step).await,
        CustodyCall::SharedKey { salt, act } => {
            unlocked(&keeper)?;
            shared_key::answer(&keeper, &app, None, salt, act).await
        },
        CustodyCall::WatchLock { seen } => {
            let mut lock = keeper.lock_state();
            loop {
                let now = *lock.borrow_and_update();
                if now != seen {
                    return Ok(CustodyAnswer::Lock(now));
                }
                if lock.changed().await.is_err() {
                    return Err(CustodyRefusal::Failed {
                        reason: "the resident is shutting down".into(),
                    });
                }
            }
        },
    }
}

type WithWords = fn(&Keeper, &ProfileId, &str) -> Result<[u8; 32], CustodyRefusal>;

async fn words(
    keeper: Arc<Keeper>,
    profile: ProfileId,
    display_name: String,
    act: WithWords,
) -> Result<CustodyAnswer, CustodyRefusal> {
    tokio::task::spawn_blocking(move || act(&keeper, &profile, &display_name))
        .await
        .map_err(failed)?
        .map(|persona_public_key| CustodyAnswer::PersonaSeated { persona_public_key })
}

fn call_name(call: &CustodyCall) -> &'static str {
    match call {
        CustodyCall::Payload(_) => "retained_payload",
        CustodyCall::VaultCommand { .. } => "vault_command",
        CustodyCall::UnlockNative => "unlock_native",
        CustodyCall::ChangePassphraseNative(_) => "change_passphrase_native",
        CustodyCall::LockVault => "lock_vault",
        CustodyCall::Status => "status",
        CustodyCall::Roster => "roster",
        CustodyCall::ChooseProfile { .. } => "choose_profile",
        CustodyCall::CreateProfile { .. } => "create_profile",
        CustodyCall::Release { .. } => "release",
        CustodyCall::Attest { .. } => "attest",
        CustodyCall::Sign { .. } => "sign",
        CustodyCall::IssueStationGrant { .. } => "issue_station_grant",
        CustodyCall::RevokeDevice { .. } => "revoke_device",
        CustodyCall::WatchLock { .. } => "watch_lock",
        CustodyCall::ReleaseEpochKeys { .. } => "release_epoch_keys",
        CustodyCall::AsProfile { .. } => "as_profile",
        CustodyCall::DeviceCarrierKey { .. } => "device_carrier_key",
        CustodyCall::DeviceAgreementKey { .. } => "device_agreement_key",
        CustodyCall::DeviceAuthorKey { .. } => "device_author_key",
        CustodyCall::DeviceAuthorSign { .. } => "device_author_sign",
        CustodyCall::Documents { .. } => "documents",
        CustodyCall::RosterDeviceId => "roster_device_id",
        CustodyCall::UnassociatedKey => "unassociated_key",
        CustodyCall::UnassociatedSign { .. } => "unassociated_sign",
        CustodyCall::PublishDeviceEntries { .. } => "publish_device_entries",
        CustodyCall::Pairing(step) => step.operation().name(),
        CustodyCall::TakePersonaDocument { .. } => "take_persona_document",
        CustodyCall::MakeRefresh { .. } => "make_refresh",
        CustodyCall::InstallRefresh { .. } => "install_refresh",
        CustodyCall::SharedKey { .. } => "shared_key",
        CustodyCall::CreatePersonaWithWords { .. } => "create_persona_with_words",
        CustodyCall::RestorePersonaFromWords { .. } => "restore_persona_from_words",
    }
}

const STATION_NAMESPACES: [&str; 2] = [
    "mere.signalman.tucket.station/v1/",
    "mere.signalman.sennet.station/v1/",
];

fn station_floor(authority: &AppAuthority, salt: &[u8]) -> bool {
    if !(personae::tucket::is_station_salt(salt) || personae::sennet::is_station_salt(salt)) {
        return true;
    }
    let custody = &authority.grant().custody;
    custody.secrets.iter().chain(&custody.acts).any(|used| {
        matches!(&used.name, SaltPattern::Prefix(prefix)
            if STATION_NAMESPACES.contains(&prefix.as_str()) && salt.starts_with(prefix.as_bytes()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ostiary::declaration::{AppDeclaration, AppGrant, CustodyUse, SaltUse};

    fn wallet_authority(prefix: &str) -> AppAuthority {
        let used = SaltUse::wallet(SaltPattern::Prefix(prefix.into()));
        let declaration = AppDeclaration {
            custody: CustodyUse {
                secrets: vec![used.clone()],
                ..CustodyUse::default()
            },
            ..AppDeclaration::default()
        };
        let mut grant = AppGrant::new(AppId::new("signalman"));
        grant.custody.secrets.push(used);
        AppAuthority::new(declaration, grant)
    }

    #[test]
    fn a_station_salt_needs_a_grant_naming_its_station_namespace() {
        for (salt, namespace) in [
            (
                personae::tucket::station_salt(&[4; 16], "ridge").unwrap(),
                STATION_NAMESPACES[0],
            ),
            (
                personae::sennet::station_salt(&[4; 16], "ridge").unwrap(),
                STATION_NAMESPACES[1],
            ),
        ] {
            assert!(station_floor(&wallet_authority(namespace), &salt));
            assert!(
                !station_floor(&wallet_authority("mere.signalman."), &salt),
                "a broader grant does not reach a station's keys"
            );
        }
        assert!(
            station_floor(&wallet_authority("other/"), b"other/salt"),
            "the floor speaks only to station salts"
        );
    }
}

mod operations;
pub(crate) mod generations;

use operations::*;

#[cfg(feature = "in-process-custody")]
pub use operations::epoch_keys;
