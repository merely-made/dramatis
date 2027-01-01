use castellan_client::custody_client::CustodyClient;
use dramatis::roster::Roster;
use dramatis::view::{ProfileMismatch, VaultLockView};
use ostiary::app_admission::{AppId, configured_app_endpoint};
use ostiary::declaration::{AppDeclaration, CustodyOperation, CustodyUse, NamePattern};
use personae::ProfileId;

#[derive(Clone, Debug)]
pub enum Request {
    Refresh,
    Select(ProfileId),
    Unlock,
    ChangePassphrase,
    Lock,
    CreateWithWords,
    RestoreFromWords,
}
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub lock: VaultLockView,
    pub roster: Roster,
    pub profile_mismatch: Option<ProfileMismatch>,
}
#[derive(Clone, Debug)]
pub struct Reply {
    pub snapshot: Option<Snapshot>,
    pub notice: String,
}
#[derive(Default)]
pub struct State {
    pub snapshot: Option<Snapshot>,
    pub busy: bool,
    pub notice: String,
    pub request: Option<Request>,
}
impl State {
    pub fn queue(&mut self, request: Request) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.request = Some(request);
    }
    pub fn adopt(&mut self, reply: Reply) {
        self.snapshot = reply.snapshot;
        self.notice = reply.notice;
        self.busy = false;
    }
    pub fn adopt_refresh(&mut self, mut reply: Reply) {
        if reply.snapshot.is_some() && reply.notice.is_empty() {
            reply.notice = self.notice.clone();
        }
        self.adopt(reply);
    }
    pub fn selected_profile(&self) -> Option<ProfileId> {
        self.snapshot
            .as_ref()?
            .roster
            .entries
            .iter()
            .find(|p| p.chosen)
            .map(|p| p.id.clone())
    }
}
pub fn declaration() -> AppDeclaration {
    use CustodyOperation as Op;
    AppDeclaration {
        routes: vec![NamePattern::exact(castellan_client::custody::CUSTODY_ROUTE)],
        custody: CustodyUse {
            operations: [
                Op::Status,
                Op::Roster,
                Op::ChooseProfile,
                Op::LockVault,
                Op::UnlockNative,
                Op::ChangePassphraseNative,
                Op::CreatePersonaWithWords,
                Op::RestorePersonaFromWords,
                Op::PairingOpen,
                Op::PairingAnswer,
                Op::PairingAccept,
                Op::PairingReveal,
                Op::PairingConfirm,
                Op::PairingInstall,
                Op::PairingCancel,
            ]
            .into(),
            ..CustodyUse::default()
        },
        ..AppDeclaration::default()
    }
}

fn new_profile() -> ProfileId {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    ProfileId(format!("persona-{:x}", since.unwrap_or_default().as_millis()))
}

pub async fn execute_at(endpoint: &str, request: Request) -> Reply {
    let mut client = match CustodyClient::open_declared_at(
        endpoint,
        AppId::new("dramatis"),
        declaration(),
    )
    .await
    {
        Ok(client) => client,
        Err(_) => {
            return Reply {
                snapshot: None,
                notice: "Djinn is unavailable. Identity is pending. Start Djinn, then reconnect."
                    .into(),
            };
        },
    };
    let mut said = None;
    let outcome = match request {
        Request::Refresh => Ok(()),
        Request::Select(profile) => client.choose_profile(profile).await,
        Request::Unlock => client.unlock_native().await,
        Request::ChangePassphrase => {
            use dramatis::authentication::PassphraseChangeReceiptV1 as R;
            let notice = match client.change_passphrase_native().await {
                Ok(R::Changed) => {
                    "Passphrase changed. Use the new passphrase next time you unlock.".to_string()
                },
                Ok(R::Cancelled) => {
                    "Passphrase change cancelled. Your passphrase is unchanged.".into()
                },
                Ok(R::Rejected { reason }) => {
                    use dramatis::authentication::PassphraseChangeFailureV1 as F;
                    match reason {
                        F::Locked => "Unlock the vault before changing its passphrase.",
                        F::Unsupported => "This vault does not support passphrase change.",
                        F::CurrentPassphraseRejected => {
                            "The current passphrase was not accepted. Nothing changed."
                        },
                        F::InvalidNewPassphrase => {
                            "The new passphrase cannot be empty. Nothing changed."
                        },
                        F::ConfirmationMismatch => {
                            "The new passphrases did not match. Nothing changed."
                        },
                        F::UiUnavailable => {
                            "Djinn could not open its native prompt. Nothing changed."
                        },
                        F::StorageFailure => {
                            "Djinn could not save the new passphrase. Nothing changed."
                        },
                    }
                    .to_string()
                },
                Err(e) => format!("Passphrase change was not confirmed: {e}."),
            };
            said = Some(notice);
            Ok(())
        },
        Request::CreateWithWords => {
            client.create_persona_with_words(new_profile(), "").await.map(|_| {
                said = Some("Persona made. Its 12 words bring it back; Djinn does not keep them.".into());
            })
        },
        Request::RestoreFromWords => {
            client.restore_persona_from_words(new_profile(), "").await.map(|_| {
                said = Some("Persona restored. Pair its other devices again.".into());
            })
        },
        Request::Lock => client.lock_vault().await,
    };
    let notice = said
        .unwrap_or_else(|| outcome.err().map(|e| e.to_string()).unwrap_or_default());
    let read = async {
        let status = client.status().await?;
        let roster = client.roster().await?;
        Ok::<_, castellan_client::custody_client::CustodyClientError>(Snapshot {
            lock: status.lock,
            roster,
            profile_mismatch: status.profile_mismatch,
        })
    }
    .await;
    match read {
        Ok(snapshot) => Reply {
            snapshot: Some(snapshot),
            notice,
        },
        Err(error) => Reply {
            snapshot: None,
            notice: if notice.is_empty() {
                format!("Identity is pending or unavailable: {error}")
            } else {
                format!("{notice} Identity is pending or unavailable: {error}")
            },
        },
    }
}
pub fn endpoint() -> String {
    configured_app_endpoint()
}
