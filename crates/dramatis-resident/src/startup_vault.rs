use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "in-process-custody")]
use castellan::custody::bootstrap::{self, OpenedStorage, PASSPHRASE_VAULT_FILE, Unlock};
#[cfg(feature = "in-process-custody")]
use castellan::custody::{
    AUTO_UNLOCK_ROOT_FILE, IdentityStorage, OsPresence, SealedProfileStorage, UnlockMethod,
};
use zeroize::Zeroizing;

use crate::custody_host::ResidentCustody;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultChoice {
    AutoOs,
    Passphrase,
}

#[cfg(feature = "in-process-custody")]
pub fn choose(vault_dir: &Path, passphrase_given: bool) -> VaultChoice {
    let os_root = cfg!(windows);
    let os_vault = vault_dir.join(AUTO_UNLOCK_ROOT_FILE).exists();
    if !os_root || vault_dir.join(PASSPHRASE_VAULT_FILE).exists() || (passphrase_given && !os_vault)
    {
        VaultChoice::Passphrase
    } else {
        VaultChoice::AutoOs
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    Unlock { retry: Option<String> },
    Create { retry: Option<String> },
    Confirm,
}

impl Ask {
    pub fn message(&self) -> String {
        let (base, retry) = match self {
            Ask::Unlock { retry } => ("Enter the vault passphrase to start.", retry),
            Ask::Create { retry } => (
                "No identity vault yet. Choose a passphrase for a new one.",
                retry,
            ),
            Ask::Confirm => return "Type the new vault passphrase again.".into(),
        };
        match retry {
            Some(reason) => format!("{reason} {base}"),
            None => base.into(),
        }
    }
}

pub enum Answer {
    Passphrase(Zeroizing<String>),
    Cancelled,
    Unavailable(String),
}

pub trait Prompt {
    fn ask(&mut self, ask: &Ask) -> Result<Answer, String>;

    #[cfg(feature = "in-process-custody")]
    fn presence(&mut self) -> Option<OsPresence> {
        None
    }
}

pub struct NativeOrTerminal<U> {
    pub native: U,
}

impl<U: crate::identity_ui::NativeIdentityUi> Prompt for NativeOrTerminal<U> {
    #[cfg(feature = "in-process-custody")]
    fn presence(&mut self) -> Option<OsPresence> {
        self.native.verify_presence().ok().flatten()
    }

    fn ask(&mut self, ask: &Ask) -> Result<Answer, String> {
        let message = ask.message();
        match self.native.ask_vault_passphrase(&message) {
            Ok(Some(passphrase)) => return Ok(Answer::Passphrase(passphrase)),
            Ok(None) => return Ok(Answer::Cancelled),
            Err(_) => {},
        }
        match crate::enrollment::read_from_terminal(&format!("{message} ")) {
            Ok(passphrase) => Ok(Answer::Passphrase(passphrase)),
            Err(error) => Ok(Answer::Unavailable(format!(
                "no native passphrase box and no terminal to ask at ({error})"
            ))),
        }
    }
}

#[cfg(feature = "in-process-custody")]
pub struct Started {
    pub opened: OpenedStorage,
    pub choice: VaultChoice,
    passphrase: Option<Zeroizing<Vec<u8>>>,
}

#[cfg(feature = "in-process-custody")]
impl Started {
    pub fn into_parts(self) -> (OpenedStorage, VaultChoice) {
        drop(self.passphrase);
        (self.opened, self.choice)
    }
}

pub trait Waiting {
    fn emit(&mut self, event: &str, fields: serde_json::Value);
}

impl<F: FnMut(&str, serde_json::Value)> Waiting for F {
    fn emit(&mut self, event: &str, fields: serde_json::Value) {
        self(event, fields)
    }
}

pub fn backoff(misses: u32) -> Duration {
    Duration::from_secs((1u64 << misses.min(5)).min(30))
}

#[cfg(feature = "in-process-custody")]
pub fn open(
    vault_dir: &Path,
    choice: VaultChoice,
    prompt: &mut dyn Prompt,
    waiting: &mut dyn Waiting,
    sleep: &mut dyn FnMut(Duration),
) -> Result<Started, String> {
    if choice == VaultChoice::AutoOs && castellan::custody::lock_persisted(vault_dir) {
        return open_under_persisted_lock(vault_dir, prompt, waiting, sleep);
    }
    if choice == VaultChoice::AutoOs {
        let opened = bootstrap::open_storage(vault_dir, Unlock::AutoOs)
            .map_err(|error| error.to_string())?;
        return Ok(Started {
            opened,
            choice,
            passphrase: None,
        });
    }
    let exists = vault_dir.join(PASSPHRASE_VAULT_FILE).exists();
    waiting.emit(
        "waiting-for-unlock",
        serde_json::json!({ "creating": !exists }),
    );
    let mut misses = 0u32;
    let mut retry: Option<String> = None;
    loop {
        let ask = match exists {
            true => Ask::Unlock {
                retry: retry.take(),
            },
            false => Ask::Create {
                retry: retry.take(),
            },
        };
        let passphrase = match prompt.ask(&ask)? {
            Answer::Passphrase(passphrase) if passphrase.is_empty() => {
                Some((passphrase, "An empty passphrase is not accepted."))
            },
            Answer::Passphrase(passphrase) => Some((passphrase, "")),
            Answer::Cancelled => None,
            Answer::Unavailable(why) => return Err(why),
        };
        let Some((passphrase, refused)) = passphrase else {
            waiting.emit("unlock-cancelled", serde_json::json!({ "misses": misses }));
            sleep(backoff(misses));
            misses += 1;
            continue;
        };
        if !refused.is_empty() {
            retry = Some(refused.into());
            continue;
        }
        if !exists {
            let Answer::Passphrase(again) = prompt.ask(&Ask::Confirm)? else {
                waiting.emit("unlock-cancelled", serde_json::json!({ "misses": misses }));
                sleep(backoff(misses));
                misses += 1;
                continue;
            };
            if again.as_bytes() != passphrase.as_bytes() {
                retry = Some("The two passphrases did not match.".into());
                continue;
            }
        }
        let bytes = Zeroizing::new(passphrase.as_bytes().to_vec());
        match bootstrap::open_storage(vault_dir, Unlock::Passphrase(bytes.clone())) {
            Ok(opened) => {
                let event = if exists {
                    "unlocked-at-start"
                } else {
                    "vault-created"
                };
                waiting.emit(event, serde_json::json!({}));
                return Ok(Started {
                    opened,
                    choice,
                    passphrase: Some(bytes),
                });
            },
            Err(error) => {
                waiting.emit(
                    "unlock-refused",
                    serde_json::json!({ "reason": error.to_string() }),
                );
                retry = Some(format!("That did not open the vault ({error})."));
            },
        }
    }
}

#[cfg(feature = "in-process-custody")]
fn open_under_persisted_lock(
    vault_dir: &Path,
    prompt: &mut dyn Prompt,
    waiting: &mut dyn Waiting,
    sleep: &mut dyn FnMut(Duration),
) -> Result<Started, String> {
    waiting.emit(
        "waiting-for-unlock",
        serde_json::json!({ "persisted_lock": true }),
    );
    let storage = SealedProfileStorage::open_locked(vault_dir);
    let mut unlocked = match prompt.presence() {
        Some(verified) => storage.unlock(UnlockMethod::OsPresence(verified)).is_ok(),
        None => false,
    };
    let mut misses = 0u32;
    let mut retry: Option<String> = None;
    while !unlocked {
        let passphrase = match prompt.ask(&Ask::Unlock {
            retry: retry.take(),
        })? {
            Answer::Passphrase(passphrase) if passphrase.is_empty() => {
                retry = Some("An empty passphrase is not accepted.".into());
                continue;
            },
            Answer::Passphrase(passphrase) => passphrase,
            Answer::Cancelled => {
                waiting.emit("unlock-cancelled", serde_json::json!({ "misses": misses }));
                sleep(backoff(misses));
                misses += 1;
                continue;
            },
            Answer::Unavailable(why) => return Err(why),
        };
        match storage.unlock(UnlockMethod::Passphrase(passphrase.as_bytes())) {
            Ok(()) => unlocked = true,
            Err(error) => {
                waiting.emit(
                    "unlock-refused",
                    serde_json::json!({ "reason": error.to_string() }),
                );
                retry = Some(format!("That did not open the vault ({error})."));
            },
        }
    }
    castellan::custody::clear_persisted_lock(vault_dir).map_err(|error| error.to_string())?;
    waiting.emit(
        "unlocked-at-start",
        serde_json::json!({ "persisted_lock": true }),
    );
    Ok(Started {
        opened: OpenedStorage {
            storage: Box::new(storage),
            description: format!(
                "OS auto-unlock sealed records at {} (DPAPI-wrapped root), opened by a user act \
                 under the persisted lock",
                vault_dir.display()
            ),
        },
        choice: VaultChoice::AutoOs,
        passphrase: None,
    })
}

pub fn open_custody(
    vault_dir: &Path,
    profile: Option<&personae::ProfileId>,
    passphrase_given: bool,
    prompt: &mut dyn Prompt,
    waiting: &mut dyn Waiting,
    sleep: &mut dyn FnMut(Duration),
) -> Result<OpenedCustody, String> {
    open_custody_carrying(vault_dir, profile, &[], passphrase_given, prompt, waiting, sleep)
}

pub fn open_custody_carrying(
    vault_dir: &Path,
    profile: Option<&personae::ProfileId>,
    old_wallets: &[std::path::PathBuf],
    passphrase_given: bool,
    prompt: &mut dyn Prompt,
    waiting: &mut dyn Waiting,
    sleep: &mut dyn FnMut(Duration),
) -> Result<OpenedCustody, String> {
    if let Some(installed) = crate::custodian::InstalledCustodian::load()? {
        let host = crate::custody_host::remote::RemoteHost::connect_wanting(installed, profile.cloned())?;
        unlock_custodian(host.as_ref(), prompt, waiting, sleep)?;
        let held = host.current_profile_id();
        if let Some(wanted) = profile
            && !host.is_locked()
            && *wanted != held
        {
            return Err(format!(
                "the custodian holds profile {:?}, not {:?}; switch it with the profile intent",
                held.0, wanted.0
            ));
        }
        return Ok(OpenedCustody {
            host,
            protection: dramatis::view::VaultProtectionView::Passphrase,
            #[cfg(feature = "in-process-custody")]
            in_process: None,
        });
    }
    #[cfg(feature = "in-process-custody")]
    {
        let choice = choose(vault_dir, passphrase_given);
        let started = open(vault_dir, choice, prompt, waiting, sleep)?;
        let (opened, choice) = started.into_parts();
        let profile_id =
            crate::profile::resolve_selected_profile(&*opened.storage, vault_dir, profile)
                .map_err(|e| e.to_string())?;
        let (record, created) = bootstrap::load_or_create_profile(&*opened.storage, &profile_id)
            .map_err(|e| e.to_string())?;
        if created {
            tracing::warn!(profile = %profile_id.0, "selected profile was created");
        }
        let protection = match choice {
            VaultChoice::Passphrase => dramatis::view::VaultProtectionView::Passphrase,
            VaultChoice::AutoOs => dramatis::view::VaultProtectionView::OsProtected,
        };
        let host = in_process_host(vault_dir, opened.storage, record, protection, old_wallets);
        return Ok(OpenedCustody {
            host: host.clone(),
            protection,
            in_process: Some(host),
        });
    }
    #[cfg(not(feature = "in-process-custody"))]
    {
        let _ = (vault_dir, profile, old_wallets, passphrase_given);
        Err(format!(
            "no custodian is set up (expected {}); run `djinn-custodian setup`, which holds the vault",
            crate::custodian::installed_path().display()
        ))
    }
}

#[cfg(feature = "in-process-custody")]
pub fn in_process_host(
    vault_dir: &Path,
    storage: Box<dyn IdentityStorage>,
    record: castellan::custody::Profile,
    protection: dramatis::view::VaultProtectionView,
    old_wallets: &[std::path::PathBuf],
) -> Arc<castellan::authority::PersonaeHost<Box<dyn IdentityStorage>>> {
    let host = Arc::new(
        castellan::authority::PersonaeHost::new(
            castellan::custody::IdentityVault::with_profile(storage, record),
            Some(personae::wallet_dir(vault_dir)),
            protection,
        )
        .with_old_wallets(old_wallets.to_vec())
        .with_vault_dir(vault_dir.to_path_buf())
        .with_persisted_lock(vault_dir.to_path_buf()),
    );
    host.ensure_open_persona_record();
    host
}

pub struct OpenedCustody {
    pub host: Arc<dyn ResidentCustody>,
    pub protection: dramatis::view::VaultProtectionView,
    #[cfg(feature = "in-process-custody")]
    pub in_process: Option<Arc<castellan::authority::PersonaeHost<Box<dyn IdentityStorage>>>>,
}

pub fn unlock_custodian(
    host: &dyn ResidentCustody,
    prompt: &mut dyn Prompt,
    waiting: &mut dyn Waiting,
    sleep: &mut dyn FnMut(Duration),
) -> Result<(), String> {
    if !host.is_locked() {
        return Ok(());
    }
    waiting.emit(
        "waiting-for-unlock",
        serde_json::json!({ "custodian": true }),
    );
    let mut misses = 0u32;
    let mut retry: Option<String> = None;
    loop {
        let passphrase = match prompt.ask(&Ask::Unlock {
            retry: retry.take(),
        })? {
            Answer::Passphrase(passphrase) if passphrase.is_empty() => {
                retry = Some("An empty passphrase is not accepted.".into());
                continue;
            },
            Answer::Passphrase(passphrase) => passphrase,
            Answer::Cancelled => {
                waiting.emit("unlock-cancelled", serde_json::json!({ "misses": misses }));
                sleep(backoff(misses));
                misses += 1;
                continue;
            },
            Answer::Unavailable(why) => {
                waiting.emit("unlock-pending", serde_json::json!({ "reason": why }));
                return Ok(());
            },
        };
        let unlocked = host.unlock_with_passphrase(passphrase.as_bytes());
        drop(passphrase);
        match unlocked {
            Ok(()) => {
                waiting.emit(
                    "unlocked-at-start",
                    serde_json::json!({ "custodian": true }),
                );
                return Ok(());
            },
            Err(error) => {
                waiting.emit("unlock-refused", serde_json::json!({ "reason": error }));
                retry = Some(format!("The custodian did not unlock ({error})."));
            },
        }
    }
}

#[cfg(feature = "passphrase-fd")]
pub fn read_passphrase_fd(fd: u32) -> Result<Zeroizing<String>, String> {
    use std::io::BufRead;
    if fd != 0 {
        return Err(format!(
            "--passphrase-fd {fd}: only 0 (standard input) is read"
        ));
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|error| format!("--passphrase-fd 0: {error}"))?;
    let trimmed = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(trimmed);
    Ok(line)
}

pub struct Given {
    passphrase: Zeroizing<String>,
    tried: bool,
}

impl Given {
    pub fn new(passphrase: Zeroizing<String>) -> Self {
        Self {
            passphrase,
            tried: false,
        }
    }
}

impl Prompt for Given {
    fn ask(&mut self, ask: &Ask) -> Result<Answer, String> {
        if *ask != Ask::Confirm {
            if self.tried {
                return Err("the handed-over passphrase did not open the vault".into());
            }
            self.tried = true;
        }
        Ok(Answer::Passphrase(self.passphrase.clone()))
    }
}

#[cfg(all(test, feature = "in-process-custody"))]
mod tests;
