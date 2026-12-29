//! Device-local decisions for one profile. Never put this record in a synced
//! graph. Knowing a program's name, or even its path, doesn't prove a launch.
//! The resident must additionally verify the connected process at admission.
use muniment::atomic_file::{Replacement, replace_bytes_if_unchanged};
use ostiary::{app_admission::AppId, declaration::AppGrant};
use personae::vault::ProfileId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Duration {
    #[default]
    UntilRemoved,
    EachLogin,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    revision: Uuid,
    pub grant: AppGrant,
    pub duration: Duration,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    profile: ProfileId,
    machine: Uuid,
    approved: Vec<Approval>,
    refused: Vec<AppId>,
}

/// Kept only by the logged-in resident. Neither a launch nor a new connection
/// starts another login. An answer cannot outlive a change in the approval.
#[derive(Default)]
pub struct Login {
    answers: BTreeMap<AppId, (Uuid, bool)>,
}

impl Login {
    pub fn answer(&mut self, approval: &Approval, yes: bool) {
        self.answers
            .insert(approval.grant.app.clone(), (approval.revision, yes));
    }

    pub fn allows(&self, approval: &Approval) -> Option<bool> {
        match approval.duration {
            Duration::UntilRemoved => Some(true),
            Duration::EachLogin => self
                .answers
                .get(&approval.grant.app)
                .filter(|(id, _)| *id == approval.revision)
                .map(|(_, answer)| *answer),
        }
    }
}

/// A proposal is made from one exact read. Comparing that read at commit
/// prevents a slow answer from reinstating access withdrawn in another pane.
pub struct Approvals {
    path: PathBuf,
    baseline: Option<Vec<u8>>,
    record: Record,
}

impl Approvals {
    pub fn read(root: &Path, profile: &ProfileId, machine: Uuid) -> Result<Self, String> {
        if profile.0.is_empty() || machine.is_nil() {
            return Err("app approvals need the local machine and profile".into());
        }
        let owner = blake3::hash(profile.0.as_bytes());
        let path = root
            .join("device")
            .join("approvals")
            .join(machine.to_string())
            .join(format!("{owner}.json"));
        let baseline = match std::fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.to_string()),
        };
        let record = match &baseline {
            Some(bytes) => serde_json::from_slice::<Record>(bytes).map_err(|e| e.to_string())?,
            None => Record {
                version: 1,
                profile: profile.clone(),
                machine,
                approved: Vec::new(),
                refused: Vec::new(),
            },
        };
        if record.version != 1 || record.profile != *profile || record.machine != machine {
            return Err("wrong profile, machine or version in app approvals".into());
        }
        let mut seen = BTreeSet::new();
        for entry in &record.approved {
            validate(&entry.grant)?;
            if entry.revision.is_nil() || !seen.insert(&entry.grant.app) {
                return Err("invalid or duplicate approval".into());
            }
        }
        for app in &record.refused {
            if !seen.insert(app) {
                return Err("contradictory app approvals".into());
            }
        }
        Ok(Self {
            path,
            baseline,
            record,
        })
    }

    /// D49. The empty record matters: once initialized, an old Djinn
    /// settings file can never bring a removed approval back. A remembered
    /// refusal wins over a stale grant, even when it has a path.
    pub fn migrate(
        root: &Path,
        profile: &ProfileId,
        machine: Uuid,
        grants: &[AppGrant],
        refused: &[AppId],
    ) -> Result<Self, String> {
        let mut local = Self::read(root, profile, machine)?;
        if local.initialized() {
            return Ok(local);
        }
        let mut seen = BTreeSet::new();
        for grant in grants {
            grant.validate().map_err(|e| e.to_string())?;
            if !seen.insert(&grant.app) {
                return Err("duplicate legacy app approval".into());
            }
            if validate(grant).is_ok() {
                local.approve(grant.clone(), Duration::UntilRemoved)?;
            }
        }
        for app in refused {
            local.refuse(app.clone());
        }
        local.save()?;
        Self::read(root, profile, machine)
    }

    pub fn initialized(&self) -> bool {
        self.baseline.is_some()
    }

    pub fn approved(&self) -> &[Approval] {
        &self.record.approved
    }

    pub fn get(&self, app: &AppId) -> Option<&Approval> {
        self.approved().iter().find(|held| held.grant.app == *app)
    }

    pub fn refused(&self, app: &AppId) -> bool {
        self.record.refused.contains(app)
    }

    pub fn active<'a>(&'a self, login: &'a Login) -> impl Iterator<Item = &'a AppGrant> {
        self.approved()
            .iter()
            .filter(|entry| login.allows(entry) == Some(true))
            .map(|entry| &entry.grant)
    }

    pub fn remove(&mut self, app: &AppId) {
        self.record.approved.retain(|held| held.grant.app != *app);
        self.record.refused.retain(|denied| denied != app);
    }

    pub fn refuse(&mut self, app: AppId) {
        self.remove(&app);
        self.record.refused.push(app);
    }

    pub fn approve(&mut self, grant: AppGrant, duration: Duration) -> Result<(), String> {
        validate(&grant)?;
        self.remove(&grant.app);
        self.record.approved.push(Approval {
            revision: Uuid::new_v4(),
            grant,
            duration,
        });
        Ok(())
    }

    pub fn set_duration(&mut self, app: &AppId, duration: Duration) -> Result<(), String> {
        let held = self
            .record
            .approved
            .iter_mut()
            .find(|held| held.grant.app == *app)
            .ok_or("the app is not approved")?;
        if held.duration != duration {
            held.revision = Uuid::new_v4();
            held.duration = duration;
        }
        Ok(())
    }

    pub fn save(self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.record).map_err(|e| e.to_string())?;
        match replace_bytes_if_unchanged(&self.path, self.baseline.as_deref(), &bytes)
            .map_err(|e| e.to_string())?
        {
            Replacement::Installed => Ok(()),
            Replacement::Conflict => Err("app approvals changed while you were deciding".into()),
        }
    }
}

/// Only a launch specification for this OS can be remembered. A name-only
/// legacy grant, relative executable or malformed path never authorizes data.
pub fn validate(grant: &AppGrant) -> Result<(), String> {
    grant.validate().map_err(|e| e.to_string())?;
    if AppId::new(grant.app.as_str()) != grant.app {
        return Err("invalid application name".into());
    }
    let identity = grant.identity.as_ref().ok_or("missing launch identity")?;
    let executable = if cfg!(windows) {
        identity.windows.as_ref().map(|pin| &pin.image)
    } else if cfg!(target_os = "linux") {
        identity.linux.as_ref().map(|pin| &pin.executable)
    } else {
        None
    };
    if !executable.is_some_and(|path| Path::new(path).is_absolute() && !path.contains('\0')) {
        return Err("approval needs the program's full local path".into());
    }
    Ok(())
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests;
