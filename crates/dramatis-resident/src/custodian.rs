use std::path::{Path, PathBuf};

use custody_wire::ServerExpectation;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledCustodian {
    pub endpoint: String,
    pub server: ServerExpectation,
    #[serde(skip)]
    pub wallet: Option<PathBuf>,
}

fn wallet_beside(installed: &Path) -> Option<PathBuf> {
    let config = std::fs::read(custody_wire::place::config_file(installed.parent()?)).ok()?;
    let config: serde_json::Value = serde_json::from_slice(&config).ok()?;
    let vault = config.get("vault")?.get("directory")?.as_str()?;
    Some(personae::wallet_dir(Path::new(vault)))
}

static FIXTURE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub fn installed_path() -> PathBuf {
    let Some(root) = custody_wire::place::root() else {
        return PathBuf::new();
    };
    if cfg!(target_os = "macos") {
        custody_wire::place::client_file(&root)
    } else {
        custody_wire::place::config_file(&root)
    }
}

impl InstalledCustodian {
    pub fn load() -> Result<Option<Self>, String> {
        if let Some(fixture) = FIXTURE.get() {
            return Self::from_path(fixture).map(Some);
        }
        if cfg!(feature = "passphrase-fd") {
            return Ok(None);
        }
        let path = installed_path();
        if !path.is_file() {
            return Ok(None);
        }
        #[cfg(target_os = "macos")]
        return Self::from_path(&path).map(Some);
        #[cfg(not(target_os = "macos"))]
        return Self::derive(&path).map(Some);
    }

    #[cfg(all(any(unix, windows), not(target_os = "macos")))]
    pub fn derive(config: &Path) -> Result<Self, String> {
        let root = config.parent().ok_or("the configuration has no directory")?;
        Ok(Self {
            endpoint: custody_wire::place::derived_endpoint(root)?,
            server: custody_wire::place::own_account()?,
            wallet: wallet_beside(config),
        })
    }

    #[cfg(feature = "passphrase-fd")]
    pub fn use_fixture(path: PathBuf) {
        let _ = FIXTURE.set(path);
    }

    pub fn from_path(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        if value.get("agent").is_some() {
            return Err(custody_wire::place::old_form(path, "it names an SSH agent endpoint"));
        }
        let installed: Self = serde_json::from_value(value).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { wallet: wallet_beside(path), ..installed })
    }
}

pub fn is_graphshell_delegation(salt: &[u8]) -> bool {
    let prefix = insigne::delegation::delegation_signing_prefix(GRAPHSHELL_AUDIENCE);
    salt.len() > prefix.len() && salt.starts_with(&prefix)
}

pub const GRAPHSHELL_AUDIENCE: &str = "mere.graphshell";
