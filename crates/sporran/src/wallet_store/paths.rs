use std::path::{Path, PathBuf};
use std::{fs, io};

use personae::PersonaId;
use uuid::Uuid;

use crate::PERSONAS_DIR;

use super::{
    DEVICE_ROSTER_FILENAME, DeviceId, IDENTITY_AUTO_UNLOCK_ROOT_FILENAME, IDENTITY_DIR,
    IDENTITY_GRANTS_DIR, IDENTITY_SEED_FILENAME, IDENTITY_WALLET_FILENAME,
    LOCAL_DEVICE_IDENTITY_FILENAME, PERSONA_EPOCH_BRIDGE_FILENAME, PERSONA_WALLET_FILENAME,
    REMOTE_AUTH_WRAPPING_KEYS_FILENAME,
};

pub fn identity_dir(data_root: &Path) -> PathBuf {
    data_root.join(IDENTITY_DIR)
}

pub fn identity_wallet_path(data_root: &Path) -> PathBuf {
    identity_dir(data_root).join(IDENTITY_WALLET_FILENAME)
}

pub fn device_roster_path(data_root: &Path) -> PathBuf {
    identity_dir(data_root).join(DEVICE_ROSTER_FILENAME)
}

pub fn identity_grants_dir(data_root: &Path) -> PathBuf {
    identity_dir(data_root).join(IDENTITY_GRANTS_DIR)
}

pub fn identity_seed_path(data_root: &Path) -> PathBuf {
    identity_dir(data_root).join(IDENTITY_SEED_FILENAME)
}

pub fn local_device_identity_path(data_root: &Path) -> PathBuf {
    identity_dir(data_root).join(LOCAL_DEVICE_IDENTITY_FILENAME)
}

pub fn remote_auth_wrapping_keys_path(data_root: &Path) -> PathBuf {
    identity_dir(data_root).join(REMOTE_AUTH_WRAPPING_KEYS_FILENAME)
}

pub fn identity_auto_unlock_root_path(data_root: &Path) -> PathBuf {
    identity_dir(data_root).join(IDENTITY_AUTO_UNLOCK_ROOT_FILENAME)
}

pub fn device_grant_path(data_root: &Path, device_id: DeviceId) -> PathBuf {
    identity_grants_dir(data_root).join(format!("{}.cbor", device_id.as_uuid()))
}

pub fn persona_wallet_path(data_root: &Path, persona: PersonaId) -> PathBuf {
    data_root
        .join(PERSONAS_DIR)
        .join(persona.as_uuid().to_string())
        .join(PERSONA_WALLET_FILENAME)
}

pub fn list_personas(data_root: &Path) -> io::Result<Vec<PersonaId>> {
    let dir = data_root.join(PERSONAS_DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut personas = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Ok(uuid) = entry.file_name().to_string_lossy().parse::<Uuid>() else {
            continue;
        };
        let persona = PersonaId::from_uuid(uuid);
        if persona_wallet_path(data_root, persona).is_file() {
            personas.push(persona);
        }
    }
    personas.sort_by_key(|persona| *persona.as_uuid());
    Ok(personas)
}

#[derive(Debug)]
pub enum PersonaResolutionError {
    List { root: PathBuf, error: io::Error },
    Missing { root: PathBuf },
    Several {
        root: PathBuf,
        personas: Vec<PersonaId>,
    },
}

impl std::fmt::Display for PersonaResolutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::List { root, error } => {
                write!(
                    f,
                    "could not list personas under {}: {error}",
                    root.display()
                )
            },
            Self::Missing { root } => write!(
                f,
                "no persona wallet exists under {} yet; pair this device first, or name a persona",
                root.display()
            ),
            Self::Several { root, personas } => write!(
                f,
                "several personas live under {}; name one of: {}",
                root.display(),
                personas
                    .iter()
                    .map(|persona| persona.as_uuid().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

impl std::error::Error for PersonaResolutionError {}

pub fn resolve_persona(
    data_root: &Path,
    explicit: Option<PersonaId>,
) -> Result<PersonaId, PersonaResolutionError> {
    if let Some(persona) = explicit {
        return Ok(persona);
    }
    let personas = list_personas(data_root).map_err(|error| PersonaResolutionError::List {
        root: data_root.to_path_buf(),
        error,
    })?;
    match personas.as_slice() {
        [only] => Ok(*only),
        [] => Err(PersonaResolutionError::Missing {
            root: data_root.to_path_buf(),
        }),
        _ => Err(PersonaResolutionError::Several {
            root: data_root.to_path_buf(),
            personas,
        }),
    }
}

pub fn persona_epoch_bridge_path(data_root: &Path, persona: PersonaId) -> PathBuf {
    data_root
        .join(PERSONAS_DIR)
        .join(persona.as_uuid().to_string())
        .join(PERSONA_EPOCH_BRIDGE_FILENAME)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::super::*;
    use super::*;

    #[test]
    fn listing_personas_counts_wallets_not_directories() {
        let root = temp_data_root("list-personas");
        assert_eq!(list_personas(&root).unwrap(), Vec::new(), "no dir yet");

        let shell = PersonaId::from_uuid(Uuid::from_u128(0xEE));
        fs::create_dir_all(
            root.join(PERSONAS_DIR)
                .join(shell.as_uuid().to_string())
                .join("engine-profiles"),
        )
        .unwrap();
        fs::create_dir_all(root.join(PERSONAS_DIR).join("not-a-uuid")).unwrap();

        let (real, later) = (manifest_for(0x22), manifest_for(0x11));
        for manifest in [&real, &later] {
            save_persona_wallet(&root, manifest).unwrap();
        }
        let mut sorted = vec![real.persona_id, later.persona_id];
        sorted.sort();

        assert_eq!(
            list_personas(&root).unwrap(),
            sorted,
            "wallets only, sorted by UUID so the answer is stable"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolving_a_persona_takes_the_sole_wallet_or_says_what_exists() {
        let root = temp_data_root("resolve-persona");
        assert!(matches!(
            resolve_persona(&root, None),
            Err(PersonaResolutionError::Missing { .. })
        ));

        let first = manifest_for(0x31);
        save_persona_wallet(&root, &first).unwrap();
        let first = first.persona_id;
        assert_eq!(resolve_persona(&root, None).unwrap(), first);

        let second = manifest_for(0x32);
        save_persona_wallet(&root, &second).unwrap();
        let second = second.persona_id;
        match resolve_persona(&root, None) {
            Err(PersonaResolutionError::Several { personas, .. }) => {
                let mut both = vec![first, second];
                both.sort();
                assert_eq!(personas, both);
            },
            other => panic!("several wallets must be refused with both named: {other:?}"),
        }
        assert_eq!(
            resolve_persona(&root, Some(second)).unwrap(),
            second,
            "an explicit persona wins"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn identity_paths_compose_under_identity_root() {
        let root = Path::new("/data");
        assert_eq!(identity_dir(root), Path::new("/data").join("identity"));
        assert_eq!(
            identity_wallet_path(root),
            Path::new("/data").join("identity").join("wallet.json")
        );
        assert_eq!(
            identity_seed_path(root),
            Path::new("/data").join("identity").join("master.seed")
        );
        assert_eq!(
            local_device_identity_path(root),
            Path::new("/data")
                .join("identity")
                .join("local-device.json")
        );
        assert_eq!(
            device_roster_path(root),
            Path::new("/data")
                .join("identity")
                .join("device-roster.json")
        );
        assert_eq!(
            device_grant_path(root, fixture_device()),
            Path::new("/data")
                .join("identity")
                .join("grants")
                .join(format!("{}.cbor", fixture_device().as_uuid()))
        );
    }

    #[test]
    fn persona_wallet_path_composes_under_persona_root() {
        let path = persona_wallet_path(Path::new("/data"), fixture_persona());
        let expected = Path::new("/data")
            .join("personas")
            .join(fixture_persona().as_uuid().to_string())
            .join("wallet.json");
        assert_eq!(path, expected);
    }
}
