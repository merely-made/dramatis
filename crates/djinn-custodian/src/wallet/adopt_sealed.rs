use std::path::{Path, PathBuf};
use std::{fs, io};

use castellan::custody::os_kek::os_kek_store;
use castellan::custody::wallet::{
    WALLET_PADLOCK_FILENAME, WalletUnlock, create_wallet_padlock_with_passphrase,
    is_sealed_wallet_record, migrate_legacy_wallet_secrets, raw_legacy_wallet_secrets,
    relock_wallet_after_manual_unlock, sealed_secret_matches_raw, wallet_padlock_path,
    with_wallet_unlocked,
};
use sporran::wallet_store::identity_auto_unlock_root_path;
use zeroize::Zeroizing;

use super::adopt::{Adopted, Kind, adopt_of, already, carry_of, files_of, held_of, kind, prune};

pub const PASSPHRASE_FLAG: &str = "--passphrase stdin";

enum Opener<'a> {
    Os,
    Passphrase(&'a str),
    None,
}

impl Opener<'_> {
    fn unlock(&self) -> Option<WalletUnlock<'_>> {
        match self {
            Self::Os => Some(WalletUnlock::Os),
            Self::Passphrase(phrase) => Some(WalletUnlock::Passphrase(phrase)),
            Self::None => None,
        }
    }
}

#[derive(PartialEq)]
enum Prior {
    Fresh,
    Restart,
    Finish,
}

fn described(error: io::Error) -> String {
    error.to_string()
}

fn relative(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root).unwrap_or(path).to_path_buf()
}

fn is_padlock(relative: &Path) -> bool {
    relative
        .file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with(WALLET_PADLOCK_FILENAME))
}

pub fn adopt_wallet(
    source: &Path,
    dest: &Path,
    passphrase: Option<&str>,
) -> Result<Adopted, String> {
    adopt_sealed(source, dest, passphrase, None)
}

pub(super) fn adopt_sealed(
    source: &Path,
    dest: &Path,
    passphrase: Option<&str>,
    only: Option<Kind>,
) -> Result<Adopted, String> {
    let raw: Vec<(PathBuf, Zeroizing<Vec<u8>>)> = raw_legacy_wallet_secrets(source)
        .map_err(described)?
        .into_iter()
        .map(|path| fs::read(&path).map(|bytes| (relative(source, &path), Zeroizing::new(bytes))))
        .collect::<io::Result<_>>()
        .map_err(described)?;
    let brought = files_of(source, only).map_err(described)?;
    if brought.is_empty() {
        return Err(format!(
            "no wallet or credential catalog under {}",
            source.display()
        ));
    }
    let has_dest_files = !held_of(dest, &brought).map_err(described)?.is_empty();
    if raw.is_empty() && !has_dest_files {
        return adopt_of(source, dest, only);
    }
    let opener = if os_kek_store(dest).is_some() {
        Opener::Os
    } else if let Some(phrase) = passphrase {
        Opener::Passphrase(phrase)
    } else {
        Opener::None
    };
    if !raw.is_empty() && matches!(opener, Opener::None) {
        return Err(format!(
            "{} holds raw legacy wallet secrets, and this custodian has no OS store to seal them \
             under; they are never kept raw (custody D5). Rerun with {PASSPHRASE_FLAG} to seal them \
             under a new passphrase padlock. Nothing was changed.",
            source.display()
        ));
    }
    if matches!(opener, Opener::Passphrase(_))
        && identity_auto_unlock_root_path(source).exists()
        && !wallet_padlock_path(source).exists()
    {
        return Err(
            "the wallet's legacy auto-unlock root opens only with the OS store it was made \
                    with, and this custodian has none. Nothing was changed."
                .into(),
        );
    }
    let prior = prior_state(source, dest, &opener, &brought)?;
    if prior == Prior::Restart {
        clear(dest, &brought)?;
    }
    if prior != Prior::Finish {
        carry_of(source, dest, only)?;
        if let Err(reason) = seal(dest, &opener, &raw) {
            clear(dest, &brought)?;
            return Err(format!(
                "the wallet was not adopted: {reason}; {} is untouched",
                source.display()
            ));
        }
    }
    let files = files_of(source, only).map_err(described)?;
    let left = retire(source, dest, &opener, &files, &raw)?;
    Ok(Adopted { files, left })
}

fn seal(
    dest: &Path,
    opener: &Opener<'_>,
    raw: &[(PathBuf, Zeroizing<Vec<u8>>)],
) -> Result<(), String> {
    if let Opener::Passphrase(phrase) = opener
        && !wallet_padlock_path(dest).exists()
    {
        create_wallet_padlock_with_passphrase(dest, phrase).map_err(described)?;
        relock_wallet_after_manual_unlock(dest);
    }
    let Some(unlock) = opener.unlock() else {
        return Ok(());
    };
    with_wallet_unlocked(dest, &unlock, || {
        migrate_legacy_wallet_secrets(dest)?;
        for (relative, bytes) in raw {
            if !sealed_secret_matches_raw(dest, &dest.join(relative), bytes)? {
                return Err(io::Error::other(format!(
                    "{} did not read back equal",
                    relative.display()
                )));
            }
        }
        Ok(())
    })
    .map_err(described)
}

fn prior_state(
    source: &Path,
    dest: &Path,
    opener: &Opener<'_>,
    brought: &[PathBuf],
) -> Result<Prior, String> {
    let held = held_of(dest, brought).map_err(described)?;
    if held.is_empty() {
        return Ok(Prior::Fresh);
    }
    let refused = || already(&held);
    let (mut sealed, mut retired) = (Vec::new(), false);
    for rel in &held {
        let staged = rel.extension().is_some_and(|e| e == "adopting");
        if staged || is_padlock(rel) {
            continue;
        }
        match fs::read(source.join(rel)) {
            Ok(bytes) if fs::read(dest.join(rel)).is_ok_and(|copy| copy == bytes) => {},
            Ok(bytes) if is_sealed_wallet_record(&dest.join(rel)) => {
                sealed.push((rel.clone(), Zeroizing::new(bytes)))
            },
            Ok(_) => return Err(refused()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => retired = true,
            Err(error) => return Err(error.to_string()),
        }
    }
    if retired && brought.iter().any(|rel| !dest.join(rel).exists()) {
        return Err(refused());
    }
    if !sealed.is_empty() {
        let unlock = opener.unlock().ok_or_else(refused)?;
        let matches = with_wallet_unlocked(dest, &unlock, || {
            sealed.iter().try_fold(true, |all, (rel, bytes)| {
                Ok(all && sealed_secret_matches_raw(dest, &dest.join(rel), bytes)?)
            })
        });
        if !matches.unwrap_or(false) {
            return Err(refused());
        }
    }
    Ok(if retired {
        Prior::Finish
    } else {
        Prior::Restart
    })
}

fn retire(
    source: &Path,
    dest: &Path,
    opener: &Opener<'_>,
    files: &[PathBuf],
    raw: &[(PathBuf, Zeroizing<Vec<u8>>)],
) -> Result<Vec<(PathBuf, String)>, String> {
    let verified = |rel: &Path, bytes: &[u8]| -> bool {
        if fs::read(dest.join(rel)).is_ok_and(|copy| copy == bytes) {
            return true;
        }
        let was_raw = raw.iter().any(|(r, b)| r == rel && b.as_slice() == bytes);
        let Some(unlock) = opener.unlock() else {
            return false;
        };
        was_raw
            && with_wallet_unlocked(dest, &unlock, || {
                sealed_secret_matches_raw(dest, &dest.join(rel), bytes)
            })
            .unwrap_or(false)
    };
    let mut left = Vec::new();
    for rel in files {
        let removed = match fs::read(source.join(rel)) {
            Ok(bytes) if verified(rel, &bytes) => {
                fs::remove_file(source.join(rel)).map_err(|e| e.to_string())
            },
            Ok(_) => Err("it changed after it was carried".to_string()),
            Err(error) => Err(error.to_string()),
        };
        if let Err(reason) = removed {
            left.push((rel.clone(), reason));
        }
    }
    prune(source, files);
    Ok(left)
}

fn clear(dest: &Path, brought: &[PathBuf]) -> Result<(), String> {
    let mut held = held_of(dest, brought).map_err(described)?;
    let wallet = brought.iter().any(|file| kind(file) == Kind::Wallet);
    if wallet && let Ok(personas) = fs::read_dir(dest.join(sporran::PERSONAS_DIR)) {
        for persona in personas.flatten() {
            for staged in fs::read_dir(persona.path()).into_iter().flatten().flatten() {
                if staged.path().extension().is_some_and(|e| e == "adopting") {
                    held.push(relative(dest, &staged.path()));
                }
            }
        }
    }
    for rel in &held {
        fs::remove_file(dest.join(rel)).map_err(described)?;
    }
    prune(dest, &held);
    Ok(())
}
