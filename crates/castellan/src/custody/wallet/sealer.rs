use std::io;
use std::path::Path;

use personae::PersonaId;
use sporran::WalletEpochSealer;

use super::load_persona_epoch_bridge;

pub fn epoch_sealer_for_persona(
    data_root: &Path,
    persona: PersonaId,
) -> io::Result<Option<WalletEpochSealer>> {
    sealer_at_epoch(data_root, persona, None)
}

pub fn unseal_persona_payload(
    data_root: &Path,
    persona: PersonaId,
    hash: &eidetic::Hash,
    scope: &[u8],
    marker: &eidetic::SealedBlobRef,
    bytes: &[u8],
) -> io::Result<Option<Vec<u8>>> {
    use eidetic::PayloadSealer;
    let epoch = sporran::KeyEpochId(uuid::Uuid::from_bytes(marker.epoch.0));
    sealer_at_epoch(data_root, persona, Some(epoch))?
        .map(|sealer| {
            sealer
                .with_scope(scope.to_vec())
                .unseal(hash, marker, bytes)
                .map_err(io::Error::other)
        })
        .transpose()
}

fn sealer_at_epoch(
    data_root: &Path,
    persona: PersonaId,
    requested: Option<sporran::KeyEpochId>,
) -> io::Result<Option<WalletEpochSealer>> {
    let Some(wallet) = sporran::wallet_store::load_persona_wallet(data_root, persona)? else {
        return Ok(None);
    };
    let Some(mut bridge) = load_persona_epoch_bridge(data_root, persona)? else {
        return Ok(None);
    };
    if wallet.persona_id != persona || bridge.persona_id != persona {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wallet epoch namespace differs",
        ));
    }
    let target = requested.unwrap_or(wallet.private_epoch_head);
    let Some(epoch) = bridge.epochs.iter().find(|epoch| epoch.epoch_id == target) else {
        return Ok(None);
    };
    let mut sealer = WalletEpochSealer::from_epoch(persona, epoch.epoch_id, &epoch.epoch_secret);
    let mut ids = std::collections::HashSet::new();
    for previous in &mut bridge.epochs {
        if !ids.insert(previous.epoch_id.0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate wallet epoch",
            ));
        }
        if previous.epoch_id != target {
            sealer = sealer.with_epoch(previous.epoch_id, &previous.epoch_secret);
        }
        use zeroize::Zeroize;
        previous.epoch_secret.zeroize();
    }
    Ok(Some(sealer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use eidetic::{Hash, PayloadSealer};

    #[test]
    fn for_persona_is_none_without_a_staged_epoch() {
        let dir = std::env::temp_dir().join("mere-codicil-seal-none-probe");
        let _ = std::fs::remove_dir_all(&dir);
        let sealer = epoch_sealer_for_persona(&dir, PersonaId::new()).unwrap();
        assert!(sealer.is_none());
    }

    #[test]
    fn for_persona_builds_a_working_sealer_from_a_staged_epoch() {
        use crate::custody::wallet::{
            ensure_wallet_state, load_persona_wallet, stage_persona_private_epoch,
        };

        let dir = std::env::temp_dir().join(format!(
            "mere-codicil-seal-forpersona-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        crate::custody::os_kek::install_memory_os_kek(&dir);
        let master = personae::InMemoryProvider::random();
        let root = super::super::PersonaChainRoot(personae::IdentityProvider::master_public_key(&master).to_bytes());
        let persona = root.persona_id();
        ensure_wallet_state(&dir, root, "Test PC").unwrap();
        let head = load_persona_wallet(&dir, persona)
            .unwrap()
            .unwrap()
            .private_epoch_head;
        stage_persona_private_epoch(&dir, persona, head, b"staged-epoch-secret").unwrap();

        let sealer = epoch_sealer_for_persona(&dir, persona)
            .unwrap()
            .expect("a staged epoch yields a sealer");
        let cleartext = b"round-trip via for_persona";
        let hash = Hash::of(cleartext);
        let (sealed, marker) = sealer.seal(&hash, cleartext).unwrap();
        assert_ne!(sealed.as_slice(), cleartext);
        assert_eq!(sealer.unseal(&hash, &marker, &sealed).unwrap(), cleartext);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
