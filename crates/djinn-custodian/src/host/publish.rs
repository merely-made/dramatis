use custody_wire::contract::DeviceEntry;
use personae::{IdentityProvider as _, PersonaId};

use super::{HostCustody, Refusal, identity, persona_id, storage};
use crate::wallet::documents::{self, Published, system_clock};
use crate::wallet::publish::{self, Documents, Master, Signer};

impl HostCustody {
    pub(super) fn with_signer<T>(&self, with: impl FnOnce(&Signer<'_>) -> T) -> Result<T, Refusal> {
        let host = self.unlocked()?;
        let public_key = host.master_public_key().to_bytes();
        if !host.holds_master().map_err(identity)? {
            return Ok(with(&Signer::Elsewhere(public_key)));
        }
        Ok(with(&Signer::Master(Master {
            public_key,
            persona: host.persona_public_key().to_bytes(),
            derived: &|salt| {
                let key = host.derive_keypair(salt).map_err(identity)?;
                Ok(key.public_key().to_bytes())
            },
            sign: &|hash| Ok(host.sign_with_master(hash).map_err(identity)?.1),
        })))
    }

    pub(super) fn publish_at_unlock(&self) {
        let outcome = self
            .with_signer(|signer| publish::at_unlock(&self.wallet, signer, &system_clock))
            .and_then(|outcome| outcome);
        match outcome {
            Ok((Published::Unchanged, Published::Unchanged)) | Err(Refusal("no-persona")) => {},
            Ok((persona, device)) => {
                eprintln!(
                    "djinn-custodian: documents at unlock: persona {persona:?}, device {device:?}"
                );
            },
            Err(refusal) => {
                eprintln!(
                    "djinn-custodian: documents not published at unlock: {}",
                    refusal.0
                );
            },
        }
    }

    pub(super) fn publish_after_revoke(&self) -> &'static str {
        let outcome = self
            .with_signer(|signer| publish::at_unlock(&self.wallet, signer, &system_clock))
            .and_then(|outcome| outcome);
        match outcome {
            Ok((Published::Signed, _)) => "signed",
            Ok((Published::ClockBehind, _)) => "clock-behind",
            Ok((Published::Unchanged, _)) => "unchanged",
            Err(refusal) => refusal.0,
        }
    }

    pub fn documents(&self, persona: Option<&str>) -> Result<Documents, Refusal> {
        let root = self.wallet()?;
        let known = self.host.as_ref().map(|host| host.persona_public_key().to_bytes());
        let persona = match (persona, known.or(self.known_master)) {
            (Some(named), _) => persona_id(named)?,
            (None, Some(master)) => PersonaId::for_master(&master),
            (None, None) => {
                let all = sporran::wallet_store::list_personas(root).map_err(storage)?;
                match all.as_slice() {
                    [only] => *only,
                    _ => return Err(Refusal("persona-unresolved")),
                }
            },
        };
        publish::read(root, persona, !self.is_locked())
    }

    pub fn take_persona_document(&self, text: &str) -> Result<(bool, Option<bool>), Refusal> {
        let root = self.wallet()?;
        let (master, stored) = documents::take_persona(root, text)?;
        let listed = match self.is_locked() {
            true => None,
            false => documents::lists_this_machine(root, &master)?,
        };
        Ok((stored, listed))
    }

    pub fn publish_device_entries(
        &self,
        persona: &str,
        device_label: Option<&str>,
        entries: &[DeviceEntry],
    ) -> Result<Documents, Refusal> {
        let persona = persona_id(persona)?;
        self.with_signer(|signer| {
            let root = &self.wallet;
            publish::entries(root, signer, persona, device_label, entries, &system_clock)
        })?
    }
}
