use custody_wire::contract::{SharedKeyAct, SharedKeyEntry, SharedKeyOutcome, Source};
use personae::shared_key::is_shared_salt;
use personae::{Ed25519Keypair, IdentityProvider};

use super::{HostCustody, Refusal, identity, persona_id};
use crate::wallet::shared_keys;

impl HostCustody {
    fn listed_for_keys(&self, persona: personae::PersonaId) -> Result<(), Refusal> {
        let host = self.unlocked()?;
        let named = host.persona_public_key().to_bytes();
        if personae::PersonaId::for_master(&named) != persona {
            return Err(Refusal("persona-not-open"));
        }
        shared_keys::require_listed(self.wallet()?, &named, host.holds_master().map_err(identity)?)
    }

    fn checked_shared_provider(&self, provider: &dyn IdentityProvider) -> Result<(), Refusal> {
        let current = self.unlocked()?.persona_public_key();
        // A separately named profile can only be opened with its held master.
        if provider.persona_public_key() == current {
            self.listed_for_keys(personae::PersonaId::for_master(&current.to_bytes()))?;
        }
        Ok(())
    }

    /// A persona's shared keys come from the store its machines keep in step; every other
    /// key comes from the main key alone.
    pub(super) fn derived(
        &self,
        source: Source,
        provider: &dyn IdentityProvider,
        salt: &[u8],
    ) -> Result<Ed25519Keypair, Refusal> {
        match source == Source::Persona && is_shared_salt(salt) {
            true => {
                self.checked_shared_provider(provider)?;
                shared_keys::key(self.wallet()?, provider, salt)
            },
            false => provider.derive_keypair(salt).map_err(identity),
        }
    }

    pub fn shared_key(
        &self,
        profile: Option<&str>,
        salt: &[u8],
        act: &SharedKeyAct,
    ) -> Result<shared_keys::SharedReply, Refusal> {
        let provider = self.provider(Source::Persona, profile)?;
        self.checked_shared_provider(&*provider)?;
        shared_keys::act(self.wallet()?, &*provider, salt, act)
    }

    pub fn shared_keys(&self, persona: &str) -> Result<Vec<SharedKeyEntry>, Refusal> {
        let persona = persona_id(persona)?;
        self.listed_for_keys(persona)?;
        shared_keys::list(self.wallet()?, persona)
    }

    pub fn take_shared_key(&self, persona: &str, copy: &[u8]) -> Result<SharedKeyOutcome, Refusal> {
        let persona = persona_id(persona)?;
        self.listed_for_keys(persona)?;
        shared_keys::take(self.wallet()?, persona, copy)
    }
}
