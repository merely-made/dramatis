use custody_wire::contract::{SharedKeyAct, SharedKeyEntry, SharedKeyOutcome, Source};
use personae::shared_key::is_shared_salt;
use personae::{Ed25519Keypair, IdentityProvider};

use super::{HostCustody, Refusal, identity, persona_id};
use crate::wallet::shared_keys;

impl HostCustody {
    /// A persona's shared keys come from the store its machines keep in step; every other
    /// key comes from the main key alone.
    pub(super) fn derived(
        &self,
        source: Source,
        provider: &dyn IdentityProvider,
        salt: &[u8],
    ) -> Result<Ed25519Keypair, Refusal> {
        match source == Source::Persona && is_shared_salt(salt) {
            true => shared_keys::key(self.wallet()?, provider, salt),
            false => provider.derive_keypair(salt).map_err(identity),
        }
    }

    pub fn shared_key(
        &self,
        profile: Option<&str>,
        salt: &[u8],
        act: &SharedKeyAct,
    ) -> Result<(Option<[u8; 32]>, Vec<[u8; 32]>), Refusal> {
        let provider = self.provider(Source::Persona, profile)?;
        shared_keys::act(self.wallet()?, &*provider, salt, act)
    }

    pub fn shared_keys(&self, persona: &str) -> Result<Vec<SharedKeyEntry>, Refusal> {
        self.unlocked()?;
        shared_keys::list(self.wallet()?, persona_id(persona)?)
    }

    pub fn take_shared_key(&self, persona: &str, copy: &[u8]) -> Result<SharedKeyOutcome, Refusal> {
        self.unlocked()?;
        shared_keys::take(self.wallet()?, persona_id(persona)?, copy)
    }
}
