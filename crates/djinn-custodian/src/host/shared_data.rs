use notochord::permits::Access;
use personae::{IdentityProvider as _, PersonaId};

use super::{HostCustody, Refusal, identity, persona_id};
use crate::wallet::shared_data;

impl HostCustody {
    /// Only the machine that holds the main key has a first permission to give.
    pub fn shared_data_permit(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
        access: Access,
    ) -> Result<Vec<u8>, Refusal> {
        let host = self.unlocked()?;
        let persona = persona_id(persona)?;
        if persona != PersonaId::for_master(&host.persona_public_key().to_bytes()) {
            return Err(Refusal("persona-not-open"));
        }
        if !host.holds_master().map_err(identity)? {
            return Err(Refusal("no-master"));
        }
        shared_data::first_permit(self.wallet()?, persona, device_label, label, access, |salt| {
            host.derive_keypair(salt).map_err(identity)
        })
    }
}

/// The shared-data key signs first permissions and nothing else.
pub(super) fn not_reserved(salt: &[u8]) -> Result<(), Refusal> {
    match shared_data::reserved(salt) {
        true => Err(Refusal("shared-data-key-only-permits")),
        false => Ok(()),
    }
}
