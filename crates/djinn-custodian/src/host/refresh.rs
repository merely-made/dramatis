use personae::{IdentityProvider as _, PersonaId};

use super::{HostCustody, Refusal};
use crate::wallet::documents;
use crate::wallet::refresh::{self, Installed};

impl HostCustody {
    pub fn make_refresh(&self, device_id: &str) -> Result<Vec<u8>, Refusal> {
        let host = self.unlocked()?;
        let root = self.wallet()?;
        let device = uuid::Uuid::parse_str(device_id).map_err(|_| Refusal("operation-or-scope"))?;
        let persona = PersonaId::for_master(&host.persona_public_key().to_bytes());
        refresh::make(root, persona, device)
    }

    pub fn install_refresh(&self, message: &[u8]) -> Result<(Installed, Option<bool>), Refusal> {
        self.unlocked()?;
        let root = self.wallet()?;
        let installed = refresh::install(root, message)?;
        let listed = documents::lists_this_machine(root, &installed.master)?;
        Ok((installed, listed))
    }
}
