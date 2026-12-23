use castellan_client::custody::ResidentStatus;
use dramatis::view::VaultProtectionView;

use super::*;

impl RemoteHost {
    pub(super) fn reported(
        &self,
        wallet_root: Option<&Path>,
    ) -> Result<ResidentStatus, CustodyRefusal> {
        let status = self.read_status(Duration::from_secs(2))?;
        let custody_epoch = Some(resident::epoch(&status)?);
        let root = status.persona_public_key.and(status.master_public_key);
        let persona = status.persona_public_key.or(status.master_public_key);
        let (lock, persona_public_key, wallet_public_key) = if status.locked {
            (VaultLockView::Locked, None, None)
        } else {
            (VaultLockView::Unlocked, persona, status.wallet_public_key)
        };
        let (persona_public_key, wallet_public_key) = match self.wanted.mismatch() {
            Some(_) => (None, None),
            None => (persona_public_key, wallet_public_key),
        };
        Ok(ResidentStatus {
            lock,
            protection: VaultProtectionView::Passphrase,
            profile: status.profile.map(ProfileId),
            persona_public_key,
            root_public_key: persona_public_key.and(root),
            wallet_public_key,
            wallet_root: wallet_root.map(Path::to_owned),
            custody_epoch,
            wallet_carry: status.wallet_carry,
            profile_mismatch: self.wanted.mismatch(),
        })
    }
}
