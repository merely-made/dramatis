use super::*;

impl<S: IdentityStorage + 'static> PersonaeHost<S> {
    pub fn new(
        vault: IdentityVault<S>,
        data_root: Option<PathBuf>,
        protection: VaultProtectionView,
    ) -> Self {
        let initial = match vault.is_locked() {
            true => VaultLockView::Locked,
            false => VaultLockView::Unlocked,
        };
        let vault = Arc::new(Mutex::new(vault));
        let lock = Arc::new(ResidentLock {
            vault: Arc::clone(&vault),
            holders: Mutex::new(Vec::new()),
            state: watch::channel(initial).0,
            kept: Mutex::new(None),
            persisted: Mutex::new(None),
            generation: AtomicU64::new(0),
        });
        Self {
            vault,
            data_root,
            protection,
            lock,
            retained: Mutex::new(Vec::new()),
            vault_dir: None,
            old_wallets: Vec::new(),
            carry: Mutex::new(None),
            device_label: Mutex::new(None),
        }
    }

    pub fn with_old_wallets(mut self, dirs: Vec<PathBuf>) -> Self {
        self.old_wallets = dirs;
        self
    }

    pub fn carry_status(&self) -> Option<crate::custody::wallet::CarryStatus> {
        self.carry.lock().ok()?.clone()
    }

    pub fn device_label(&self) -> Option<String> {
        self.device_label.lock().ok()?.clone()
    }

    pub fn name_device(&self, label: Option<String>) {
        let label = label.filter(|label| !label.trim().is_empty());
        *self.device_label.lock().unwrap_or_else(|e| e.into_inner()) = label;
    }

    pub fn with_vault_dir(mut self, dir: PathBuf) -> Self {
        self.vault_dir = Some(dir);
        self
    }

    pub fn with_persisted_lock(self, dir: PathBuf) -> Self {
        *self.lock.persisted.lock().unwrap() = Some(dir);
        self
    }

    pub fn lock_vault(&self) -> Result<(), IdentityIntentError> {
        Ok(self.lock.lock()?)
    }

    pub fn unlock_vault(&self, method: UnlockMethod<'_>) -> Result<(), IdentityIntentError> {
        Ok(self.lock.unlock(method)?)
    }

    pub fn change_passphrase(
        &self,
        old: &[u8],
        new: &[u8],
    ) -> Result<(), crate::custody::PassphraseChangeError> {
        self.vault.lock().unwrap().change_passphrase(old, new)
    }

    pub fn is_locked(&self) -> bool {
        self.vault.lock().unwrap().is_locked()
    }

    pub fn lock_state(&self) -> watch::Receiver<VaultLockView> {
        self.lock.state.subscribe()
    }

    pub fn register_lock_holder(&self, holder: Arc<dyn VaultLockHolder>) {
        self.lock.register(holder);
    }

    pub fn retained_keys(&self, salts: &[Vec<u8>]) -> Result<Arc<RetainedKeys>, IdentityError> {
        let vault = self.vault.lock().unwrap();
        let master = IdentityProvider::master_public_key(&*vault);
        let mut retained = self.retained.lock().unwrap();
        if let Some(kept) = retained
            .iter()
            .find(|kept| kept.master_public_key() == master && kept.holds(salts))
        {
            return Ok(Arc::clone(kept));
        }
        let captured = Arc::new(RetainedKeys::capture(&*vault, salts)?);
        retained.retain(|kept| kept.master_public_key() == master);
        retained.push(Arc::clone(&captured));
        Ok(captured)
    }

    pub(super) fn ensure_unlocked(&self) -> Result<(), IdentityIntentError> {
        match self.is_locked() {
            true => Err(IdentityIntentError::Locked),
            false => Ok(()),
        }
    }
}
