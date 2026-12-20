use super::*;

impl<S: IdentityStorage + 'static> PersonaeHost<S> {
    #[cfg(feature = "cxf")]
    pub(crate) fn with_cxf_vault<R>(
        &self,
        act: impl FnOnce(&mut IdentityVault<S>) -> R,
    ) -> Result<R, IdentityError> {
        let mut vault = self.vault.lock().unwrap();
        vault.current_profile()?;
        Ok(act(&mut vault))
    }

    pub fn payload_sealer(&self, persona: PersonaId) -> io::Result<Option<WalletEpochSealer>> {
        if self.is_locked() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the vault is locked",
            ));
        }
        let Some(data_root) = self.data_root.as_deref() else {
            return Ok(None);
        };
        epoch_sealer_for_persona(data_root, persona)
    }
}
