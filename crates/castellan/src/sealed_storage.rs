use std::io;

use crate::custody::IdentityStorage;
use personae::PersonaId;
use sporran::WalletSealedBackend;

use crate::authority::PersonaeHost;

impl<S: IdentityStorage + 'static> PersonaeHost<S> {
    pub fn sealed_backend<B>(
        &self,
        persona: PersonaId,
        backend: B,
    ) -> io::Result<WalletSealedBackend<B>> {
        let sealer = self.payload_sealer(persona)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "persona wallet epoch unavailable for sealed storage",
            )
        })?;
        Ok(WalletSealedBackend::new(backend, sealer))
    }
}
