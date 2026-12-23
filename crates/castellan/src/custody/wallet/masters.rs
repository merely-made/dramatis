use std::io;

use personae::delegation::DelegationError;
use personae::{IdentityProvider, InMemoryProvider, PersonaId};

pub trait PersonaMasters {
    fn persona_master(&self, persona: PersonaId) -> io::Result<InMemoryProvider>;
}

impl PersonaMasters for InMemoryProvider {
    fn persona_master(&self, persona: PersonaId) -> io::Result<InMemoryProvider> {
        let named = self.persona_public_key();
        match PersonaId::for_master(&named.to_bytes()) == persona {
            true => Ok(InMemoryProvider::from_seed(self.master_keypair().to_seed()).under(named)),
            false => Err(no_master(persona)),
        }
    }
}

impl<T: PersonaMasters> PersonaMasters for [T] {
    fn persona_master(&self, persona: PersonaId) -> io::Result<InMemoryProvider> {
        self.iter()
            .find_map(|masters| masters.persona_master(persona).ok())
            .ok_or_else(|| no_master(persona))
    }
}

pub struct NoPersonaMasters;

impl PersonaMasters for NoPersonaMasters {
    fn persona_master(&self, persona: PersonaId) -> io::Result<InMemoryProvider> {
        Err(no_master(persona))
    }
}

pub fn no_master(persona: PersonaId) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("no vault profile here is persona {}", persona.as_uuid()),
    )
}

pub(super) fn signing_with<M: PersonaMasters + ?Sized, R>(
    masters: &M,
    act: impl FnOnce(&mut dyn FnMut(PersonaId) -> Result<InMemoryProvider, DelegationError>) -> Result<R, DelegationError>,
) -> io::Result<R> {
    let mut refused = None;
    let mut lookup = |persona| {
        masters.persona_master(persona).map_err(|error| {
            refused = Some(error);
            DelegationError::Identity
        })
    };
    let result = act(&mut lookup);
    result.map_err(|error| refused.unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidData, error)))
}
