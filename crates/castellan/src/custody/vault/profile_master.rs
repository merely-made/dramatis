use personae::{Ed25519Keypair, Ed25519PublicKey, IdentityError, InMemoryProvider};

pub enum ProfileMaster {
    Held(Ed25519Keypair),
    Under {
        root: Ed25519Keypair,
        persona: Ed25519PublicKey,
    },
    Elsewhere(Ed25519PublicKey),
}

impl ProfileMaster {
    pub fn public_key(&self) -> Ed25519PublicKey {
        match self {
            Self::Held(master) | Self::Under { root: master, .. } => master.public_key(),
            Self::Elsewhere(public) => *public,
        }
    }

    pub fn persona_key(&self) -> Ed25519PublicKey {
        match self {
            Self::Under { persona, .. } => *persona,
            Self::Held(_) | Self::Elsewhere(_) => self.public_key(),
        }
    }

    pub const fn is_held(&self) -> bool {
        !matches!(self, Self::Elsewhere(_))
    }

    pub fn held(&self) -> Result<&Ed25519Keypair, IdentityError> {
        match self {
            Self::Held(master) | Self::Under { root: master, .. } => Ok(master),
            Self::Elsewhere(_) => Err(IdentityError::NoMaster),
        }
    }

    pub fn provider(&self) -> Result<InMemoryProvider, IdentityError> {
        Ok(InMemoryProvider::from_seed(self.held()?.to_seed()).under(self.persona_key()))
    }

    pub(crate) fn to_stored(&self) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        match self {
            Self::Held(master) => (Some(master.to_seed()), None),
            Self::Under { root, persona } => (Some(root.to_seed()), Some(persona.to_bytes())),
            Self::Elsewhere(public) => (None, Some(public.to_bytes())),
        }
    }

    pub(crate) fn from_stored(
        seed: Option<[u8; 32]>,
        persona_master: Option<[u8; 32]>,
    ) -> Result<Self, IdentityError> {
        match (seed, persona_master) {
            (Some(seed), None) => Ok(Self::Held(Ed25519Keypair::from_seed(seed))),
            (Some(seed), Some(persona)) => Ok(Self::Under {
                root: Ed25519Keypair::from_seed(seed),
                persona: Ed25519PublicKey::from_bytes(&persona)?,
            }),
            (None, Some(public)) => Ed25519PublicKey::from_bytes(&public)
                .map(Self::Elsewhere)
                .map_err(|_| IdentityError::InvalidPublicKey),
            (None, None) => Err(IdentityError::Backend(
                "a stored profile names neither a master seed nor a persona's master".into(),
            )),
        }
    }
}

impl From<Ed25519Keypair> for ProfileMaster {
    fn from(master: Ed25519Keypair) -> Self {
        Self::Held(master)
    }
}
