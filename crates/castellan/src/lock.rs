use personae::{IdentityError, IdentityProvider};

pub trait VaultLockHolder: Send + Sync {
    fn name(&self) -> &str;

    fn key_profile(&self) -> Option<&personae::ProfileId> {
        None
    }

    fn lock(&self);

    fn unlock(&self, vault: &dyn IdentityProvider) -> Result<(), IdentityError>;
}
