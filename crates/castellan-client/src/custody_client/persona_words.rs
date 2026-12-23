use personae::ProfileId;

use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall};

fn expect_seated(answer: CustodyAnswer) -> Result<[u8; 32], CustodyClientError> {
    match answer {
        CustodyAnswer::PersonaSeated { persona_public_key } => Ok(persona_public_key),
        other => Err(mismatch("persona from words", &other)),
    }
}

fn create(profile: ProfileId, display_name: String) -> CustodyCall {
    CustodyCall::CreatePersonaWithWords { profile, display_name }
}

fn restore(profile: ProfileId, display_name: String) -> CustodyCall {
    CustodyCall::RestorePersonaFromWords { profile, display_name }
}

impl CustodyClient {
    pub async fn create_persona_with_words(
        &mut self,
        profile: ProfileId,
        display_name: impl Into<String>,
    ) -> Result<[u8; 32], CustodyClientError> {
        expect_seated(self.call(create(profile, display_name.into())).await?)
    }

    pub async fn restore_persona_from_words(
        &mut self,
        profile: ProfileId,
        display_name: impl Into<String>,
    ) -> Result<[u8; 32], CustodyClientError> {
        expect_seated(self.call(restore(profile, display_name.into())).await?)
    }
}

impl BlockingCustodyClient {
    pub fn create_persona_with_words(
        &mut self,
        profile: ProfileId,
        display_name: impl Into<String>,
    ) -> Result<[u8; 32], CustodyClientError> {
        expect_seated(self.call(create(profile, display_name.into()))?)
    }

    pub fn restore_persona_from_words(
        &mut self,
        profile: ProfileId,
        display_name: impl Into<String>,
    ) -> Result<[u8; 32], CustodyClientError> {
        expect_seated(self.call(restore(profile, display_name.into()))?)
    }
}
