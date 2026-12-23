use personae::recovery_phrase::RecoveryPhrase;

use super::*;
use crate::custody_host::PersonaKeys;

impl RemoteHost {
    pub(super) fn keys_of(&self, profile: Option<&ProfileId>) -> Result<PersonaKeys, CustodyRefusal> {
        let operation = Operation::PublicKey {
            source: Source::Persona,
            profile: profile.map(|p| p.0.clone()),
        };
        match self.call(operation, NONINTERACTIVE)? {
            Answer::PublicKey { key, persona } => Ok(PersonaKeys {
                root: key,
                persona: persona.unwrap_or(key),
            }),
            _ => Err(unexpected()),
        }
    }

    pub(super) fn seat(
        &self,
        profile: &ProfileId,
        display_name: &str,
        phrase: &RecoveryPhrase,
    ) -> Result<[u8; 32], CustodyRefusal> {
        let mut words = Zeroizing::new(String::with_capacity(12 * 9));
        for word in phrase.words() {
            words.push_str(word);
            words.push(' ');
        }
        let operation = Operation::SeatPersona {
            profile: profile.0.clone(),
            display_name: display_name.into(),
            words: Secret::copy_from(words.as_bytes()),
        };
        let expected = phrase.keypair().public_key().to_bytes();
        match self.call(operation, PROMPTED)? {
            Answer::PublicKey { key, .. } if key == expected => {},
            _ => return Err(unexpected()),
        }
        if self.wanted.get().is_some() {
            self.wanted.set(profile.clone());
        }
        let _ = self.refresh();
        self.reapply();
        Ok(expected)
    }
}
