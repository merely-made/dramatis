//! The profile a resident was started wanting. A start that found the
//! custodian locked cannot compare it then, so the comparison is made on
//! each unlock: a mismatch keeps identity pending (the holders stay locked)
//! and shows in the vault view until the profile intent switches it.

use std::sync::Mutex;

use dramatis::view::ProfileMismatch;
use personae::ProfileId;

pub(super) struct Wanted {
    profile: Mutex<Option<ProfileId>>,
    mismatch: Mutex<Option<ProfileMismatch>>,
}

impl Wanted {
    pub(super) fn new(profile: Option<ProfileId>) -> Self {
        Self { profile: Mutex::new(profile), mismatch: Mutex::new(None) }
    }

    /// The owner's own switch moved the profile this resident wants.
    pub(super) fn set(&self, profile: ProfileId) {
        *self.profile.lock().unwrap_or_else(|e| e.into_inner()) = Some(profile);
    }

    pub(super) fn get(&self) -> Option<ProfileId> {
        self.profile.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The mismatch between the wanted profile and `held`, read now.
    pub(super) fn against(&self, held: &ProfileId) -> Option<ProfileMismatch> {
        self.get().filter(|wanted| wanted != held).map(|wanted| ProfileMismatch {
            held: held.0.clone(),
            wanted: wanted.0,
        })
    }

    /// Compare the held profile; true when the holders may be unlocked.
    pub(super) fn admits(&self, held: &ProfileId) -> bool {
        let found = self.against(held);
        let admitted = found.is_none();
        *self.mismatch.lock().unwrap_or_else(|e| e.into_inner()) = found;
        admitted
    }

    /// Forget a mismatch (the custodian locked: nothing is held to compare).
    pub(super) fn clear(&self) {
        *self.mismatch.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub(super) fn mismatch(&self) -> Option<ProfileMismatch> {
        self.mismatch.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_profile_is_admitted_only_when_it_is_the_wanted_one() {
        let id = |name: &str| ProfileId(name.into());
        let any = Wanted::new(None);
        assert!(any.admits(&id("a")) && any.mismatch().is_none());
        let wanted = Wanted::new(Some(id("b")));
        assert!(!wanted.admits(&id("a")));
        assert_eq!(wanted.mismatch(), Some(ProfileMismatch { held: "a".into(), wanted: "b".into() }));
        assert!(wanted.admits(&id("b")) && wanted.mismatch().is_none());
        wanted.set(id("c"));
        assert_eq!(wanted.against(&id("b")).map(|m| m.wanted), Some("c".into()));
        assert!(wanted.against(&id("c")).is_none());
    }
}
