use insigne::Uuid;
use insigne::document::directory::Directory;

use super::Key;

/// The name a persona document lists its shared data's key under.
pub const SHARED_DATA_KEY: &str = "shared-data";

/// The newest list of one persona's machines that the asker holds.
pub trait Machines {
    fn space(&self) -> Option<Key>;
    fn lists(&self, key: &Key) -> bool;
}

/// [`Machines`] read from signed persona and device documents.
#[derive(Clone, Copy, Debug)]
pub struct ListedMachines<'a> {
    directory: &'a Directory,
    persona: Uuid,
}

impl<'a> ListedMachines<'a> {
    pub const fn new(directory: &'a Directory, persona: Uuid) -> Self {
        Self { directory, persona }
    }
}

impl Machines for ListedMachines<'_> {
    fn space(&self) -> Option<Key> {
        let held = self.directory.persona(&self.persona)?;
        held.document().purpose_key(SHARED_DATA_KEY).copied()
    }

    fn lists(&self, key: &Key) -> bool {
        let Some(held) = self.directory.persona(&self.persona) else {
            return false;
        };
        held.document()
            .devices()
            .values()
            .any(|listed| listed == key)
            || self.directory.author_of(&self.persona, key).is_ok()
    }
}
