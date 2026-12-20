use personae::ProfileId;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RosterEntry {
    pub id: ProfileId,
    pub display_name: String,
    pub slot_count: usize,
    pub chosen: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Roster {
    pub entries: Vec<RosterEntry>,
    pub chosen: ProfileId,
    pub description: String,
}

impl Roster {
    pub fn chosen_entry(&self) -> Option<&RosterEntry> {
        self.entries.iter().find(|entry| entry.chosen)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
