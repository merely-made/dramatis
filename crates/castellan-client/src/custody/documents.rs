use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEntry {
    pub label: String,
    pub author: bool,
    pub carrier: bool,
    pub agree: bool,
    pub services: Vec<DeviceService>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceService {
    pub carrier: String,
    pub kind: String,
    pub endpoint: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaDocuments {
    pub persona: Option<String>,
    pub devices: Vec<String>,
    pub tag: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakenDocument {
    pub stored: bool,
    pub listed: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshInstalled {
    pub persona: uuid::Uuid,
    pub rotation: u64,
    pub stored: bool,
    pub listed: Option<bool>,
}
