use crate::core::Prompt;

pub trait Mechanism: Send + Sync {
    fn present(&self, prompt: &Prompt) -> bool;
}

pub fn message(petition: &custody_wire::Petition) -> String {
    let mut text = format!("Djinn custodian: allow {} to {}", petition.principal, petition.operation);
    for (label, value) in [("profile", &petition.profile), ("namespace", &petition.namespace)] {
        if !value.is_empty() {
            let shown: String = value.chars().take(48).collect();
            let cut = if shown.len() < value.len() { "…" } else { "" };
            text.push_str(&format!(" ({label} {shown}{cut})"));
        }
    }
    if !petition.payload_digest.is_empty() {
        text.push_str(&format!(" [{}]", petition.payload_digest.chars().take(12).collect::<String>()));
    }
    text
}

pub const POLKIT_ACTION: &str = "com.merely.djinn.custody.petition";

#[cfg(target_os = "linux")]
mod polkit;
#[cfg(target_os = "linux")]
pub use polkit::Polkit;

pub struct Scripted(pub std::sync::Mutex<std::collections::VecDeque<bool>>);

impl Mechanism for Scripted {
    fn present(&self, _prompt: &Prompt) -> bool {
        self.0.lock().map(|mut q| q.pop_front().unwrap_or(false)).unwrap_or(false)
    }
}
