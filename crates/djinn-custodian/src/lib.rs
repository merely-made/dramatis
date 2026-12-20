pub mod adoption;
pub mod client_file;
pub mod consent;
pub mod core;
pub mod delegation;
pub mod driver;
#[cfg(feature = "fixture")]
pub mod fixture;
pub mod platform;
pub mod host;
pub mod policy;
pub mod setup;
pub mod synthetic;
pub mod wallet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub &'static str);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Refusal {}

pub type Result<T> = std::result::Result<T, Refusal>;

pub(crate) fn nonce() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Refusal("randomness-unavailable"))?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

#[cfg(test)]
mod tests;
