//! The key that owns a persona's shared data, and the first permission under it
//! (machine joining plan, D3). Custody signs nothing else with this key.

use std::path::Path;

use notochord::permits::{Access, PermitFault, can_own, open_space};
use personae::{Ed25519Keypair, PersonaId};

use super::device_author;
use crate::Refusal;

const SALTS: &[u8] = b"dramatis/shared-data/v1/";

/// Whether a salt makes the shared-data key, which no other operation may reach.
pub fn reserved(salt: &[u8]) -> bool {
    salt.starts_with(SALTS)
}

/// Only about half of all keys can own data, so this takes the first that can.
pub(crate) fn owner<K>(
    derive: impl Fn(&[u8]) -> Result<K, Refusal>,
    public: impl Fn(&K) -> [u8; 32],
) -> Result<K, Refusal> {
    for count in 0..=u8::MAX {
        let key = derive(&[SALTS, &[count]].concat())?;
        if can_own(&public(&key)) {
            return Ok(key);
        }
    }
    Err(Refusal("no-shared-data-key"))
}

/// All of the shared data, for this machine's own author key under `label`. Every
/// other permission is narrowed from this one, so none can start anywhere else.
pub fn first_permit(
    root: &Path,
    persona: PersonaId,
    device_label: Option<&str>,
    label: &[u8],
    access: Access,
    derive: impl Fn(&[u8]) -> Result<Ed25519Keypair, Refusal>,
) -> Result<Vec<u8>, Refusal> {
    let holder = device_author(root, persona, device_label, label)?;
    let key = owner(derive, |key| key.public_key().to_bytes())?;
    let refused = |_: PermitFault| Refusal("identity-refused");
    let open = open_space(
        key.public_key().to_bytes(),
        access,
        holder.public_key().to_bytes(),
    )
    .map_err(refused)?;
    let signature = key.sign(open.message()).to_bytes();
    Ok(open.signed(signature).map_err(refused)?.to_bytes())
}
