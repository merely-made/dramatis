use std::fs;
use std::io::Write;
use std::path::PathBuf;

use custody_wire::contract::Source;
use personae::{IdentityProvider as _, PersonaId, UnassociatedKeypair};
use zeroize::Zeroizing;

use super::{HostCustody, Refusal, Signed};

const STORE_SALT: &[u8] = b"mere.custodian/unassociated-store/v1";
const DEVICE_LABEL: &[u8] = b"unassociated-store";
const DEVICE_CONTEXT: &str = "mere.custodian 2026-12-25 unassociated store on a joined machine v1";
const MAX_OWNER_BYTES: usize = 256;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn refused(_: impl std::fmt::Debug) -> Refusal {
    Refusal("unassociated-store")
}

type Seal = Zeroizing<[u8; 32]>;

impl HostCustody {
    /// What this machine's files may be sealed under, the one for new files first. A machine
    /// that joined holds no main key, so it seals with its own and keeps that if it later takes the root.
    fn unassociated_seals(&self) -> Result<Vec<Seal>, Refusal> {
        let mut seals = Vec::new();
        match self.provider(Source::Persona, None)?.derive_keypair(STORE_SALT).map_err(super::identity) {
            Ok(storage) => seals.push(Zeroizing::new(storage.to_seed())),
            Err(Refusal("no-master")) => {},
            Err(other) => return Err(other),
        }
        let persona = PersonaId::for_master(&self.unlocked()?.persona_public_key().to_bytes());
        match crate::wallet::device_agreement(self.wallet()?, persona, None, DEVICE_LABEL) {
            Ok(own) => seals.push(Zeroizing::new(blake3::derive_key(DEVICE_CONTEXT, &*own.secret()))),
            Err(refusal) if seals.is_empty() => return Err(refusal),
            Err(_) => {},
        }
        Ok(seals)
    }

    fn unassociated_store(&self, owner: &str) -> Result<(PathBuf, Vec<Seal>), Refusal> {
        if owner.is_empty() || owner.len() > MAX_OWNER_BYTES {
            return Err(Refusal("operation-or-scope"));
        }
        let profile = self.profile().ok_or(Refusal("locked"))?.to_string();
        let seals = self.unassociated_seals()?;
        let owner = blake3::hash(owner.as_bytes()).to_hex();
        Ok((self.directory.join("unassociated").join(profile).join(owner.as_str()), seals))
    }

    fn unassociated_load(&self, owner: &str, public_key: &[u8]) -> Result<UnassociatedKeypair, Refusal> {
        let public: [u8; 32] = public_key.try_into().map_err(|_| Refusal("operation-or-scope"))?;
        let (dir, seals) = self.unassociated_store(owner)?;
        let sealed = fs::read(dir.join(format!("{}.key", hex(&public)))).map_err(|_| Refusal("unassociated-unknown"))?;
        let key = seals.iter().find_map(|seal| UnassociatedKeypair::unseal(seal, &sealed).ok());
        let key = key.ok_or(Refusal("unassociated-store"))?;
        (key.public_key().to_bytes() == public).then_some(key).ok_or(Refusal("unassociated-store"))
    }

    pub fn unassociated_create(&self, owner: &str) -> Result<[u8; 32], Refusal> {
        let (dir, seals) = self.unassociated_store(owner)?;
        let key = UnassociatedKeypair::generate();
        let public = key.public_key().to_bytes();
        let sealed = key.seal(&seals[0]).map_err(refused)?;
        fs::create_dir_all(&dir).map_err(refused)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(dir.join(format!("{}.key", hex(&public)))).map_err(refused)?;
        file.write_all(&sealed).and_then(|()| file.sync_all()).map_err(refused)?;
        Ok(public)
    }

    pub fn unassociated_sign(&self, owner: &str, public_key: &[u8], message: &[u8]) -> Result<Signed, Refusal> {
        let key = self.unassociated_load(owner, public_key)?;
        Ok(Signed { public_key: key.public_key().to_bytes(), signature: key.sign(message).to_bytes(), attestation: None })
    }

}
