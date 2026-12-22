use std::fs;
use std::io::Write;
use std::path::PathBuf;

use custody_wire::contract::Source;
use personae::UnassociatedKeypair;
use zeroize::Zeroizing;

use super::{HostCustody, Refusal, Signed};

const STORE_SALT: &[u8] = b"mere.custodian/unassociated-store/v1";
const MAX_OWNER_BYTES: usize = 256;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn refused(_: impl std::fmt::Debug) -> Refusal {
    Refusal("unassociated-store")
}

impl HostCustody {
    fn unassociated_store(&self, owner: &str) -> Result<(PathBuf, Zeroizing<[u8; 32]>), Refusal> {
        if owner.is_empty() || owner.len() > MAX_OWNER_BYTES {
            return Err(Refusal("operation-or-scope"));
        }
        let profile = self.profile().ok_or(Refusal("locked"))?.to_string();
        let storage = self.provider(Source::Persona, None)?.derive_keypair(STORE_SALT).map_err(super::identity)?;
        let owner = blake3::hash(owner.as_bytes()).to_hex();
        Ok((self.directory.join("unassociated").join(profile).join(owner.as_str()), Zeroizing::new(storage.to_seed())))
    }

    fn unassociated_load(&self, owner: &str, public_key: &[u8]) -> Result<UnassociatedKeypair, Refusal> {
        let public: [u8; 32] = public_key.try_into().map_err(|_| Refusal("operation-or-scope"))?;
        let (dir, storage) = self.unassociated_store(owner)?;
        let sealed = fs::read(dir.join(format!("{}.key", hex(&public)))).map_err(|_| Refusal("unassociated-unknown"))?;
        let key = UnassociatedKeypair::unseal(&storage, &sealed).map_err(refused)?;
        (key.public_key().to_bytes() == public).then_some(key).ok_or(Refusal("unassociated-store"))
    }

    pub fn unassociated_create(&self, owner: &str) -> Result<[u8; 32], Refusal> {
        let (dir, storage) = self.unassociated_store(owner)?;
        let key = UnassociatedKeypair::generate();
        let public = key.public_key().to_bytes();
        let sealed = key.seal(&storage).map_err(refused)?;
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
