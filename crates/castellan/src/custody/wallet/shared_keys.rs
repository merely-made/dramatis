//! Keys a persona's machines share, kept and passed on only as copies sealed under
//! the persona's epoch (machine joining plan, D21 and D25).
//!
//! A key carries a turn: 0 when it is first made, one more each time a person brings
//! in or chooses another. The higher turn wins on every machine. Two different keys at
//! the same turn were made apart, and both are kept until a person picks one.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use eidetic::{Hash, PayloadSealer, SealedBlobRef};
use personae::{Ed25519Keypair, PersonaId};
use serde::{Deserialize, Serialize};
use sporran::wallet_grant::{decode_cbor, encode_cbor};
use sporran::wallet_store::{persona_wallet_path, save_bytes_atomic};
use zeroize::{Zeroize, Zeroizing};

use super::{epoch_sealer_for_persona, unseal_persona_payload};

const VERSION: u32 = 1;
const SCOPE: &[u8] = b"dramatis/shared-key/v1";
const DIRECTORY: &str = "shared-keys";
/// More keys than this for one salt means something other than machines set up apart.
const MAX_RIVALS: usize = 8;

static CHANGING: Mutex<()> = Mutex::new(());

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Copy {
    version: u32,
    marker: SealedBlobRef,
    sealed: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    salt: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    login: Option<GeminiLogin>,
    turn: u64,
}

impl Drop for Body {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// An imported certificate is the identity, not a template to mint another one (D31).
/// Private bytes are released only to the app holding the Gemini release grant.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeminiLogin {
    #[serde(with = "serde_bytes")]
    pub certificate: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub pkcs8: Vec<u8>,
}

impl Drop for GeminiLogin {
    fn drop(&mut self) {
        self.pkcs8.zeroize();
    }
}

impl GeminiLogin {
    fn check(&self, salt: &[u8]) -> io::Result<()> {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        use rustls::sign::CertifiedKey;
        if !salt.starts_with(b"personae/gemini-client-identity/v1/gemini://")
            || self.certificate.len().saturating_add(self.pkcs8.len()) > 24 * 1024
        {
            return Err(invalid("invalid Gemini login scope or size"));
        }
        let provider = rustls::crypto::ring::default_provider();
        let certified = CertifiedKey::from_der(
            vec![CertificateDer::from(self.certificate.clone())],
            PrivatePkcs8KeyDer::from(self.pkcs8.clone()).into(),
            &provider,
        ).map_err(|_| invalid("invalid Gemini certificate or private key"))?;
        certified.keys_match().map_err(|_| invalid("Gemini certificate and key do not match"))
    }
}

impl Body {
    fn local(salt: &[u8], seed: [u8; 32]) -> Self {
        Self { salt: salt.to_vec(), seed: Some(seed), login: None, turn: 0 }
    }

    fn key(&self) -> io::Result<Ed25519Keypair> {
        self.seed.map(Ed25519Keypair::from_seed)
            .ok_or_else(|| invalid("an imported login needs its original certificate"))
    }

    fn public(&self) -> [u8; 32] {
        // Imported certificates use their fingerprint as the choice id. Even certificates
        // with the same signing key may represent different logins at the capsule.
        match &self.login {
            Some(login) => *blake3::hash(&login.certificate).as_bytes(),
            None => self.key().expect("a checked seed").public_key().to_bytes(),
        }
    }
}

/// The key in use comes first; any after it were made apart from it.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Held {
    copies: Vec<Copy>,
}

/// A shared key as a person can be shown it. `rivals` is empty unless there is a choice to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedKeyView {
    pub salt: Vec<u8>,
    pub public_key: [u8; 32],
    pub rivals: Vec<[u8; 32]>,
    /// The sealed copy of the key in use, for the persona's other machines.
    pub copy: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedKeyTaken {
    /// It is in use here now.
    Used,
    /// It was held already, or a later choice replaced it.
    Nothing,
    /// It was made apart from the key in use, and a person has to pick.
    Rival,
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn changing() -> MutexGuard<'static, ()> {
    CHANGING.lock().unwrap_or_else(PoisonError::into_inner)
}

fn directory(root: &Path, persona: PersonaId) -> PathBuf {
    persona_wallet_path(root, persona).with_file_name(DIRECTORY)
}

fn path(root: &Path, persona: PersonaId, salt: &[u8]) -> PathBuf {
    let name = blake3::hash(salt).to_hex();
    directory(root, persona).join(format!("{name}.cbor"))
}

fn read(path: &Path) -> io::Result<Held> {
    match std::fs::read(path) {
        Ok(bytes) => decode_cbor(&bytes).map_err(|_| invalid("a shared key file does not read")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Held::default()),
        Err(error) => Err(error),
    }
}

fn write(path: &Path, held: &Held) -> io::Result<()> {
    let bytes = encode_cbor(held).map_err(|_| invalid("a shared key file does not encode"))?;
    save_bytes_atomic(path, &bytes)
}

fn seal(root: &Path, persona: PersonaId, body: &Body) -> io::Result<Copy> {
    let sealer = epoch_sealer_for_persona(root, persona)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "this persona has no epoch here"))?
        .with_scope(SCOPE.to_vec());
    let clear = encode_cbor(body).map_err(|_| invalid("a shared key does not encode"))?;
    let clear = Zeroizing::new(clear);
    let (sealed, marker) = sealer.seal(&Hash::of(SCOPE), &clear).map_err(io::Error::other)?;
    let copy = Copy { version: VERSION, marker, sealed };
    if encode_cbor(&copy).map_err(|_| invalid("invalid shared copy"))?.len() > 64 * 1024 {
        return Err(invalid("shared key copy exceeds the personal graph limit"));
    }
    Ok(copy)
}

fn open(root: &Path, persona: PersonaId, copy: &Copy) -> io::Result<Body> {
    if copy.version != VERSION {
        return Err(invalid("a shared key copy has another version"));
    }
    let clear = unseal_persona_payload(root, persona, &Hash::of(SCOPE), SCOPE, &copy.marker, &copy.sealed)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "this machine lacks the epoch"))?;
    let clear = Zeroizing::new(clear);
    let body: Body = decode_cbor(&clear).map_err(|_| invalid("a shared key copy does not read"))?;
    if body.seed.is_some() == body.login.is_some() {
        return Err(invalid("expected exactly one shared credential"));
    }
    Ok(body)
}

fn view(root: &Path, persona: PersonaId, held: &Held) -> io::Result<Option<SharedKeyView>> {
    let Some((using, rivals)) = held.copies.split_first() else {
        return Ok(None);
    };
    let body = open(root, persona, using)?;
    let rivals = rivals
        .iter()
        .map(|copy| open(root, persona, copy).map(|body| body.public()))
        .collect::<io::Result<_>>()?;
    Ok(Some(SharedKeyView {
        salt: body.salt.clone(),
        public_key: body.public(),
        rivals,
        copy: encode_cbor(using).map_err(|_| invalid("a shared key copy does not encode"))?,
    }))
}

/// The key in use under `salt`, if this machine holds one.
pub fn shared_key(root: &Path, persona: PersonaId, salt: &[u8]) -> io::Result<Option<Ed25519Keypair>> {
    let held = read(&path(root, persona, salt))?;
    let Some(using) = held.copies.first() else {
        return Ok(None);
    };
    let body = open(root, persona, using)?;
    match body.salt == salt {
        true => body.key().map(Some),
        false => Err(invalid("a shared key file holds another key")),
    }
}

/// The key under `salt` and any made apart from it, without the key itself.
pub fn shared_key_view(root: &Path, persona: PersonaId, salt: &[u8]) -> io::Result<Option<SharedKeyView>> {
    view(root, persona, &read(&path(root, persona, salt))?)
}

/// Every shared key held here, with its sealed copy.
pub fn shared_keys(root: &Path, persona: PersonaId) -> io::Result<Vec<SharedKeyView>> {
    let entries = match std::fs::read_dir(directory(root, persona)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut keys = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "cbor") {
            keys.extend(view(root, persona, &read(&path)?)?);
        }
    }
    keys.sort_by(|left, right| left.salt.cmp(&right.salt));
    Ok(keys)
}

/// Keeps `key` as the first one under `salt`. A key already held stays, and is returned.
pub fn keep_shared_key(
    root: &Path,
    persona: PersonaId,
    salt: &[u8],
    key: &Ed25519Keypair,
) -> io::Result<Ed25519Keypair> {
    let _changing = changing();
    if let Some(held) = shared_key(root, persona, salt)? {
        return Ok(held);
    }
    let body = Body::local(salt, key.to_seed());
    let copy = seal(root, persona, &body)?;
    write(&path(root, persona, salt), &Held { copies: vec![copy] })?;
    body.key()
}

/// A person's word that `key` is the one to use, over whatever any machine has now.
pub fn bring_shared_key(
    root: &Path,
    persona: PersonaId,
    salt: &[u8],
    key: &Ed25519Keypair,
) -> io::Result<()> {
    let _changing = changing();
    settle(root, persona, Body::local(salt, key.to_seed()))
}

/// Picks one of the keys held under `salt` by its public key.
pub fn choose_shared_key(
    root: &Path,
    persona: PersonaId,
    salt: &[u8],
    public_key: [u8; 32],
) -> io::Result<()> {
    let _changing = changing();
    let held = read(&path(root, persona, salt))?;
    for copy in &held.copies {
        let body = open(root, persona, copy)?;
        if body.salt == salt && body.public() == public_key {
            return settle(root, persona, body);
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "no such shared key is held"))
}

pub fn bring_gemini_login(
    root: &Path, persona: PersonaId, salt: &[u8], login: GeminiLogin,
) -> io::Result<()> {
    login.check(salt)?;
    let _changing = changing();
    settle(root, persona, Body { salt: salt.to_vec(), seed: None, login: Some(login), turn: 0 })
}

pub fn gemini_login(root: &Path, persona: PersonaId, salt: &[u8]) -> io::Result<Option<GeminiLogin>> {
    let held = read(&path(root, persona, salt))?;
    let Some(using) = held.copies.first() else { return Ok(None) };
    let mut body = open(root, persona, using)?;
    if body.salt != salt {
        return Err(invalid("a login file names another capsule"));
    }
    Ok(body.login.take())
}

fn settle(root: &Path, persona: PersonaId, mut body: Body) -> io::Result<()> {
    let path = path(root, persona, &body.salt);
    let mut last = None;
    for copy in &read(&path)?.copies {
        last = last.max(Some(open(root, persona, copy)?.turn));
    }
    let turn = match last {
        Some(turn) => turn.checked_add(1).ok_or_else(|| invalid("a shared key ran out of turns"))?,
        None => 1,
    };
    body.turn = turn;
    let copy = seal(root, persona, &body)?;
    write(&path, &Held { copies: vec![copy] })
}

/// Takes a sealed copy made on another of the persona's machines.
pub fn take_shared_key(root: &Path, persona: PersonaId, bytes: &[u8]) -> io::Result<SharedKeyTaken> {
    let _changing = changing();
    if bytes.len() > 64 * 1024 {
        return Err(invalid("shared key copy too large"));
    }
    let copy: Copy = decode_cbor(bytes).map_err(|_| invalid("a shared key copy does not read"))?;
    let body = open(root, persona, &copy)?;
    if let Some(login) = &body.login {
        login.check(&body.salt)?;
    }
    if !personae::shared_key::is_shared_salt(&body.salt) {
        return Err(invalid("this key is not one machines share"));
    }
    let path = path(root, persona, &body.salt);
    let mut held = read(&path)?;
    let Some(using) = held.copies.first() else {
        write(&path, &Held { copies: vec![copy] })?;
        return Ok(SharedKeyTaken::Used);
    };
    let using = open(root, persona, using)?;
    if body.turn > using.turn {
        write(&path, &Held { copies: vec![copy] })?;
        return Ok(SharedKeyTaken::Used);
    }
    if body.turn < using.turn {
        return Ok(SharedKeyTaken::Nothing);
    }
    let taken = body.public();
    for held in &held.copies {
        if open(root, persona, held)?.public() == taken {
            return Ok(SharedKeyTaken::Nothing);
        }
    }
    if held.copies.len() > MAX_RIVALS {
        return Err(invalid("too many different keys for one name"));
    }
    held.copies.push(copy);
    write(&path, &held)?;
    Ok(SharedKeyTaken::Rival)
}
