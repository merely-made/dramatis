use ufotofu::codec_prelude::*;
use willow25::authorisation::raw::{Delegation, Genesis};
use willow25::authorisation::{ReadCapability, WriteCapability};
use willow25::groupings::Area;

use super::{Key, PermitFault, Reach};

/// Read before anything in a permission is checked, so a long chain costs a peer
/// its bytes and not our signature checks.
pub const MAX_PERMIT_BYTES: usize = 8_192;

const WRITE_FLAG: u8 = 0b0100_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    Read,
    Write,
}

/// A Meadowcap permission whose every signature has been checked.
#[derive(Clone, Debug, PartialEq)]
pub struct Permit(pub(super) Chain);

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Chain {
    Read(ReadCapability),
    Write(WriteCapability),
}

impl Permit {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PermitFault> {
        if bytes.len() > MAX_PERMIT_BYTES {
            return Err(PermitFault::TooLarge);
        }
        let header = bytes.first().ok_or(PermitFault::Invalid)?;
        let chain = match header & WRITE_FLAG {
            0 => Chain::Read(decode(bytes)?),
            _ => Chain::Write(decode(bytes)?),
        };
        let permit = Self(chain);
        // One permission has one spelling, so its bytes can be compared and hashed.
        (permit.genesis().is_owned() && permit.to_bytes() == bytes)
            .then_some(permit)
            .ok_or(PermitFault::Invalid)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.0 {
            Chain::Read(chain) => encode(chain),
            Chain::Write(chain) => encode(chain),
        }
    }

    pub fn access(&self) -> Access {
        match &self.0 {
            Chain::Read(_) => Access::Read,
            Chain::Write(_) => Access::Write,
        }
    }

    /// The key that owns the shared data.
    pub fn space(&self) -> Key {
        self.genesis().namespace_key().to_bytes()
    }

    /// The key this permission was given to.
    pub fn holder(&self) -> Key {
        self.delegations()
            .last()
            .map_or_else(|| self.genesis().user_key(), |link| &link.user)
            .to_bytes()
    }

    /// Everyone the permission passed through, the present holder last.
    pub fn holders(&self) -> impl ExactSizeIterator<Item = Key> + '_ {
        let links = self.delegations();
        (0..links.len() + 1).map(move |at| match at {
            0 => self.genesis().user_key().to_bytes(),
            _ => links[at - 1].user.to_bytes(),
        })
    }

    pub fn reach(&self) -> Reach {
        Reach::of(&self.area())
    }

    pub(super) fn area(&self) -> Area {
        match &self.0 {
            Chain::Read(chain) => chain.granted_area(),
            Chain::Write(chain) => chain.granted_area(),
        }
    }

    fn genesis(&self) -> &Genesis {
        match &self.0 {
            Chain::Read(chain) => chain.genesis(),
            Chain::Write(chain) => chain.genesis(),
        }
    }

    fn delegations(&self) -> &[Delegation] {
        match &self.0 {
            Chain::Read(chain) => chain.delegations(),
            Chain::Write(chain) => chain.delegations(),
        }
    }
}

fn decode<T: DecodableCanonic>(bytes: &[u8]) -> Result<T, PermitFault> {
    let mut source = ufotofu::producer::clone_from_slice(bytes);
    pollster::block_on(source.produce_decoded_canonic()).map_err(|_| PermitFault::Invalid)
}

fn encode<T: Encodable>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    pollster::block_on((&mut out).into_consumer().consume_encoded(value))
        .expect("a vector takes every byte");
    out
}
