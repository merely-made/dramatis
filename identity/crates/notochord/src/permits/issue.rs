use std::cell::RefCell;

use signature::{Error, Keypair, Signer};
use willow25::authorisation::raw::{
    Delegation, PossiblyValidReadCapability, PossiblyValidWriteCapability,
};
use willow25::authorisation::{ReadCapability, WriteCapability};
use willow25::entry::{NamespaceId, NamespaceSignature, SubspaceId, SubspaceSignature};
use willow25::groupings::Area;

use super::permit::Chain;
use super::{Access, Key, Permit, PermitFault, Reach};

/// A permission waiting for one signature. Custody holds the signing keys and may
/// refuse or take its time, so the bytes go out and the signature comes back.
#[derive(Clone, Debug)]
pub struct Unsigned {
    signer: Key,
    message: Vec<u8>,
    step: Step,
}

#[derive(Clone, Debug)]
enum Step {
    Open {
        space: NamespaceId,
        access: Access,
        holder: SubspaceId,
    },
    Narrow {
        from: Box<Permit>,
        area: Area,
        holder: SubspaceId,
    },
}

/// Whether `key` may own shared data. About half of all keys may not: Meadowcap
/// reads their last bit as marking data that nobody owns.
pub fn can_own(key: &Key) -> bool {
    NamespaceId::from_bytes(key).is_owned()
}

/// The first link: all of the data under `space`, for one machine, with no end date.
pub fn open_space(space: Key, access: Access, holder: Key) -> Result<Unsigned, PermitFault> {
    if !can_own(&space) {
        return Err(PermitFault::NotAnOwnerKey);
    }
    let owner = NamespaceId::from_bytes(&space);
    let holder = SubspaceId::from_bytes(&holder);
    let recorder = Recorder::new(owner.clone());
    match access {
        Access::Read => drop(ReadCapability::new_owned(&recorder, holder.clone())),
        Access::Write => drop(WriteCapability::new_owned(&recorder, holder.clone())),
    }
    Ok(Unsigned {
        signer: space,
        message: recorder.message.into_inner(),
        step: Step::Open {
            space: owner,
            access,
            holder,
        },
    })
}

impl Permit {
    /// Passes on part of this permission. Its present holder signs.
    pub fn narrow(&self, reach: &Reach, holder: Key) -> Result<Unsigned, PermitFault> {
        let area = reach.area()?;
        let holder = SubspaceId::from_bytes(&holder);
        let signer = self.holder();
        let recorder = Recorder::new(SubspaceId::from_bytes(&signer));
        match self.0.clone() {
            Chain::Read(mut chain) => chain.try_delegate(&recorder, area.clone(), holder.clone()),
            Chain::Write(mut chain) => chain.try_delegate(&recorder, area.clone(), holder.clone()),
        }
        .map_err(|_| PermitFault::Wider)?;
        Ok(Unsigned {
            signer,
            message: recorder.message.into_inner(),
            step: Step::Narrow {
                from: Box::new(self.clone()),
                area,
                holder,
            },
        })
    }
}

impl Unsigned {
    /// The key that has to sign [`Self::message`].
    pub const fn signer(&self) -> &Key {
        &self.signer
    }

    pub fn message(&self) -> &[u8] {
        &self.message
    }

    pub fn signed(self, signature: [u8; 64]) -> Result<Permit, PermitFault> {
        match self.step {
            Step::Open {
                space,
                access,
                holder,
            } => {
                let signature = NamespaceSignature::from(signature);
                match access {
                    Access::Read => {
                        PossiblyValidReadCapability::new_owned(space, holder, signature)
                            .into_read_capability()
                            .map(Chain::Read)
                            .map_err(drop)
                    },
                    Access::Write => {
                        PossiblyValidWriteCapability::new_owned(space, holder, signature)
                            .into_write_capability()
                            .map(Chain::Write)
                            .map_err(drop)
                    },
                }
            },
            Step::Narrow { from, area, holder } => {
                let link = Delegation::new(area, holder, SubspaceSignature::from(signature));
                match from.0 {
                    Chain::Read(chain) => {
                        let mut chain = PossiblyValidReadCapability::from(chain);
                        chain
                            .try_append_delegation_checking_validity(link)
                            .map_err(drop)
                            .and_then(|()| chain.into_read_capability().map_err(drop))
                            .map(Chain::Read)
                    },
                    Chain::Write(chain) => {
                        let mut chain = PossiblyValidWriteCapability::from(chain);
                        chain
                            .try_append_delegation_checking_validity(link)
                            .map_err(drop)
                            .and_then(|()| chain.into_write_capability().map_err(drop))
                            .map(Chain::Write)
                    },
                }
            },
        }
        .map(Permit)
        .map_err(|()| PermitFault::Invalid)
    }
}

/// willow25 signs inside its own call and panics when a signer refuses. This one
/// keeps the message and answers with zeros, which never leave this file.
struct Recorder<K> {
    key: K,
    message: RefCell<Vec<u8>>,
}

impl<K> Recorder<K> {
    fn new(key: K) -> Self {
        Self {
            key,
            message: RefCell::default(),
        }
    }

    fn record(&self, message: &[u8]) -> [u8; 64] {
        *self.message.borrow_mut() = message.to_vec();
        [0; 64]
    }
}

impl<K: Clone> Keypair for Recorder<K> {
    type VerifyingKey = K;

    fn verifying_key(&self) -> K {
        self.key.clone()
    }
}

impl Signer<NamespaceSignature> for Recorder<NamespaceId> {
    fn try_sign(&self, message: &[u8]) -> Result<NamespaceSignature, Error> {
        Ok(self.record(message).into())
    }
}

impl Signer<SubspaceSignature> for Recorder<SubspaceId> {
    fn try_sign(&self, message: &[u8]) -> Result<SubspaceSignature, Error> {
        Ok(self.record(message).into())
    }
}
