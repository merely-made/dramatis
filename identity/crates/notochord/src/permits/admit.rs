use willow25::groupings::Area;
use willow25::prelude::SubspaceId;

use super::reach::timestamp;
use super::{Access, Key, Machines, Permit, Place, Reach};

/// How far a permission may travel. The longest road in use is five holders: the
/// root machine, another machine, its app, a friend, and one to spare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub most_holders: usize,
    /// How many of the last holders may be off the persona's own list.
    pub outsiders: usize,
}

impl Rules {
    pub const OWN_MACHINES: Self = Self {
        most_holders: 5,
        outsiders: 0,
    };
    pub const AND_A_FRIEND: Self = Self {
        most_holders: 5,
        outsiders: 1,
    };
}

/// A signed edit as it arrives. The caller has checked `writer`'s signature.
#[derive(Clone, Copy, Debug)]
pub struct Edit<'a> {
    pub writer: Key,
    pub place: &'a Place,
    pub at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("the persona lists no shared data")]
    NoSharedData,
    #[error("the permission is for someone else's data")]
    OtherData,
    #[error("the permission is for reading, or for writing, and the other was asked")]
    WrongAccess,
    #[error("the permission was given to another key")]
    NotTheHolder,
    #[error("the permission has passed through too many hands")]
    TooManyHolders,
    #[error("holder {0} of the permission is not on the persona's list")]
    NotListed(usize),
    #[error("the permission does not cover this place")]
    OutsidePlace,
    #[error("the permission does not cover this writer")]
    OtherWriter,
    #[error("the permission does not cover this date")]
    OutsideDates,
    #[error("the permission has not begun")]
    NotBegun,
    /// The writer keeps the edit and offers it again under a renewed permission.
    #[error("the permission has ended and needs renewing")]
    Ended,
}

/// Whether to take an edit that has just arrived. `now_ms` is the receiver's own
/// clock: Meadowcap's dates only bound the date written in the edit, which its
/// writer chose.
pub fn admit_edit(
    edit: &Edit<'_>,
    permit: &Permit,
    machines: &impl Machines,
    rules: Rules,
    now_ms: u64,
) -> Result<(), Refused> {
    let area = standing(edit.writer, Access::Write, permit, machines, rules, now_ms)?;
    if !area.path().is_prefix_of(&edit.place.0) {
        return Err(Refused::OutsidePlace);
    }
    let writer = SubspaceId::from_bytes(&edit.writer);
    if area.subspace().is_some_and(|only| *only != writer) {
        return Err(Refused::OtherWriter);
    }
    timestamp(edit.at_ms)
        .is_ok_and(|at| area.times().includes_value(&at))
        .then_some(())
        .ok_or(Refused::OutsideDates)
}

/// What a reader may be sent now, for the caller to filter by.
pub fn admit_reader(
    reader: Key,
    permit: &Permit,
    machines: &impl Machines,
    rules: Rules,
    now_ms: u64,
) -> Result<Reach, Refused> {
    standing(reader, Access::Read, permit, machines, rules, now_ms).map(|area| Reach::of(&area))
}

fn standing(
    asker: Key,
    access: Access,
    permit: &Permit,
    machines: &impl Machines,
    rules: Rules,
    now_ms: u64,
) -> Result<Area, Refused> {
    if permit.space() != machines.space().ok_or(Refused::NoSharedData)? {
        return Err(Refused::OtherData);
    }
    if permit.access() != access {
        return Err(Refused::WrongAccess);
    }
    if permit.holder() != asker {
        return Err(Refused::NotTheHolder);
    }
    let holders = permit.holders();
    let count = holders.len();
    if count > rules.most_holders {
        return Err(Refused::TooManyHolders);
    }
    // Checked on every holder and not just the last: a copied data key could name a
    // first holder of its own, and a dropped machine's gifts end with it.
    let first_unlisted = holders.enumerate().find(|(_, key)| !machines.lists(key));
    if let Some((at, _)) = first_unlisted
        && (at == 0 || count - at > rules.outsiders)
    {
        return Err(Refused::NotListed(at));
    }
    let area = permit.area();
    let now = timestamp(now_ms).map_err(|_| Refused::NotBegun)?;
    if now < *area.times().start() {
        return Err(Refused::NotBegun);
    }
    if area.times().end().is_some_and(|end| now >= *end) {
        return Err(Refused::Ended);
    }
    Ok(area)
}
