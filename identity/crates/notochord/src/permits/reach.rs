use willow25::groupings::{Area, TimeRange};
use willow25::paths::Path;
use willow25::prelude::{Duration, Epoch, SubspaceId, TimeScale, Timestamp};

use super::{Key, PermitFault};

const NANOS_PER_MS: i128 = 1_000_000;

/// Where a piece of data sits: an app, then a kind of data within it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place(pub(super) Path);

impl Place {
    pub fn everything() -> Self {
        Self(Path::new())
    }

    pub fn new(parts: &[&str]) -> Result<Self, PermitFault> {
        let parts: Vec<&[u8]> = parts.iter().map(|part| part.as_bytes()).collect();
        Path::from_slices(&parts)
            .map(Self)
            .map_err(|_| PermitFault::BadPlace)
    }

    pub fn holds(&self, other: &Self) -> bool {
        self.0.is_prefix_of(&other.0)
    }
}

/// Whose data, where, and dated when. `until_ms` is the first instant not covered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    pub writer: Option<Key>,
    pub place: Place,
    pub from_ms: u64,
    pub until_ms: Option<u64>,
}

impl Reach {
    pub(super) fn area(&self) -> Result<Area, PermitFault> {
        let until = self.until_ms.map(timestamp).transpose()?;
        let times = TimeRange::try_new(timestamp(self.from_ms)?, until)
            .map_err(|_| PermitFault::BadDates)?;
        let writer = self.writer.as_ref().map(SubspaceId::from_bytes);
        Ok(Area::new(writer, self.place.0.clone(), times))
    }

    pub(super) fn of(area: &Area) -> Self {
        Self {
            writer: area.subspace().map(SubspaceId::to_bytes),
            place: Place(area.path().clone()),
            from_ms: unix_ms(area.times().start()),
            until_ms: area.times().end().map(unix_ms),
        }
    }
}

pub(super) fn timestamp(unix_ms: u64) -> Result<Timestamp, PermitFault> {
    let since = Duration::from_total_nanoseconds(i128::from(unix_ms) * NANOS_PER_MS);
    // Willow counts atomic time. Given a UTC date, willow25 leaves out the leap
    // seconds since 2000, though its way back puts them in.
    let at = Epoch::from_unix_duration(since).to_time_scale(TimeScale::TAI);
    Timestamp::try_from(at).map_err(|_| PermitFault::BadDates)
}

fn unix_ms(at: &Timestamp) -> u64 {
    let nanos = Epoch::from(*at).to_unix_duration().total_nanoseconds();
    u64::try_from(nanos / NANOS_PER_MS).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_comes_back_to_the_millisecond() {
        for ms in [946_728_000_000, 1_798_070_400_123, 4_102_444_800_999] {
            assert_eq!(unix_ms(&timestamp(ms).unwrap()), ms);
        }
        assert_eq!(timestamp(0), Err(PermitFault::BadDates));
    }

    /// J2000 is 11:58:55.816 UTC, and five leap seconds have passed since.
    #[test]
    fn a_date_counts_the_leap_seconds() {
        let since_j2000_ms = 1_798_070_400_000_u64 - 946_727_935_816 + 5_000;
        let at = timestamp(1_798_070_400_000).unwrap();
        assert_eq!(u64::from(at), since_j2000_ms * 1_000);
    }
}
