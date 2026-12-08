//! Bounded volatile cache for already verified observations. No authority is
//! created here: the caller must verify the signed sample before publication.
use std::collections::HashMap;

const MAX_OBSERVATION_AGE: u64 = 120;
const MAX_CLOCK_SKEW: u64 = 5;
const MAX_ROWS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Stamp {
    pub ship: u128,
    pub resource: u128,
    pub connector: u128,
    pub generation: u64,
    pub observed_at: u64,
}

impl Stamp {
    fn key(self) -> (u128, u128) {
        (self.ship, self.resource)
    }

    fn same_device(self, other: Self) -> bool {
        self.key() == other.key()
            && self.connector == other.connector
            && self.generation == other.generation
    }

    fn advances(self, old: Self) -> bool {
        self.key() == old.key()
            && (self.generation > old.generation
                || (self.same_device(old) && self.observed_at > old.observed_at))
    }
}

pub(super) fn is_current(observed_at: u64, as_of: u64) -> bool {
    observed_at != 0
        && observed_at <= as_of.saturating_add(MAX_CLOCK_SKEW)
        && as_of.saturating_sub(observed_at) <= MAX_OBSERVATION_AGE
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CacheError {
    Stale,
    Conflict,
    Limit,
}

pub(super) struct Cache<T> {
    rows: HashMap<(u128, u128), (Stamp, T)>,
}

impl<T> Cache<T> {
    pub fn new() -> Self {
        Self {
            rows: HashMap::new(),
        }
    }

    // Cheap ingress rejection. Publication repeats these checks under the
    // cache lock because independent native verification can take time.
    pub fn check(&self, next: Stamp, as_of: u64) -> Result<(), CacheError> {
        if !is_current(next.observed_at, as_of) {
            return Err(CacheError::Stale);
        }
        if self
            .rows
            .get(&next.key())
            .is_some_and(|(old, _)| !next.advances(*old))
        {
            return Err(CacheError::Conflict);
        }
        Ok(())
    }

    pub fn publish(
        &mut self,
        next: Stamp,
        as_of: u64,
        value: impl FnOnce(Option<&T>) -> T,
    ) -> Result<(), CacheError> {
        self.check(next, as_of)?;
        self.rows
            .retain(|_, (stamp, _)| is_current(stamp.observed_at, as_of));
        if self.rows.len() >= MAX_ROWS && !self.rows.contains_key(&next.key()) {
            return Err(CacheError::Limit);
        }
        // A delta is valid only for the exact same Ship, resource, connector
        // and generation. Rotation and foreign Ships never share a baseline.
        let previous = self
            .rows
            .get(&next.key())
            .filter(|(old, _)| next.same_device(*old))
            .map(|(_, value)| value);
        let value = value(previous);
        self.rows.insert(next.key(), (next, value));
        Ok(())
    }

    pub fn latest(
        &self,
        ship: u128,
        resource: u128,
        connector: u128,
        generation: u64,
        as_of: u64,
    ) -> Option<&T> {
        let (stamp, value) = self.rows.get(&(ship, resource))?;
        (stamp.connector == connector
            && stamp.generation == generation
            && is_current(stamp.observed_at, as_of))
        .then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(ship: u128, generation: u64, observed_at: u64) -> Stamp {
        Stamp {
            ship,
            resource: 2,
            connector: 3,
            generation,
            observed_at,
        }
    }

    #[test]
    fn expiry_and_skew_boundaries() {
        assert!(!is_current(0, 1));
        assert!(is_current(100, 220));
        assert!(!is_current(100, 221));
        assert!(is_current(105, 100));
        assert!(!is_current(106, 100));
        assert!(is_current(u64::MAX, u64::MAX));
        let mut cache = Cache::new();
        let s = stamp(1, 1, 100);
        assert_eq!(cache.check(s, 220), Ok(()));
        assert_eq!(cache.publish(s, 221, |_| 1), Err(CacheError::Stale));
        assert_eq!(cache.latest(1, 2, 3, 1, 221), None);
    }

    #[test]
    fn publication_rechecks_late_results_and_rotation() {
        let mut cache = Cache::new();
        let old = stamp(1, 1, 100);
        let newer = stamp(1, 1, 101);
        assert_eq!(cache.check(old, 100), Ok(()));
        cache.publish(newer, 101, |_| 7).unwrap();
        assert_eq!(cache.publish(old, 101, |_| 0), Err(CacheError::Conflict));
        assert_eq!(cache.publish(newer, 101, |_| 0), Err(CacheError::Conflict));
        let next = Stamp {
            connector: 4,
            ..stamp(1, 2, 102)
        };
        cache
            .publish(next, 102, |previous| {
                assert_eq!(previous, None);
                8
            })
            .unwrap();
        assert_eq!(cache.publish(newer, 102, |_| 0), Err(CacheError::Conflict));
        assert_eq!(cache.latest(1, 2, 3, 1, 102), None);
        assert_eq!(cache.latest(1, 2, 4, 2, 102), Some(&8));
    }

    #[test]
    fn same_resource_id_in_two_ships_has_independent_history() {
        let mut cache = Cache::new();
        cache.publish(stamp(1, 1, 100), 100, |_| 10).unwrap();
        cache
            .publish(stamp(2, 1, 101), 101, |previous| {
                assert_eq!(previous, None);
                20
            })
            .unwrap();
        cache
            .publish(stamp(1, 1, 102), 102, |previous| {
                assert_eq!(previous, Some(&10));
                11
            })
            .unwrap();
        assert_eq!(cache.latest(1, 2, 3, 1, 102), Some(&11));
        assert_eq!(cache.latest(2, 2, 3, 1, 102), Some(&20));
        assert_eq!(cache.latest(3, 2, 3, 1, 102), None);
        assert_eq!(cache.latest(1, 2, 3, 1, 223), None);
    }

    #[test]
    fn capacity_reclaims_expired_rows_without_evicting_live_rows() {
        let mut cache = Cache::new();
        for resource in 1..=128 {
            cache
                .publish(
                    Stamp {
                        resource,
                        ..stamp(1, 1, 100)
                    },
                    100,
                    |_| 1,
                )
                .unwrap();
        }
        let extra = Stamp {
            resource: 129,
            ..stamp(1, 1, 220)
        };
        assert_eq!(cache.publish(extra, 220, |_| 2), Err(CacheError::Limit));
        let later = Stamp {
            observed_at: 221,
            ..extra
        };
        assert_eq!(cache.publish(later, 221, |_| 3), Ok(()));
        assert_eq!(cache.latest(1, 129, 3, 1, 221), Some(&3));
        assert_eq!(cache.latest(1, 1, 3, 1, 221), None);
    }
}
