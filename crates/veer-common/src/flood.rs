// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::types::NodeId;
use std::collections::BTreeMap;

/// Detailed outcome of a flood-database `accept_detailed()` attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloodAcceptOutcome {
    Accepted,
    Duplicate,
    Older,
    CapacityRejected,
}

impl FloodAcceptOutcome {
    #[inline]
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Bounded, strictly ordered `(boot_epoch, seq)` flood database shared by Flex-Algo,
/// EdgeAttr, EndpointObserve, PunchCoord, and EdgeTransport control-plane messages.
/// Tracks `highest_seen` independently of TTL expiry so stale or replayed versions
/// are rejected even after live entries expire, while evicting strictly dead keys
/// after a local monotonic silence window (`CLOCK_MONOTONIC_RAW`, never `boot_epoch` age).
#[derive(Debug, Clone)]
pub struct FloodDb<K: Ord, V> {
    by_key: BTreeMap<(NodeId, K), (V, i64)>,
    /// `(boot_epoch, seq, last_accept_raw_ns)` per `(origin, key)`.
    highest_seen: BTreeMap<(NodeId, K), (u64, u64, i64)>,
    ttl_ns: i64,
    evict_after_ns: Option<i64>,
    max_entries: usize,
    last_cap_sweep_raw_ns: i64,
    pub evictions_silence: u64,
    pub evictions_capacity: u64,
    pub rejects_duplicate: u64,
    pub rejects_older: u64,
    pub rejects_capacity: u64,
    /// Monotonic generation bumped on every live-table mutation (accept, expire, evict).
    gen: u64,
}

impl<K: Ord + Clone, V> FloodDb<K, V> {
    /// Legacy constructor preserving v0.4.1 behavior (no automatic silence eviction).
    pub fn new(ttl_s: u64, max_entries: usize) -> Self {
        Self::with_eviction(ttl_s, max_entries, 0)
    }

    /// Creates a bounded `FloodDb` with monotonic silence-window eviction (`evict_after_s = 0`
    /// disables periodic silence eviction; non-zero values are floored at `3 * ttl_s`).
    pub fn with_eviction(ttl_s: u64, max_entries: usize, evict_after_s: u64) -> Self {
        let ttl_ns = (ttl_s as i64).saturating_mul(1_000_000_000);
        let evict_after_ns = if evict_after_s == 0 {
            None
        } else {
            let eff_s = evict_after_s.max(ttl_s.saturating_mul(3));
            Some((eff_s as i64).saturating_mul(1_000_000_000))
        };
        Self {
            by_key: BTreeMap::new(),
            highest_seen: BTreeMap::new(),
            ttl_ns,
            evict_after_ns,
            max_entries,
            last_cap_sweep_raw_ns: i64::MIN,
            evictions_silence: 0,
            evictions_capacity: 0,
            rejects_duplicate: 0,
            rejects_older: 0,
            rejects_capacity: 0,
            gen: 0,
        }
    }

    /// Monotonic generation bumped whenever live entries or version history change.
    #[inline]
    pub fn gen(&self) -> u64 {
        self.gen
    }

    /// O(log N) read-only dedup-before-verify peek: returns `true` iff `(boot_epoch, seq)`
    /// is already `<= highest_seen` for `(origin, key)` (duplicate or older replay).
    pub fn would_reject_stale_or_dup(
        &self,
        origin: NodeId,
        key: &K,
        boot_epoch: u64,
        seq: u64,
    ) -> bool
    where
        K: Clone,
    {
        if let Some(&(seen_ep, seen_seq, _)) = self.highest_seen.get(&(origin, key.clone())) {
            (boot_epoch, seq) <= (seen_ep, seen_seq)
        } else {
            false
        }
    }

    /// Accepts `(origin, key, value)` iff `(boot_epoch, seq)` is strictly newer than any
    /// previously seen version for `(origin, key)`.
    pub fn accept(
        &mut self,
        origin: NodeId,
        key: K,
        boot_epoch: u64,
        seq: u64,
        value: V,
        now_raw_ns: i64,
    ) -> bool {
        self.accept_detailed(origin, key, boot_epoch, seq, value, now_raw_ns)
            .is_accepted()
    }

    /// Detailed variant returning the exact acceptance or rejection reason and updating counters.
    pub fn accept_detailed(
        &mut self,
        origin: NodeId,
        key: K,
        boot_epoch: u64,
        seq: u64,
        value: V,
        now_raw_ns: i64,
    ) -> FloodAcceptOutcome {
        let map_key = (origin, key);
        let ver = (boot_epoch, seq);
        if let Some(&(seen_ep, seen_seq, _)) = self.highest_seen.get(&map_key) {
            let seen = (seen_ep, seen_seq);
            if ver < seen {
                self.rejects_older = self.rejects_older.saturating_add(1);
                return FloodAcceptOutcome::Older;
            }
            if ver == seen {
                self.rejects_duplicate = self.rejects_duplicate.saturating_add(1);
                return FloodAcceptOutcome::Duplicate;
            }
            self.highest_seen
                .insert(map_key.clone(), (boot_epoch, seq, now_raw_ns));
            self.by_key.insert(map_key, (value, now_raw_ns));
            self.gen = self.gen.wrapping_add(1);
            return FloodAcceptOutcome::Accepted;
        }

        if self.highest_seen.len() >= self.max_entries && !self.try_evict_one_dead_lru(now_raw_ns) {
            self.rejects_capacity = self.rejects_capacity.saturating_add(1);
            return FloodAcceptOutcome::CapacityRejected;
        }
        self.highest_seen
            .insert(map_key.clone(), (boot_epoch, seq, now_raw_ns));
        self.by_key.insert(map_key, (value, now_raw_ns));
        self.gen = self.gen.wrapping_add(1);
        FloodAcceptOutcome::Accepted
    }

    /// Dead-only LRU eviction at capacity (throttled to <= 1 failed scan/s).
    /// Only considers keys absent from `by_key` whose `last_accept_raw_ns` is at least `3 * ttl_ns` old.
    fn try_evict_one_dead_lru(&mut self, now_raw_ns: i64) -> bool {
        if self.evict_after_ns.is_none() {
            return false;
        }
        if self.last_cap_sweep_raw_ns != i64::MIN
            && now_raw_ns.saturating_sub(self.last_cap_sweep_raw_ns) < 1_000_000_000
        {
            return false;
        }
        let min_dead_ns = self.ttl_ns.saturating_mul(3);
        let candidate = self
            .highest_seen
            .iter()
            .filter(|(k, &(_, _, last_accept))| {
                !self.by_key.contains_key(*k)
                    && now_raw_ns.saturating_sub(last_accept) >= min_dead_ns
            })
            .min_by_key(|(_, &(_, _, last_accept))| last_accept)
            .map(|(k, _)| k.clone());
        if let Some(victim) = candidate {
            self.highest_seen.remove(&victim);
            self.evictions_capacity = self.evictions_capacity.saturating_add(1);
            self.gen = self.gen.wrapping_add(1);
            true
        } else {
            self.last_cap_sweep_raw_ns = now_raw_ns;
            false
        }
    }

    pub fn expire(&mut self, now_raw_ns: i64) {
        let before = self.by_key.len();
        self.by_key
            .retain(|_, (_, rx_ns)| now_raw_ns.saturating_sub(*rx_ns) <= self.ttl_ns);
        if self.by_key.len() != before {
            self.gen = self.gen.wrapping_add(1);
        }
    }

    /// Removes all live entries and replay-tracking watermarks belonging to `origin`
    /// (used on registry revocation reload, W5 #6).
    pub fn purge_origin(&mut self, origin: NodeId) {
        let before_live = self.by_key.len();
        let before_ver = self.highest_seen.len();
        self.by_key.retain(|(o, _), _| *o != origin);
        self.highest_seen.retain(|(o, _), _| *o != origin);
        if self.by_key.len() != before_live || self.highest_seen.len() != before_ver {
            self.gen = self.gen.wrapping_add(1);
        }
    }

    /// Evicts dead `highest_seen` keys that have no live value and have not received an accepted
    /// update within `evict_after_ns`. Never evicts live keys.
    pub fn evict_silent(&mut self, now_raw_ns: i64) -> usize {
        let Some(evict_after_ns) = self.evict_after_ns else {
            return 0;
        };
        let before = self.highest_seen.len();
        let by_key = &self.by_key;
        self.highest_seen.retain(|k, &mut (_, _, last_accept)| {
            by_key.contains_key(k) || now_raw_ns.saturating_sub(last_accept) < evict_after_ns
        });
        let removed = before.saturating_sub(self.highest_seen.len());
        if removed > 0 {
            self.evictions_silence = self.evictions_silence.saturating_add(removed as u64);
            self.gen = self.gen.wrapping_add(1);
        }
        removed
    }

    pub fn get(&self, origin: NodeId, key: &K) -> Option<&V> {
        self.by_key.get(&(origin, key.clone())).map(|(v, _)| v)
    }

    /// `(boot_epoch, seq)` of the newest accepted version of `(origin, key)`, live or expired.
    pub fn version(&self, origin: NodeId, key: &K) -> Option<(u64, u64)> {
        self.highest_seen
            .get(&(origin, key.clone()))
            .map(|&(boot_epoch, seq, _)| (boot_epoch, seq))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(NodeId, K), &V)> {
        self.by_key.iter().map(|(k, (v, _))| (k, v))
    }

    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    pub fn versions_len(&self) -> usize {
        self.highest_seen.len()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flood_db_orders_versions_rejects_expired_replay_and_caps_entries() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut db = FloodDb::<u8, u32>::new(10, 2);

        assert_eq!(
            db.accept_detailed(n1, 128, 1, 1, 100, 0),
            FloodAcceptOutcome::Accepted
        );
        assert_eq!(
            db.accept_detailed(n1, 128, 1, 1, 101, 1_000_000_000),
            FloodAcceptOutcome::Duplicate
        );
        assert_eq!(
            db.accept_detailed(n1, 128, 0, 99, 102, 2_000_000_000),
            FloodAcceptOutcome::Older
        );
        assert_eq!(db.get(n1, &128), Some(&100));

        assert!(db.accept(n1, 128, 1, 2, 200, 2_000_000_000));
        assert_eq!(db.get(n1, &128), Some(&200));

        // Expire active value, verify replay of <= (1, 2) stays rejected.
        db.expire(20_000_000_000);
        assert!(db.is_empty());
        assert!(!db.accept(n1, 128, 1, 2, 201, 20_000_000_000));
        assert!(db.accept(n1, 128, 2, 1, 300, 20_000_000_000));

        // Enforce max_entries = 2 across distinct keys (legacy evict_after_s=0 never evicts).
        assert!(db.accept(n2, 128, 1, 1, 400, 20_000_000_000));
        assert_eq!(
            db.accept_detailed(n2, 129, 1, 1, 500, 20_000_000_000),
            FloodAcceptOutcome::CapacityRejected
        );
        assert_eq!(db.len(), 2);
        assert_eq!(db.rejects_duplicate, 2);
        assert_eq!(db.rejects_older, 1);
        assert_eq!(db.rejects_capacity, 1);
    }

    #[test]
    fn flood_db_silence_eviction_and_dead_only_lru_preserve_live_keys() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let sec = 1_000_000_000i64;
        let mut db = FloodDb::<u8, u32>::with_eviction(10, 2, 120);

        assert!(db.accept(n1, 1, 100, 1, 10, 0));
        assert!(db.accept(n2, 1, 100, 1, 20, 5 * sec));

        // Both live -> at capacity, n3 must be rejected (live keys never evicted).
        assert_eq!(
            db.accept_detailed(n3, 1, 100, 1, 30, 6 * sec),
            FloodAcceptOutcome::CapacityRejected
        );

        // Expire n1 (still refreshing n2 so n2 remains live).
        assert!(db.accept(n2, 1, 100, 2, 21, 35 * sec));
        db.expire(35 * sec);
        assert_eq!(db.len(), 1);
        assert_eq!(db.versions_len(), 2);

        // At 35s >= 3*10s dead window for n1, capacity fallback evicts dead n1 and admits n3.
        assert_eq!(
            db.accept_detailed(n3, 1, 100, 1, 30, 35 * sec),
            FloodAcceptOutcome::Accepted
        );
        assert_eq!(db.evictions_capacity, 1);
        assert_eq!(db.get(n2, &1), Some(&21));
        assert_eq!(db.get(n3, &1), Some(&30));

        // Let n3 expire and go silent past 120s while n2 keeps refreshing -> silence sweep evicts only n3.
        assert!(db.accept(n2, 1, 100, 3, 22, 160 * sec));
        db.expire(160 * sec);
        let evicted = db.evict_silent(160 * sec);
        assert_eq!(evicted, 1);
        assert_eq!(db.evictions_silence, 1);
        assert_eq!(db.versions_len(), 1);
        assert_eq!(db.get(n2, &1), Some(&22));

        // Epoch regression recovery (I5): rejected lower-epoch frame never refreshes last_accept.
        assert_eq!(
            db.accept_detailed(n2, 1, 99, 1, 23, 250 * sec),
            FloodAcceptOutcome::Older
        );
        db.expire(290 * sec);
        assert_eq!(db.evict_silent(290 * sec), 1);
        assert!(db.accept(n2, 1, 99, 1, 23, 291 * sec));
    }
}
