// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::types::NodeId;
use std::collections::BTreeMap;

/// Bounded, strictly ordered `(boot_epoch, seq)` flood database shared by Flex-Algo,
/// EdgeAttr, EndpointObserve, and PunchCoord control-plane messages.
/// Tracks `highest_seen` independently of TTL expiry so stale or replayed versions
/// are always rejected even after entries expire.
#[derive(Debug, Clone)]
pub struct FloodDb<K: Ord, V> {
    by_key: BTreeMap<(NodeId, K), (V, i64)>,
    highest_seen: BTreeMap<(NodeId, K), (u64, u64)>,
    ttl_ns: i64,
    max_entries: usize,
}

impl<K: Ord + Clone, V> FloodDb<K, V> {
    pub fn new(ttl_s: u64, max_entries: usize) -> Self {
        Self {
            by_key: BTreeMap::new(),
            highest_seen: BTreeMap::new(),
            ttl_ns: (ttl_s as i64).saturating_mul(1_000_000_000),
            max_entries,
        }
    }

    /// Accepts `(origin, key, value)` iff `(boot_epoch, seq)` is strictly newer than any
    /// previously seen version for `(origin, key)`. Rejects unseen keys once `max_entries` is hit.
    pub fn accept(
        &mut self,
        origin: NodeId,
        key: K,
        boot_epoch: u64,
        seq: u64,
        value: V,
        now_raw_ns: i64,
    ) -> bool {
        let map_key = (origin, key);
        if !self.highest_seen.contains_key(&map_key) && self.highest_seen.len() >= self.max_entries {
            return false;
        }
        let ver = (boot_epoch, seq);
        if self.highest_seen.get(&map_key).is_some_and(|&seen| ver <= seen) {
            return false;
        }
        self.highest_seen.insert(map_key.clone(), ver);
        self.by_key.insert(map_key, (value, now_raw_ns));
        true
    }

    pub fn expire(&mut self, now_raw_ns: i64) {
        self.by_key
            .retain(|_, (_, rx_ns)| now_raw_ns.saturating_sub(*rx_ns) <= self.ttl_ns);
    }

    pub fn get(&self, origin: NodeId, key: &K) -> Option<&V> {
        self.by_key.get(&(origin, key.clone())).map(|(v, _)| v)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(NodeId, K), &V)> {
        self.by_key.iter().map(|(k, (v, _))| (k, v))
    }

    pub fn len(&self) -> usize {
        self.by_key.len()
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

        assert!(db.accept(n1, 128, 1, 1, 100, 0));
        assert!(!db.accept(n1, 128, 1, 1, 101, 1_000_000_000));
        assert!(!db.accept(n1, 128, 0, 99, 102, 2_000_000_000));
        assert_eq!(db.get(n1, &128), Some(&100));

        assert!(db.accept(n1, 128, 1, 2, 200, 2_000_000_000));
        assert_eq!(db.get(n1, &128), Some(&200));

        // Expire active value, verify replay of <= (1, 2) stays rejected.
        db.expire(20_000_000_000);
        assert!(db.is_empty());
        assert!(!db.accept(n1, 128, 1, 2, 201, 20_000_000_000));
        assert!(db.accept(n1, 128, 2, 1, 300, 20_000_000_000));

        // Enforce max_entries = 2 across distinct keys.
        assert!(db.accept(n2, 128, 1, 1, 400, 20_000_000_000));
        assert!(!db.accept(n2, 129, 1, 1, 500, 20_000_000_000));
        assert_eq!(db.len(), 2);
    }
}
