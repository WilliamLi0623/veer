use std::collections::{BTreeMap, VecDeque};
use te_common::{EdgeLsaPacket, NodeId};

pub const MAX_LSA_ORIGINS: usize = 64;

#[derive(Debug, Clone)]
pub struct StoredLsa {
    pub packet: EdgeLsaPacket,
    pub received_raw_ns: i64,
}

/// Strictly ordered `(boot_epoch, lsa_seq)` LSA database (Mythos Stage 1 C3 & M5).
/// Never accepts a lower `boot_epoch`, preventing indefinite replay attacks!
#[derive(Debug, Default)]
pub struct LsaDb {
    by_origin: BTreeMap<NodeId, StoredLsa>,
    highest_seen_epoch: BTreeMap<NodeId, (u64, u64)>, // (epoch, seq) remembered even after expiry
    ttl_ns: i64,
}

impl LsaDb {
    pub fn new(ttl_s: u64) -> Self {
        Self {
            by_origin: BTreeMap::new(),
            highest_seen_epoch: BTreeMap::new(),
            ttl_ns: (ttl_s as i64).saturating_mul(1_000_000_000),
        }
    }

    /// Inserts `lsa` only if `(boot_epoch, lsa_seq)` is strictly greater than previously seen.
    pub fn accept(&mut self, lsa: EdgeLsaPacket, now_raw_ns: i64) -> bool {
        if !self.highest_seen_epoch.contains_key(&lsa.origin)
            && self.highest_seen_epoch.len() >= MAX_LSA_ORIGINS
        {
            return false;
        }
        if let Some(&(seen_ep, seen_seq)) = self.highest_seen_epoch.get(&lsa.origin) {
            if (lsa.boot_epoch, lsa.lsa_seq) <= (seen_ep, seen_seq) {
                return false;
            }
        }
        self.highest_seen_epoch
            .insert(lsa.origin, (lsa.boot_epoch, lsa.lsa_seq));
        self.by_origin.insert(
            lsa.origin,
            StoredLsa {
                packet: lsa,
                received_raw_ns: now_raw_ns,
            },
        );
        true
    }

    pub fn expire(&mut self, now_raw_ns: i64) {
        self.by_origin
            .retain(|_, s| now_raw_ns.saturating_sub(s.received_raw_ns) <= self.ttl_ns);
    }

    pub fn all_entries(&self) -> impl Iterator<Item = (NodeId, &te_common::EdgeLsaEntry)> {
        self.by_origin
            .values()
            .flat_map(|s| s.packet.entries.iter().map(move |e| (s.packet.origin, e)))
    }

    pub fn current_epoch(&self, node: NodeId) -> Option<u64> {
        self.highest_seen_epoch.get(&node).map(|&(ep, _)| ep)
    }
}

/// Optional small ring for logging/diagnostics if needed.
#[allow(dead_code)]
pub fn _touch(_: VecDeque<u8>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsa_rejects_old_epoch_replay_even_after_expiry() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let l_old = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 5,
            entries: vec![],
        };
        assert!(db.accept(l_old.clone(), 0));
        assert!(!db.accept(l_old.clone(), 1_000)); // duplicate

        let mut l_new = l_old.clone();
        l_new.boot_epoch = 200;
        l_new.lsa_seq = 1;
        assert!(db.accept(l_new, 2_000)); // strictly higher epoch

        // Replaying old epoch must be REJECTED forever!
        assert!(!db.accept(l_old.clone(), 3_000));

        // Even after TTL expiry, old epoch stays rejected!
        db.expire(20_000_000_000);
        assert!(db.by_origin.is_empty());
        assert!(!db.accept(l_old, 21_000_000_000));
    }
}
