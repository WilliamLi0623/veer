use std::collections::BTreeMap;
use te_common::{EdgeLsaEntry, EdgeLsaPacket, NodeId};

#[derive(Debug, Clone)]
pub struct StoredLsa {
    pub packet: EdgeLsaPacket,
    pub received_raw_ns: i64,
}

/// Sequence-number-based (wall-clock-free!) LSA database with strict TTL aging.
#[derive(Debug, Default)]
pub struct LsaDb {
    by_origin: BTreeMap<NodeId, StoredLsa>,
    ttl_ns: i64,
}

impl LsaDb {
    pub fn new(ttl_s: u64) -> Self {
        Self {
            by_origin: BTreeMap::new(),
            ttl_ns: (ttl_s as i64).saturating_mul(1_000_000_000),
        }
    }

    /// Inserts `lsa` if newer by `(boot_epoch, lsa_seq)`. Returns true if accepted (and should be flooded).
    pub fn accept(&mut self, lsa: EdgeLsaPacket, now_raw_ns: i64) -> bool {
        if let Some(existing) = self.by_origin.get(&lsa.origin) {
            if existing.packet.boot_epoch == lsa.boot_epoch
                && lsa.lsa_seq <= existing.packet.lsa_seq
            {
                return false;
            }
        }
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

    pub fn all_entries(&self) -> impl Iterator<Item = (NodeId, &EdgeLsaEntry)> {
        self.by_origin
            .values()
            .flat_map(|s| s.packet.entries.iter().map(move |e| (s.packet.origin, e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsa_accepts_higher_seq_and_epoch_change_and_ages() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let l1 = EdgeLsaPacket {
            origin: n1,
            boot_epoch: 1,
            lsa_seq: 5,
            ttl: 4,
            entries: vec![],
        };
        assert!(db.accept(l1.clone(), 0));
        assert!(!db.accept(l1.clone(), 1_000)); // duplicate

        let mut l2 = l1.clone();
        l2.lsa_seq = 4;
        assert!(!db.accept(l2, 2_000)); // stale

        let mut l3 = l1.clone();
        l3.boot_epoch = 2;
        l3.lsa_seq = 1;
        assert!(db.accept(l3, 3_000)); // restart epoch resets seq space

        db.expire(14_000_000_000);
        assert_eq!(db.all_entries().count(), 0);
        assert!(db.by_origin.is_empty());
    }
}
