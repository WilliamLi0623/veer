// SPDX-License-Identifier: MIT OR Apache-2.0
use std::collections::BTreeMap;
use te_common::{EdgeLsaPacket, NodeId};

pub const MAX_LSA_ORIGINS: usize = 256;

#[derive(Debug, Clone)]
pub struct StoredLsa {
    pub packet: EdgeLsaPacket,
    pub received_raw_ns: i64,
}

/// Strictly ordered `(boot_epoch, lsa_seq)` fragmented LSA database (Mythos Stage 1 C3/M5 + Stage 6 P2-3).
/// Supports multi-fragment LSAs (> 16 adjacencies per node) while remaining backward-compatible with
/// single-packet `frag_cnt == 0 | 1` v2 LSAs. Never accepts a lower `boot_epoch`.
#[derive(Debug, Default)]
pub struct LsaDb {
    by_origin_frag: BTreeMap<(NodeId, u8), StoredLsa>,
    /// Tracks `(boot_epoch, lsa_seq, frag_cnt, seen_frag_bitmap)` independently of TTL expiry (P1-2).
    highest_seen_epoch: BTreeMap<NodeId, (u64, u64, u8, [u64; 4])>,
    ttl_ns: i64,
}

impl LsaDb {
    pub fn new(ttl_s: u64) -> Self {
        Self {
            by_origin_frag: BTreeMap::new(),
            highest_seen_epoch: BTreeMap::new(),
            ttl_ns: (ttl_s as i64).saturating_mul(1_000_000_000),
        }
    }

    /// Inserts `lsa` if `(boot_epoch, lsa_seq)` is strictly newer, OR if it is an unseen
    /// fragment of the current `(boot_epoch, lsa_seq)`.
    pub fn accept(&mut self, lsa: EdgeLsaPacket, now_raw_ns: i64) -> bool {
        if !self.highest_seen_epoch.contains_key(&lsa.origin)
            && self.highest_seen_epoch.len() >= MAX_LSA_ORIGINS
        {
            return false;
        }
        let fcnt = lsa.frag_cnt.max(1);
        let fidx = if fcnt == 1 { 0 } else { lsa.frag_idx };
        if fidx >= fcnt {
            return false;
        }
        let incoming_ver = (lsa.boot_epoch, lsa.lsa_seq);
        let word = (fidx / 64) as usize;
        let bit = 1u64 << (fidx % 64);
        let mut bitmap = [0u64; 4];
        if let Some(&(seen_ep, seen_seq, seen_fcnt, seen_bm)) = self.highest_seen_epoch.get(&lsa.origin) {
            let seen_ver = (seen_ep, seen_seq);
            if incoming_ver < seen_ver {
                return false;
            }
            if incoming_ver == seen_ver {
                if fcnt != seen_fcnt || (seen_bm[word] & bit) != 0 {
                    return false;
                }
                bitmap = seen_bm;
            } else {
                // Strictly newer version: drop stale trailing fragments from older count.
                let origin = lsa.origin;
                self.by_origin_frag
                    .retain(|&(o, idx), _| o != origin || idx < fcnt);
            }
        }
        bitmap[word] |= bit;
        self.highest_seen_epoch
            .insert(lsa.origin, (lsa.boot_epoch, lsa.lsa_seq, fcnt, bitmap));
        self.by_origin_frag.insert(
            (lsa.origin, fidx),
            StoredLsa {
                packet: lsa,
                received_raw_ns: now_raw_ns,
            },
        );
        true
    }

    pub fn expire(&mut self, now_raw_ns: i64) {
        self.by_origin_frag
            .retain(|_, s| now_raw_ns.saturating_sub(s.received_raw_ns) <= self.ttl_ns);
    }

    pub fn all_entries(&self) -> impl Iterator<Item = (NodeId, &te_common::EdgeLsaEntry)> {
        self.by_origin_frag
            .values()
            .flat_map(|s| s.packet.entries.iter().map(move |e| (s.packet.origin, e)))
    }

    /// Returns the previous clock-free excursion (`raw_offset_ns - baseline_offset_ns`)
    /// advertised by `origin` for `peer_id`, if present across active fragments.
    pub fn prev_entry_excursion_ns(&self, origin: NodeId, peer_id: NodeId) -> Option<i128> {
        for (_, stored) in self.by_origin_frag.range((origin, 0)..=(origin, u8::MAX)) {
            if let Some(e) = stored.packet.entries.iter().find(|e| e.peer_id == peer_id) {
                return Some(e.raw_offset_ns as i128 - e.baseline_offset_ns as i128);
            }
        }
        None
    }

    pub fn current_epoch(&self, node: NodeId) -> Option<u64> {
        self.highest_seen_epoch.get(&node).map(|&(ep, _, _, _)| ep)
    }

    /// Returns the capability bitmask (`buf[7]`) advertised by active LSA fragments of `node`.
    pub fn origin_caps(&self, node: NodeId) -> u8 {
        self.by_origin_frag
            .values()
            .find(|s| s.packet.origin == node)
            .map(|s| s.packet.caps)
            .unwrap_or(0)
    }

    /// Returns `true` iff at least one active origin exists and every active origin advertises
    /// all bits in `cap_mask` (prevents enabling v0.2 control-plane features over v0.1 relays).
    pub fn all_origins_support(&self, cap_mask: u8) -> bool {
        let mut seen_any = false;
        for s in self.by_origin_frag.values() {
            seen_any = true;
            if (s.packet.caps & cap_mask) != cap_mask {
                return false;
            }
        }
        seen_any
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use te_common::EdgeLsaEntry;

    fn mk_entry(pid: u16) -> EdgeLsaEntry {
        EdgeLsaEntry {
            peer_id: NodeId::new(pid).unwrap(),
            flags: 0,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 11_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 900,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 20_000,
        }
    }

    #[test]
    fn lsa_rejects_old_epoch_replay_even_after_expiry() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let l_old = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 5,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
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
        assert!(db.by_origin_frag.is_empty());
        assert!(!db.accept(l_old, 21_000_000_000));
    }

    #[test]
    fn lsa_db_reassembles_multi_fragment_and_prunes_shrunk_tail() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let f0 = EdgeLsaPacket {
            origin: n1,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 2,
            caps: 0,
            entries: (2u16..=17u16).map(mk_entry).collect(),
        };
        let f1 = EdgeLsaPacket {
            origin: n1,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 1,
            frag_idx: 1,
            frag_cnt: 2,
            caps: 0,
            entries: (18u16..=21u16).map(mk_entry).collect(),
        };
        assert!(db.accept(f0, 0));
        assert!(db.accept(f1.clone(), 100));
        assert!(!db.accept(f1, 200)); // duplicate fragment rejected
        assert_eq!(db.all_entries().count(), 20);

        // Newer unfragmented LSA must prune old frag 1!
        let f_new = EdgeLsaPacket {
            origin: n1,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 2,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(2)],
        };
        assert!(db.accept(f_new, 300));
        assert_eq!(db.all_entries().count(), 1);
    }

    #[test]
    fn lsa_rejects_same_version_replay_after_expiry() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let single = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 200,
            lsa_seq: 5,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(2)],
        };
        assert!(db.accept(single.clone(), 0));
        db.expire(11_000_000_000);
        assert!(db.all_entries().next().is_none());
        // Replay of exact same (boot_epoch, lsa_seq) after expiry must be rejected (P1-2).
        assert!(!db.accept(single, 12_000_000_000));

        // Multi-fragment: unseen frag 1 accepted, already-seen frag 0 rejected after expiry.
        let n2 = NodeId::new(2).unwrap();
        let f0 = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 200,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 2,
            caps: 0,
            entries: vec![mk_entry(3)],
        };
        let f1 = EdgeLsaPacket {
            frag_idx: 1,
            entries: vec![mk_entry(4)],
            ..f0.clone()
        };
        assert!(db.accept(f0.clone(), 0));
        db.expire(11_000_000_000);
        assert!(!db.accept(f0, 12_000_000_000));
        assert!(db.accept(f1, 12_000_000_000));
    }

    #[test]
    fn capability_gating_detects_mixed_cluster() {
        use te_common::LSA_CAP_FLEX_ALGO;
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        assert!(!db.all_origins_support(LSA_CAP_FLEX_ALGO));

        let l1 = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 1,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: LSA_CAP_FLEX_ALGO,
            entries: vec![],
        };
        assert!(db.accept(l1, 0));
        assert_eq!(db.origin_caps(n1), LSA_CAP_FLEX_ALGO);
        assert!(db.all_origins_support(LSA_CAP_FLEX_ALGO));

        // Introducing a v0.1 node (caps = 0) gates off cluster-wide feature enablement.
        let l2 = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 1,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![],
        };
        assert!(db.accept(l2, 0));
        assert_eq!(db.origin_caps(n2), 0);
        assert!(!db.all_origins_support(LSA_CAP_FLEX_ALGO));
    }

    #[test]
    fn prev_entry_excursion_ns_handles_single_multi_frag_and_missing() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
        assert_eq!(db.prev_entry_excursion_ns(n1, n2), None);

        let mut e2 = mk_entry(2);
        e2.raw_offset_ns = 35_000_000;
        e2.baseline_offset_ns = 10_000_000;
        let mut e3 = mk_entry(3);
        e3.raw_offset_ns = 8_000_000;
        e3.baseline_offset_ns = 10_000_000;

        let f0 = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 10,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 2,
            caps: 0,
            entries: vec![e2],
        };
        let f1 = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 10,
            lsa_seq: 1,
            frag_idx: 1,
            frag_cnt: 2,
            caps: 0,
            entries: vec![e3],
        };
        assert!(db.accept(f0, 0));
        assert!(db.accept(f1, 100));
        assert_eq!(db.prev_entry_excursion_ns(n1, n2), Some(25_000_000));
        assert_eq!(db.prev_entry_excursion_ns(n1, n3), Some(-2_000_000));
        assert_eq!(db.prev_entry_excursion_ns(n1, n4), None);
        assert_eq!(db.prev_entry_excursion_ns(n2, n3), None);
    }
}
