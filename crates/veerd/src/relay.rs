// SPDX-License-Identifier: MIT OR Apache-2.0
//! Unified demand-driven flood relay policy (`RelayPolicy`, `RelayView`, `select_relay_peers`).
//!
//! Unilaterally reduces full-mesh flooding copies from `d^2` (blind) to `d * (1 + rho)`
//! without any wire-format or capability changes (`PROTOCOL_VERSION = 2` unchanged).
//! - Unknown or unhealthy direct edge `O -> Y` always falls back to relaying to `Y`.
//! - Urgent failure/delay-jump frames and NAT hole-punching frames are always relayed blind.
//! - Flex-Algo consistency frames (`FlexAlgo`, `EdgeAttr`) use `min(rho + 1, 8)`.

use std::collections::BTreeMap;
use veer_common::limits::RELAY_LOSSY_PPM;
use veer_common::{
    AdjConfig, EdgeLsaEntry, EdgeLsaPacket, EdgeTransportPacket, NodeId, RelayMode,
    EDGE_TX_FLAG_DOWN, LSA_FLAG_IFACE_DOWN, LSA_FLAG_LINK_DOWN,
};
use veer_probe::lsa::LsaDb;

use crate::transport_runtime::EdgeTransportDb;

/// Semantic relay class of a received control-plane frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayClass {
    /// Newly down edge / transport or `>= 20 ms` excursion jump: always relayed blind.
    Urgent,
    /// Routine `EdgeLsa` or `EdgeTransport` telemetry update: uses `rho`.
    Telemetry,
    /// `FlexAlgo` or `EdgeAttr` consistency frame: uses `min(rho + 1, 8)`.
    FlexConsistency,
    /// `EndpointObserve` or `PunchCoord`: rare and needed when direct links are broken; always blind.
    NatSignal,
}

/// Per-target relay outcome (maps 1:1 to `te_flood_relay_frames_total{kind,decision}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum RelayDecision {
    Blind = 0,
    Urgent = 1,
    Fallback = 2,
    Designated = 3,
    Pruned = 4,
}

impl RelayDecision {
    #[inline]
    pub(crate) const fn should_send(self) -> bool {
        !matches!(self, Self::Pruned)
    }
}

/// Configured relay policy for a `veerd` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelayPolicy {
    pub(crate) mode: RelayMode,
    pub(crate) rho: u8,
}

/// Directed edge health in `RelayView` (packed 2 bits per directed edge `a -> b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum EdgeHealth {
    Unknown = 0,
    Unhealthy = 1,
    Healthy = 2,
}

impl EdgeHealth {
    #[inline]
    const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            1 => Self::Unhealthy,
            2 => Self::Healthy,
            _ => Self::Unknown,
        }
    }
}

/// Compact 2-bit directed-edge health matrix rebuilt from `LsaDb` + local `last_sent_entries`.
/// At `N = 256` nodes, the matrix uses at most `256 * 256 / 4 = 16 KiB`.
#[derive(Debug, Clone, Default)]
pub(crate) struct RelayView {
    nodes: Vec<NodeId>,
    index: BTreeMap<NodeId, usize>,
    /// 2 bits per `(a_idx * n + b_idx)` directed edge `a -> b`.
    matrix: Vec<u8>,
}

impl RelayView {
    /// Rebuilds the directed health matrix from `lsa_db` and the local node's `last_sent_entries`
    /// (matching what remote peers see for edges terminating at `me`).
    pub(crate) fn rebuild(
        &mut self,
        me: NodeId,
        last_sent_entries: &[EdgeLsaEntry],
        lsa_db: &LsaDb,
    ) {
        self.nodes.clear();
        self.index.clear();
        self.matrix.clear();

        self.insert_node(me);
        for e in last_sent_entries {
            self.insert_node(e.peer_id);
        }
        for (origin, e) in lsa_db.all_entries() {
            self.insert_node(origin);
            self.insert_node(e.peer_id);
        }
        self.nodes.sort_unstable();
        self.nodes.dedup();
        // Bound RelayView matrix memory (<= 64 KiB at 512 nodes); if an anomalous/spoofed
        // peer_id set exceeds the cap, clear the view so demand relay safely falls back to blind.
        const MAX_RELAY_VIEW_NODES: usize = 512;
        if self.nodes.len() > MAX_RELAY_VIEW_NODES {
            self.nodes.clear();
            return;
        }
        for (idx, &nid) in self.nodes.iter().enumerate() {
            self.index.insert(nid, idx);
        }

        let n = self.nodes.len();
        let total_cells = n.saturating_mul(n);
        self.matrix.resize(total_cells.div_ceil(4), 0);

        let down_mask = LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;

        // Remote origins' LSAs describe incoming edges `entry.peer_id -> origin`.
        // When an origin reports local `IFACE_DOWN` toward a peer, both directions fail, so
        // proactively mark `origin -> entry.peer_id` Unhealthy before the peer's own LSA arrives.
        for (origin, e) in lsa_db.all_entries() {
            if origin == me {
                continue;
            }
            let h = classify_entry_health(e, lsa_db, down_mask);
            self.set_health(e.peer_id, origin, h);
            if (e.flags & LSA_FLAG_IFACE_DOWN) != 0 {
                self.set_health(origin, e.peer_id, EdgeHealth::Unhealthy);
            }
        }
        // Local node's incoming edges use `last_sent_entries` (identical to what other nodes hold).
        for e in last_sent_entries {
            let h = classify_entry_health(e, lsa_db, down_mask);
            self.set_health(e.peer_id, me, h);
            if (e.flags & LSA_FLAG_IFACE_DOWN) != 0 {
                self.set_health(me, e.peer_id, EdgeHealth::Unhealthy);
            }
        }
    }

    fn insert_node(&mut self, n: NodeId) {
        self.nodes.push(n);
    }

    #[inline]
    fn set_health(&mut self, a: NodeId, b: NodeId, h: EdgeHealth) {
        let (Some(&ai), Some(&bi)) = (self.index.get(&a), self.index.get(&b)) else {
            return;
        };
        let n = self.nodes.len();
        let cell = ai * n + bi;
        let byte_idx = cell >> 2;
        let shift = (cell & 3) * 2;
        let mask = !(0b11u8 << shift);
        self.matrix[byte_idx] = (self.matrix[byte_idx] & mask) | ((h as u8) << shift);
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn health(&self, a: NodeId, b: NodeId) -> EdgeHealth {
        let (Some(&ai), Some(&bi)) = (self.index.get(&a), self.index.get(&b)) else {
            return EdgeHealth::Unknown;
        };
        self.health_idx(ai, bi)
    }

    #[inline]
    fn health_idx(&self, ai: usize, bi: usize) -> EdgeHealth {
        let n = self.nodes.len();
        let cell = ai * n + bi;
        let byte_idx = cell >> 2;
        let shift = (cell & 3) * 2;
        EdgeHealth::from_bits(self.matrix[byte_idx] >> shift)
    }
}

#[inline]
fn classify_entry_health(e: &EdgeLsaEntry, lsa_db: &LsaDb, down_mask: u16) -> EdgeHealth {
    if let Some(cur_ep) = lsa_db.current_epoch(e.peer_id) {
        if e.peer_epoch < cur_ep {
            return EdgeHealth::Unknown;
        }
    }
    if (e.flags & down_mask) != 0 || e.loss_short_ppm >= RELAY_LOSSY_PPM {
        EdgeHealth::Unhealthy
    } else {
        EdgeHealth::Healthy
    }
}

/// Deterministic zero-clock SplitMix64 mixer for relay ranking.
#[inline]
pub(crate) const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
pub(crate) const fn relay_rank_key(
    origin_epoch: u64,
    origin: NodeId,
    target: NodeId,
    candidate: NodeId,
) -> (u64, NodeId) {
    let seed = origin_epoch
        ^ ((origin.get() as u64) << 32)
        ^ ((target.get() as u64) << 16)
        ^ (candidate.get() as u64);
    (splitmix64(seed), candidate)
}

/// Evaluates `EdgeLsa` urgency BEFORE `lsa_db.accept_detailed()` against the prior LSDB state.
/// Returns `true` iff any entry newly gained `LINK_DOWN`/`IFACE_DOWN` (including a missing prior
/// entry carrying down flags) OR `has_delay_jump` is true. Persistently-down refreshes return `false`.
pub(crate) fn is_edge_lsa_urgent(
    lsa: &EdgeLsaPacket,
    lsa_db: &LsaDb,
    has_delay_jump: bool,
) -> bool {
    if has_delay_jump {
        return true;
    }
    let down_mask = LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;
    lsa.entries.iter().any(|e| {
        if (e.flags & down_mask) == 0 {
            return false;
        }
        let prev = lsa_db.prev_entry_flags(lsa.origin, e.peer_id).unwrap_or(0);
        (prev & down_mask) == 0
    })
}

/// Evaluates `EdgeTransport` urgency BEFORE `edge_tx_db.accept_detailed()` against prior state.
/// Returns `true` iff any transport metric newly gained `EDGE_TX_FLAG_DOWN`.
pub(crate) fn is_edge_transport_urgent(
    et: &EdgeTransportPacket,
    edge_tx_db: &EdgeTransportDb,
) -> bool {
    et.entries.iter().any(|e| {
        e.transports.iter().any(|m| {
            if (m.flags & EDGE_TX_FLAG_DOWN) == 0 {
                return false;
            }
            let prev = edge_tx_db
                .prev_tx_flags(et.origin, e.peer_id, m.tx_id)
                .unwrap_or(0);
            (prev & EDGE_TX_FLAG_DOWN) == 0
        })
    })
}

/// Decides relay actions for all eligible neighbor adjacencies (`Y != from_peer && Y != origin`).
/// Returns `(adj_index, RelayDecision)` pairs (including `Pruned` entries for telemetry accounting).
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_relay_peers(
    policy: RelayPolicy,
    view: &RelayView,
    me: NodeId,
    origin: NodeId,
    from_peer: NodeId,
    origin_epoch: u64,
    class: RelayClass,
    adjs: &[AdjConfig],
) -> Vec<(usize, RelayDecision)> {
    let mut out = Vec::with_capacity(adjs.len());
    let rho_eff = match class {
        RelayClass::FlexConsistency => (policy.rho as usize).saturating_add(1).min(8),
        _ => policy.rho as usize,
    };

    let oi_opt = view.index.get(&origin).copied();
    let mi_opt = view.index.get(&me).copied();
    let origin_to_me_healthy = match (oi_opt, mi_opt) {
        (Some(oi), Some(mi)) => view.health_idx(oi, mi) == EdgeHealth::Healthy,
        _ => false,
    };

    for (idx, adj) in adjs.iter().enumerate() {
        let target = adj.peer_id;
        if target == from_peer || target == origin {
            continue;
        }
        if policy.mode == RelayMode::Blind {
            out.push((idx, RelayDecision::Blind));
            continue;
        }
        match class {
            RelayClass::Urgent => {
                out.push((idx, RelayDecision::Urgent));
                continue;
            }
            RelayClass::NatSignal => {
                out.push((idx, RelayDecision::Blind));
                continue;
            }
            RelayClass::Telemetry | RelayClass::FlexConsistency => {}
        }

        // Check direct edge `origin -> target`. Any non-Healthy status (Unknown or Unhealthy)
        // triggers unconditional Fallback relay (guarantees R1 lossless equivalence & R4 warm-up).
        let ti_opt = view.index.get(&target).copied();
        let direct_healthy = match (oi_opt, ti_opt) {
            (Some(oi), Some(ti)) => view.health_idx(oi, ti) == EdgeHealth::Healthy,
            _ => false,
        };
        if !direct_healthy {
            out.push((idx, RelayDecision::Fallback));
            continue;
        }
        if rho_eff == 0 {
            out.push((idx, RelayDecision::Pruned));
            continue;
        }
        // `me` can only be in Cand = { Z : health(O->Z)==Healthy && health(Z->Y)==Healthy }
        // if both `O->me` and `me->Y` are Healthy.
        let (Some(oi), Some(mi), Some(ti)) = (oi_opt, mi_opt, ti_opt) else {
            out.push((idx, RelayDecision::Pruned));
            continue;
        };
        if !origin_to_me_healthy || view.health_idx(mi, ti) != EdgeHealth::Healthy {
            out.push((idx, RelayDecision::Pruned));
            continue;
        }

        // Count how many other healthy candidates Z rank strictly before `me`.
        let my_key = relay_rank_key(origin_epoch, origin, target, me);
        let mut better = 0usize;
        for (zi, &z) in view.nodes.iter().enumerate() {
            if z == origin || z == target || z == me {
                continue;
            }
            if view.health_idx(oi, zi) == EdgeHealth::Healthy
                && view.health_idx(zi, ti) == EdgeHealth::Healthy
                && relay_rank_key(origin_epoch, origin, target, z) < my_key
            {
                better += 1;
                if better >= rho_eff {
                    break;
                }
            }
        }
        if better < rho_eff {
            out.push((idx, RelayDecision::Designated));
        } else {
            out.push((idx, RelayDecision::Pruned));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, VecDeque};
    use veer_common::{EdgeTransportEntry, EdgeTransportMetric};

    fn mk_adj(peer_id: u16) -> AdjConfig {
        AdjConfig {
            peer_id: NodeId::new(peer_id).unwrap(),
            peer_name: format!("n{peer_id}"),
            iface: format!("wg-{peer_id}"),
            local_addr: "10.98.0.1".parse().unwrap(),
            remote_addr: "10.98.0.2".parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 100.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: None,
            peer_nat_role: veer_common::NatRole::Disabled,
            transport_mode: veer_common::TransportMode::PrimaryOnly,
            underlay: veer_common::UnderlayFamily::Unknown,
            bias_ms: 0.0,
            transports: Vec::new(),
        }
    }

    fn mk_lsa_entry(peer_id: u16, flags: u16, loss_short_ppm: u32) -> EdgeLsaEntry {
        EdgeLsaEntry {
            peer_id: NodeId::new(peer_id).unwrap(),
            flags,
            peer_epoch: 100,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 900,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 20_000,
        }
    }

    /// Builds a consistent `RelayView` for `me` given a directed adjacency map `edges[a]` -> set of `b`
    /// where `down_edges` holds directed `(a, b)` pairs marked down.
    fn build_view_for_graph(
        me: NodeId,
        n: u16,
        edges: &BTreeMap<u16, Vec<u16>>,
        down_edges: &BTreeSet<(u16, u16)>,
    ) -> RelayView {
        let mut lsa_db = LsaDb::new(10);
        let mut my_sent = Vec::new();
        for dst in 1..=n {
            let mut entries = Vec::new();
            for (&src, nbrs) in edges {
                if nbrs.contains(&dst) {
                    let flags = if down_edges.contains(&(src, dst)) {
                        LSA_FLAG_LINK_DOWN
                    } else {
                        0
                    };
                    entries.push(mk_lsa_entry(src, flags, 0));
                }
            }
            if dst == me.get() {
                my_sent = entries;
            } else {
                lsa_db.accept(
                    EdgeLsaPacket {
                        origin: NodeId::new(dst).unwrap(),
                        ttl: 4,
                        boot_epoch: 100,
                        lsa_seq: 1,
                        frag_idx: 0,
                        frag_cnt: 0,
                        caps: 0,
                        entries,
                    },
                    1_000_000_000,
                );
            }
        }
        let mut view = RelayView::default();
        view.rebuild(me, &my_sent, &lsa_db);
        view
    }

    /// Simulates lossless hop-by-hop flooding of one packet from `origin` with `init_ttl` across
    /// nodes `1..=n`, returning `(total_transmissions, first_received_ttl_by_node)`.
    fn simulate_flood(
        n: u16,
        origin: u16,
        init_ttl: u8,
        epoch: u64,
        edges: &BTreeMap<u16, Vec<u16>>,
        down_edges: &BTreeSet<(u16, u16)>,
        policies: &BTreeMap<u16, RelayPolicy>,
    ) -> (usize, BTreeMap<u16, u8>) {
        let mut views = BTreeMap::new();
        let mut adjs_by_node = BTreeMap::new();
        for u in 1..=n {
            views.insert(
                u,
                build_view_for_graph(NodeId::new(u).unwrap(), n, edges, down_edges),
            );
            let mut a = Vec::new();
            if let Some(nbrs) = edges.get(&u) {
                for &v in nbrs {
                    a.push(mk_adj(v));
                }
            }
            adjs_by_node.insert(u, a);
        }

        let mut received_ttl: BTreeMap<u16, u8> = BTreeMap::new();
        received_ttl.insert(origin, init_ttl);
        let mut q: VecDeque<(u16, u16, u8)> = VecDeque::new(); // (from, to, ttl)
        let mut copies = 0usize;

        if let Some(nbrs) = edges.get(&origin) {
            for &v in nbrs {
                copies += 1;
                if !down_edges.contains(&(origin, v)) {
                    q.push_back((origin, v, init_ttl));
                }
            }
        }

        while let Some((from, u, ttl)) = q.pop_front() {
            if received_ttl.contains_key(&u) {
                continue;
            }
            received_ttl.insert(u, ttl);
            if ttl <= 1 {
                continue;
            }
            let next_ttl = ttl - 1;
            let pol = policies[&u];
            let decs = select_relay_peers(
                pol,
                &views[&u],
                NodeId::new(u).unwrap(),
                NodeId::new(origin).unwrap(),
                NodeId::new(from).unwrap(),
                epoch,
                RelayClass::Telemetry,
                &adjs_by_node[&u],
            );
            for (idx, dec) in decs {
                if dec.should_send() {
                    let target = adjs_by_node[&u][idx].peer_id.get();
                    copies += 1;
                    if !down_edges.contains(&(u, target)) {
                        q.push_back((u, target, next_ttl));
                    }
                }
            }
        }
        (copies, received_ttl)
    }

    #[test]
    fn blind_is_byte_identical_to_v041_loop() {
        let adjs: Vec<AdjConfig> = (2..=8).map(mk_adj).collect();
        let me = NodeId::new(1).unwrap();
        let origin = NodeId::new(2).unwrap();
        let from_peer = NodeId::new(3).unwrap();
        let view = RelayView::default();
        let pol = RelayPolicy {
            mode: RelayMode::Blind,
            rho: 2,
        };
        let decs = select_relay_peers(
            pol,
            &view,
            me,
            origin,
            from_peer,
            999,
            RelayClass::Telemetry,
            &adjs,
        );
        let legacy: Vec<NodeId> = adjs
            .iter()
            .filter(|a| a.peer_id != from_peer && a.peer_id != origin)
            .map(|a| a.peer_id)
            .collect();
        let picked: Vec<NodeId> = decs
            .iter()
            .filter(|(_, d)| d.should_send())
            .map(|&(i, _)| adjs[i].peer_id)
            .collect();
        assert_eq!(picked, legacy);
        assert!(decs.iter().all(|(_, d)| *d == RelayDecision::Blind));
    }

    #[test]
    fn full_mesh_copy_count_equals_d_times_1_plus_rho() {
        for n in [4u16, 10, 20, 50] {
            let mut edges = BTreeMap::new();
            for u in 1..=n {
                edges.insert(u, (1..=n).filter(|&v| v != u).collect());
            }
            let down = BTreeSet::new();
            let d = (n - 1) as usize;
            let rho = 2usize;

            let blind_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
                .map(|u| (u, RelayPolicy { mode: RelayMode::Blind, rho: 2 }))
                .collect();
            let (blind_copies, blind_rx) = simulate_flood(n, 1, 4, 42, &edges, &down, &blind_pols);
            assert_eq!(blind_copies, d * d);
            assert_eq!(blind_rx.len(), n as usize);

            let demand_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
                .map(|u| (u, RelayPolicy { mode: RelayMode::Demand, rho: 2 }))
                .collect();
            let (demand_copies, demand_rx) =
                simulate_flood(n, 1, 4, 42, &edges, &down, &demand_pols);
            let expected = d + d * rho.min(d - 1);
            assert_eq!(
                demand_copies, expected,
                "N={n}: demand copies {demand_copies} != expected {expected}"
            );
            assert_eq!(demand_rx, blind_rx);
        }
    }

    #[test]
    fn lossless_equivalence_random_graphs() {
        // Theorem R1: 1000 seeded random directed graphs (N in 3..=32) with random directed
        // link failures must produce the exact same delivery set and first-copy TTL as blind.
        let mut rng = 0x1234_5678_9abc_def0u64;
        let mut next_u64 = || {
            rng = splitmix64(rng);
            rng
        };

        for trial in 0..1000u64 {
            let n = 3 + (next_u64() % 30) as u16; // 3..=32
            let density_pct = 20 + (next_u64() % 81); // 20%..100%
            let fail_pct = next_u64() % 35; // 0%..34% directed failures
            let init_ttl = (2 + (next_u64() % 5)) as u8;
            let epoch = next_u64();

            let mut edges: BTreeMap<u16, Vec<u16>> = BTreeMap::new();
            let mut down = BTreeSet::new();
            for u in 1..=n {
                let mut nbrs = Vec::new();
                for v in 1..=n {
                    if u == v {
                        continue;
                    }
                    if (next_u64() % 100) < density_pct {
                        nbrs.push(v);
                        if (next_u64() % 100) < fail_pct {
                            down.insert((u, v));
                        }
                    }
                }
                edges.insert(u, nbrs);
            }

            let blind_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
                .map(|u| (u, RelayPolicy { mode: RelayMode::Blind, rho: 2 }))
                .collect();
            let demand_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
                .map(|u| (u, RelayPolicy { mode: RelayMode::Demand, rho: 2 }))
                .collect();

            let (bc, b_rx) = simulate_flood(n, 1, init_ttl, epoch, &edges, &down, &blind_pols);
            let (dc, d_rx) = simulate_flood(n, 1, init_ttl, epoch, &edges, &down, &demand_pols);
            assert_eq!(
                d_rx, b_rx,
                "trial {trial} (N={n}): demand delivery/TTL diverged from blind"
            );
            assert!(
                dc <= bc,
                "trial {trial} (N={n}): demand copies {dc} exceeded blind {bc}"
            );
        }
    }

    #[test]
    fn mixed_version_superset() {
        let n = 12u16;
        let mut edges = BTreeMap::new();
        for u in 1..=n {
            edges.insert(u, (1..=n).filter(|&v| v != u).collect());
        }
        let mut down = BTreeSet::new();
        down.insert((1, 5)); // asymmetric failure O->5

        let demand_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
            .map(|u| (u, RelayPolicy { mode: RelayMode::Demand, rho: 2 }))
            .collect();
        let mixed_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
            .map(|u| {
                let mode = if u % 2 == 0 {
                    RelayMode::Blind // simulated v0.4.x nodes
                } else {
                    RelayMode::Demand
                };
                (u, RelayPolicy { mode, rho: 2 })
            })
            .collect();
        let blind_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
            .map(|u| (u, RelayPolicy { mode: RelayMode::Blind, rho: 2 }))
            .collect();

        let (dc, d_rx) = simulate_flood(n, 1, 4, 777, &edges, &down, &demand_pols);
        let (mc, m_rx) = simulate_flood(n, 1, 4, 777, &edges, &down, &mixed_pols);
        let (bc, b_rx) = simulate_flood(n, 1, 4, 777, &edges, &down, &blind_pols);
        assert_eq!(d_rx, b_rx);
        assert_eq!(m_rx, b_rx);
        assert!(mc >= dc && mc <= bc);
    }

    #[test]
    fn rank_identical_across_nodes() {
        let n = 10u16;
        let mut edges = BTreeMap::new();
        for u in 1..=n {
            edges.insert(u, (1..=n).filter(|&v| v != u).collect());
        }
        let down = BTreeSet::new();
        let origin = NodeId::new(1).unwrap();
        let target = NodeId::new(9).unwrap();
        let pol = RelayPolicy {
            mode: RelayMode::Demand,
            rho: 2,
        };
        let mut designated = Vec::new();
        for x in 2..=n {
            if x == target.get() {
                continue;
            }
            let me = NodeId::new(x).unwrap();
            let view = build_view_for_graph(me, n, &edges, &down);
            let adjs = vec![mk_adj(target.get())];
            let decs = select_relay_peers(
                pol,
                &view,
                me,
                origin,
                origin,
                12345,
                RelayClass::Telemetry,
                &adjs,
            );
            if decs[0].1 == RelayDecision::Designated {
                designated.push(x);
            }
        }
        assert_eq!(designated.len(), 2, "exactly rho=2 relays must self-select");
    }

    #[test]
    fn empty_lsdb_is_blind() {
        let view = RelayView::default();
        let adjs: Vec<AdjConfig> = (2..=6).map(mk_adj).collect();
        let decs = select_relay_peers(
            RelayPolicy {
                mode: RelayMode::Demand,
                rho: 2,
            },
            &view,
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(2).unwrap(),
            1,
            RelayClass::Telemetry,
            &adjs,
        );
        assert_eq!(decs.len(), 4);
        assert!(decs.iter().all(|(_, d)| *d == RelayDecision::Fallback));
    }

    #[test]
    fn urgent_new_vs_persistent_classification() {
        let mut lsa_db = LsaDb::new(10);
        let n2 = NodeId::new(2).unwrap();
        let up_lsa = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_lsa_entry(3, 0, 0)],
        };
        assert!(!is_edge_lsa_urgent(&up_lsa, &lsa_db, false));
        assert!(lsa_db.accept(up_lsa, 1_000_000_000));

        // Transitioning up -> LINK_DOWN is Urgent.
        let down_lsa = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 2,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_lsa_entry(3, LSA_FLAG_LINK_DOWN, 0)],
        };
        assert!(is_edge_lsa_urgent(&down_lsa, &lsa_db, false));
        assert!(lsa_db.accept(down_lsa, 2_000_000_000));

        // Subsequent periodic refresh while persistently down is NOT Urgent.
        let still_down = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 3,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_lsa_entry(3, LSA_FLAG_LINK_DOWN, 0)],
        };
        assert!(!is_edge_lsa_urgent(&still_down, &lsa_db, false));

        // Same new-vs-persistent rule for MsgType 9 EdgeTransport.
        let mut tx_db = EdgeTransportDb::new(10);
        let mk_et = |seq: u64, flags: u16| EdgeTransportPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 100,
            seq,
            entries: vec![EdgeTransportEntry {
                peer_id: NodeId::new(3).unwrap(),
                active_tx_echo: 1,
                transports: vec![EdgeTransportMetric {
                    tx_id: 2,
                    flags,
                    effective_mtu: 1400,
                    loss_short_ppm: 0,
                    loss_long_ppm: 0,
                    delta_ns_vs_ref: 0,
                    jitter_us: 100,
                }],
            }],
        };
        let et_up = mk_et(1, 0);
        assert!(!is_edge_transport_urgent(&et_up, &tx_db));
        assert!(tx_db.accept(&et_up, 1_000_000_000));

        let et_down = mk_et(2, EDGE_TX_FLAG_DOWN);
        assert!(is_edge_transport_urgent(&et_down, &tx_db));
        assert!(tx_db.accept(&et_down, 2_000_000_000));

        let et_still_down = mk_et(3, EDGE_TX_FLAG_DOWN);
        assert!(!is_edge_transport_urgent(&et_still_down, &tx_db));
    }

    #[test]
    fn iface_down_marks_origin_outbound_unhealthy_and_view_caps_at_512() {
        let mut lsa_db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        // Node 2 reports local IFACE_DOWN toward node 3; even before node 3 reports,
        // `2 -> 3` must be marked Unhealthy so relays do not prune traffic to 3.
        assert!(lsa_db.accept(
            EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 10,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: 0,
                entries: vec![mk_lsa_entry(3, LSA_FLAG_IFACE_DOWN, 0)],
            },
            1_000_000_000,
        ));
        let mut view = RelayView::default();
        view.rebuild(n1, &[], &lsa_db);
        assert_eq!(view.health(n3, n2), EdgeHealth::Unhealthy);
        assert_eq!(view.health(n2, n3), EdgeHealth::Unhealthy);

        // Exceeding MAX_RELAY_VIEW_NODES (512) clears view so demand mode falls back to blind.
        let synthetic_local: Vec<EdgeLsaEntry> = (2u16..=515u16)
            .map(|id| mk_lsa_entry(id, 0, 0))
            .collect();
        view.rebuild(n1, &synthetic_local, &lsa_db);
        assert_eq!(view.health(n2, n3), EdgeHealth::Unknown);
    }
}
