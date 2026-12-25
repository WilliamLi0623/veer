use std::collections::{BTreeMap, BTreeSet};
use veer_common::{EdgeKey, NodeId};

/// H21: Optional headend-local soft capacity penalty for Color 10 / Color 30 CSPF.
/// Edges with `capacity_mbps < min_capacity_mbps` incur `+penalty_ms` on their effective directed
/// delay weight (zero wire bytes; disabled when either value is `<= 0.0` or non-finite).
#[derive(Debug, Clone, Copy, Default)]
pub struct SoftCapPenalty {
    pub min_capacity_mbps: f64,
    pub penalty_ms: f64,
}

impl SoftCapPenalty {
    pub const NONE: Self = Self {
        min_capacity_mbps: 0.0,
        penalty_ms: 0.0,
    };

    #[inline]
    pub fn from_options(min_capacity_mbps: Option<f64>, penalty_ms: Option<f64>) -> Self {
        match (min_capacity_mbps, penalty_ms) {
            (Some(c), Some(p)) if c.is_finite() && c > 0.0 && p.is_finite() && p > 0.0 => Self {
                min_capacity_mbps: c,
                penalty_ms: p,
            },
            _ => Self::NONE,
        }
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.min_capacity_mbps > 0.0 && self.penalty_ms > 0.0
    }

    #[inline]
    pub fn edge_penalty(&self, capacity_mbps: f64) -> f64 {
        if self.is_active() && capacity_mbps < self.min_capacity_mbps {
            self.penalty_ms
        } else {
            0.0
        }
    }

    #[inline]
    pub fn cache_key(&self) -> (u64, u64) {
        if self.is_active() {
            (self.min_capacity_mbps.to_bits(), self.penalty_ms.to_bits())
        } else {
            (0, 0)
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct GraphEdge {
    pub delay_ms: f64,
    pub jitter_ms: f64,
    pub loss_ratio: f64,
    pub rtt_ms: f64,
    pub capacity_mbps: f64,
    pub residual_mbps: f64,
    pub effective_mtu: u16,
    pub mtu_verified: bool,
    pub link_down: bool,
}

impl GraphEdge {
    /// Asymmetric latency-sensitive composite cost (preserves negative delay_ms without clamping!).
    pub fn color10_cost(&self) -> f64 {
        let jitter_penalty = 0.25 * self.jitter_ms.max(0.0);
        // 1% loss penalized as +10 ms
        let loss_penalty = (self.loss_ratio.max(0.0) * 100.0) * 10.0;
        self.delay_ms + jitter_penalty + loss_penalty
    }
}

/// Directed TE topology graph. Strictly holds only bidirectional live edges (`!link_down`).
#[derive(Debug, Default, Clone)]
pub struct TopologyGraph {
    pub edges: BTreeMap<EdgeKey, GraphEdge>,
    pub negative_cycle: bool,
}

impl TopologyGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_edge(&mut self, src: NodeId, dst: NodeId, edge: GraphEdge) {
        if src == dst || edge.link_down {
            return;
        }
        self.edges.insert(EdgeKey::new(src, dst), edge);
    }

    pub fn nodes(&self) -> Vec<NodeId> {
        let mut s = BTreeSet::new();
        for k in self.edges.keys() {
            s.insert(k.src);
            s.insert(k.dst);
        }
        s.into_iter().collect()
    }

    pub fn summarize_path(&self, hops: &[NodeId]) -> Option<veer_common::AbstractPath> {
        self.summarize_path_with_penalty(hops, SoftCapPenalty::NONE)
    }

    pub fn summarize_path_with_penalty(
        &self,
        hops: &[NodeId],
        cap_pen: SoftCapPenalty,
    ) -> Option<veer_common::AbstractPath> {
        if hops.len() < 2 {
            return None;
        }
        let mut cost_ms = 0.0;
        let mut path_rtt_ms = 0.0;
        let mut min_cap = f64::INFINITY;
        let mut min_res = f64::INFINITY;
        let mut min_mtu = u16::MAX;
        let mut all_verified = true;

        for w in hops.windows(2) {
            let e = self.edges.get(&EdgeKey::new(w[0], w[1]))?;
            if e.link_down {
                return None;
            }
            cost_ms += e.color10_cost() + cap_pen.edge_penalty(e.capacity_mbps);
            path_rtt_ms += e.rtt_ms.max(0.0);
            if e.capacity_mbps < min_cap {
                min_cap = e.capacity_mbps;
            }
            if e.residual_mbps < min_res {
                min_res = e.residual_mbps;
            }
            let edge_mtu = if e.mtu_verified {
                e.effective_mtu
            } else {
                1280
            };
            if edge_mtu < min_mtu {
                min_mtu = edge_mtu;
            }
            if !e.mtu_verified {
                all_verified = false;
            }
        }
        Some(veer_common::AbstractPath {
            hops: hops.to_vec(),
            cost_ms,
            path_rtt_ms,
            min_capacity_mbps: if min_cap.is_finite() { min_cap } else { 0.0 },
            min_residual_mbps: if min_res.is_finite() { min_res } else { 0.0 },
            min_verified_mtu: if min_mtu == u16::MAX { 1280 } else { min_mtu },
            all_mtu_verified: all_verified,
        })
    }

    /// P2-1: Builds a compact dense CSR representation once per tick for cache-friendly CSPF.
    pub fn to_dense(&self) -> DenseGraph {
        let nodes = self.nodes();
        let n = nodes.len();
        let mut node_to_idx = BTreeMap::new();
        for (i, &nid) in nodes.iter().enumerate() {
            node_to_idx.insert(nid, i);
        }
        let mut counts = vec![0usize; n];
        for (&k, e) in &self.edges {
            if e.link_down {
                continue;
            }
            counts[node_to_idx[&k.src]] += 1;
        }
        let mut offsets = vec![0usize; n + 1];
        for i in 0..n {
            offsets[i + 1] = offsets[i] + counts[i];
        }
        let mut cursor = offsets[..n].to_vec();
        let total = offsets[n];
        let mut edges = vec![
            DenseEdge {
                cost: 0.0,
                loss_ratio: 0.0,
                capacity_mbps: 0.0,
                residual_mbps: 0.0,
                src: 0,
                dst: 0,
                mtu: 1280,
            };
            total
        ];
        for (&k, e) in &self.edges {
            if e.link_down {
                continue;
            }
            let u = node_to_idx[&k.src];
            let v = node_to_idx[&k.dst];
            let pos = cursor[u];
            cursor[u] += 1;
            edges[pos] = DenseEdge {
                cost: e.color10_cost(),
                loss_ratio: e.loss_ratio,
                capacity_mbps: e.capacity_mbps,
                residual_mbps: e.residual_mbps,
                src: u as u32,
                dst: v as u32,
                mtu: if e.mtu_verified {
                    e.effective_mtu
                } else {
                    1280
                },
            };
        }
        DenseGraph {
            nodes,
            node_to_idx,
            offsets,
            edges,
            negative_cycle: self.negative_cycle,
        }
    }
}

/// Compact 48-byte CSR edge holding cost, loss, capacity, residual bandwidth, u32 endpoints,
/// and verified underlay MTU (`1280` if unverified) (`F3`, v0.6.0).
#[derive(Debug, Clone, Copy)]
pub struct DenseEdge {
    pub cost: f64,
    pub loss_ratio: f64,
    pub capacity_mbps: f64,
    pub residual_mbps: f64,
    pub src: u32,
    pub dst: u32,
    pub mtu: u16,
}

const _: () = assert!(std::mem::size_of::<DenseEdge>() == 48);

/// Up to 8 conservative edge-MTU tiers derived once per tick from a [`DenseGraph`] (`F3`).
/// Tier `0` means unconstrained (`min_mtu = 0`); tiers `1..=len` map any requested underlay
/// threshold `T` to the smallest tier `>= T` (exact when the graph has `<= 8` distinct link MTUs,
/// strictly conservative when `> 8` so a sub-`T` edge is never admitted).
#[derive(Debug, Clone, Default)]
pub struct MtuTiers {
    thresholds: Vec<u16>,
}

impl MtuTiers {
    pub const MAX_TIERS: usize = 8;

    pub fn from_dense(dg: &DenseGraph) -> Self {
        let mut uniq: Vec<u16> = dg.edges.iter().map(|e| e.mtu).collect();
        uniq.sort_unstable();
        uniq.dedup();
        let thresholds = if uniq.len() <= Self::MAX_TIERS {
            uniq
        } else {
            let last = uniq.len() - 1;
            let mut picked = Vec::with_capacity(Self::MAX_TIERS);
            for i in 0..Self::MAX_TIERS {
                let idx = (i * last) / (Self::MAX_TIERS - 1);
                picked.push(uniq[idx]);
            }
            picked.dedup();
            picked
        };
        Self { thresholds }
    }

    pub fn thresholds(&self) -> &[u16] {
        &self.thresholds
    }

    /// Maps a required underlay MTU `T` to `(tier_id, effective_min_mtu)`.
    /// - `T == 0` or `T <= min_edge_mtu` -> `Some((0, 0))` (unconstrained, sharing tier 0 cache).
    /// - `T > max_edge_mtu` -> `None` (infeasible across entire graph).
    /// - Otherwise -> smallest tier `t >= T` with `tier_id in 1..=8`.
    #[inline]
    pub fn tier_for_threshold(&self, required_underlay_mtu: u16) -> Option<(u8, u16)> {
        if required_underlay_mtu == 0 {
            return Some((0, 0));
        }
        if let Some(&min_edge) = self.thresholds.first() {
            if required_underlay_mtu <= min_edge {
                return Some((0, 0));
            }
        }
        let pos = self
            .thresholds
            .partition_point(|&t| t < required_underlay_mtu);
        self.thresholds.get(pos).map(|&t| ((pos + 1) as u8, t))
    }
}

#[derive(Debug, Clone)]
pub struct DenseGraph {
    pub nodes: Vec<NodeId>,
    pub node_to_idx: BTreeMap<NodeId, usize>,
    pub offsets: Vec<usize>,
    pub edges: Vec<DenseEdge>,
    pub negative_cycle: bool,
}

impl DenseGraph {
    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    #[inline]
    pub fn idx(&self, nid: NodeId) -> Option<usize> {
        self.node_to_idx.get(&nid).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dense_edge_is_48_bytes() {
        assert_eq!(std::mem::size_of::<DenseEdge>(), 48);
    }

    #[test]
    fn mtu_tier_prune_equals_raw_threshold() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let mut g = TopologyGraph::new();
        let mtus = [1280u16, 1380, 1420, 1500, 8976];
        for (idx, &m) in mtus.iter().enumerate() {
            let u = n((idx + 1) as u16);
            let v = n((idx + 2) as u16);
            g.insert_edge(
                u,
                v,
                GraphEdge {
                    delay_ms: 10.0,
                    jitter_ms: 0.1,
                    loss_ratio: 0.0,
                    rtt_ms: 20.0,
                    capacity_mbps: 1000.0,
                    residual_mbps: 900.0,
                    effective_mtu: m,
                    mtu_verified: true,
                    link_down: false,
                },
            );
        }
        // Unverified 8976 edge must be treated as 1280 in DenseEdge.
        g.insert_edge(
            n(1),
            n(6),
            GraphEdge {
                delay_ms: 5.0,
                jitter_ms: 0.1,
                loss_ratio: 0.0,
                rtt_ms: 10.0,
                capacity_mbps: 1000.0,
                residual_mbps: 900.0,
                effective_mtu: 8976,
                mtu_verified: false,
                link_down: false,
            },
        );
        let dg = g.to_dense();
        let tiers = MtuTiers::from_dense(&dg);
        assert_eq!(tiers.thresholds(), &[1280, 1380, 1420, 1500, 8976]);

        // For every threshold T (<= 8 distinct MTUs), pruning by tier threshold matches raw T identically.
        for t in [
            0u16, 1280, 1300, 1380, 1400, 1420, 1460, 1500, 1501, 8976, 9000,
        ] {
            let raw_allowed: Vec<usize> = dg
                .edges
                .iter()
                .enumerate()
                .filter(|(_, e)| e.mtu >= t)
                .map(|(i, _)| i)
                .collect();
            let tier_allowed: Vec<usize> = match tiers.tier_for_threshold(t) {
                None => Vec::new(),
                Some((_, eff_t)) => dg
                    .edges
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.mtu >= eff_t)
                    .map(|(i, _)| i)
                    .collect(),
            };
            assert_eq!(tier_allowed, raw_allowed, "mismatch at raw threshold T={t}");
        }

        // > 8 distinct MTUs caps conservatively at 8 tiers and never admits an edge < T.
        let mut g_many = TopologyGraph::new();
        for i in 0u16..15 {
            g_many.insert_edge(
                n(i + 1),
                n(i + 2),
                GraphEdge {
                    delay_ms: 10.0,
                    jitter_ms: 0.0,
                    loss_ratio: 0.0,
                    rtt_ms: 20.0,
                    capacity_mbps: 1000.0,
                    residual_mbps: 900.0,
                    effective_mtu: 1280 + i * 100,
                    mtu_verified: true,
                    link_down: false,
                },
            );
        }
        let dg_many = g_many.to_dense();
        let tiers_many = MtuTiers::from_dense(&dg_many);
        assert_eq!(tiers_many.thresholds().len(), MtuTiers::MAX_TIERS);
        for t in (1280u16..=2680).step_by(37) {
            let (tid, eff) = tiers_many
                .tier_for_threshold(t)
                .expect("<= max must resolve");
            if t <= tiers_many.thresholds()[0] {
                assert_eq!((tid, eff), (0, 0));
            } else {
                assert!(tid >= 1 && tid <= MtuTiers::MAX_TIERS as u8);
                assert!(eff >= t, "tier {eff} must be conservative (>= {t})");
            }
        }
        assert!(tiers_many.tier_for_threshold(2681).is_none());
    }
}
