use std::collections::{BTreeMap, BTreeSet};
use te_common::{EdgeKey, NodeId};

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

    pub fn summarize_path(&self, hops: &[NodeId]) -> Option<te_common::AbstractPath> {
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
            cost_ms += e.color10_cost();
            path_rtt_ms += e.rtt_ms.max(0.0);
            if e.capacity_mbps < min_cap {
                min_cap = e.capacity_mbps;
            }
            if e.residual_mbps < min_res {
                min_res = e.residual_mbps;
            }
            let edge_mtu = if e.mtu_verified { e.effective_mtu } else { 1280 };
            if edge_mtu < min_mtu {
                min_mtu = edge_mtu;
            }
            if !e.mtu_verified {
                all_verified = false;
            }
        }
        Some(te_common::AbstractPath {
            hops: hops.to_vec(),
            cost_ms,
            path_rtt_ms,
            min_capacity_mbps: if min_cap.is_finite() { min_cap } else { 0.0 },
            min_residual_mbps: if min_res.is_finite() { min_res } else { 0.0 },
            min_verified_mtu: if min_mtu == u16::MAX { 1280 } else { min_mtu },
            all_mtu_verified: all_verified,
        })
    }
}
