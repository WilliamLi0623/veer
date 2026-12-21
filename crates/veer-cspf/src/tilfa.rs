// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::flex_algo::{FlexAlgoTable, FLEX_EPS_TIE};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use veer_common::NodeId;

/// Failure protected by TI-LFA Option A1 (RFC 9855 semantics on directed graphs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailureTarget {
    /// Bidirectional link failure (S-BFD cannot tell which direction failed).
    Link { u: NodeId, v: NodeId },
    /// Node failure (default protection mode when `dst != failed`).
    Node { failed: NodeId, plr: NodeId },
}

impl FailureTarget {
    pub fn blocks_edge(&self, a: NodeId, b: NodeId) -> bool {
        match *self {
            Self::Link { u, v } => (a == u && b == v) || (a == v && b == u),
            Self::Node { failed, .. } => a == failed || b == failed,
        }
    }

    pub fn blocks_node(&self, n: NodeId) -> bool {
        match *self {
            Self::Link { .. } => false,
            Self::Node { failed, .. } => n == failed,
        }
    }
}

/// Segment inside a TI-LFA repair list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairSegment {
    /// Node uSID (`uN`), costs 1 slot.
    NodeSid(NodeId),
    /// Directed adjacency uSID (`uN + uA`), costs 2 slots.
    AdjSid(NodeId, NodeId),
}

impl RepairSegment {
    pub fn slot_cost(&self) -> usize {
        match self {
            Self::NodeSid(_) => 1,
            Self::AdjSid(_, _) => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairStatus {
    /// Direct LFA neighbor `first_hop` already reaches `dst` without touching `F`.
    DirectLfa,
    /// Protected via explicit SRv6 segment list within `usid_slot_budget`.
    Protected,
    /// Post-convergence path exists, but repair list exceeds `usid_slot_budget` (never truncated!).
    UnprotectedSlotBudgetExceeded { required: usize, budget: usize },
    /// Destination is disconnected in `G \ F`.
    Unreachable,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TiLfaRepair {
    pub plr: NodeId,
    pub dst: NodeId,
    pub failure: FailureTarget,
    pub protection_mode: &'static str,
    pub first_hop: Option<NodeId>,
    pub segments: Vec<RepairSegment>,
    pub post_conv_path: Vec<NodeId>,
    pub post_conv_cost: f64,
    pub slots_used: usize,
    /// Extra outer IPv6 encapsulation bytes reserved for TI-LFA repair (`40 B` when segments non-empty).
    pub extra_overhead_bytes: u16,
    pub status: RepairStatus,
}

#[derive(Clone, Copy)]
struct HeapItem {
    cost: f64,
    node: usize,
}
impl Eq for HeapItem {}
impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.node == other.node && self.cost.to_bits() == other.cost.to_bits()
    }
}
impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .partial_cmp(&self.cost)
            .unwrap_or(Ordering::Equal)
            .then_with(|| other.node.cmp(&self.node))
    }
}
impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Checks whether ANY pre-failure ECMP shortest path from `src` to `dst` in `G` touches `failure`.
/// Uses strict-inequality pre-failure distance comparisons to stay exact under arbitrary ECMP.
pub fn avoids_failure_all_ecmp(
    table: &FlexAlgoTable,
    src_idx: usize,
    dst_idx: usize,
    failure: FailureTarget,
) -> bool {
    if !table.dist[src_idx][dst_idx].is_finite() {
        return false;
    }
    let src_id = table.participants[src_idx];
    let dst_id = table.participants[dst_idx];
    if failure.blocks_node(src_id) || failure.blocks_node(dst_id) {
        return false;
    }
    // Check all edges `(u, v)` lying on at least one shortest path from `src_idx` to `dst_idx`.
    let n = table.participants.len();
    for u in 0..n {
        if !table.dist[src_idx][u].is_finite() {
            continue;
        }
        let u_id = table.participants[u];
        for &(v, w) in &table.adj[u] {
            if !table.dist[v][dst_idx].is_finite() {
                continue;
            }
            let on_sp = (table.dist[src_idx][u] + w + table.dist[v][dst_idx]
                - table.dist[src_idx][dst_idx])
                .abs()
                <= FLEX_EPS_TIE;
            if on_sp {
                let v_id = table.participants[v];
                if failure.blocks_edge(u_id, v_id) || failure.blocks_node(v_id) {
                    return false;
                }
            }
        }
    }
    true
}

/// Mythos 2.3 Bug-1 corrected pre-failure P-space predicate (strict inequality for ECMP).
pub fn is_extended_p_node(
    table: &FlexAlgoTable,
    nbr_idx: usize,
    p_idx: usize,
    plr_idx: usize,
    failed_idx: usize,
    link_w: f64,
    node_protect: bool,
) -> bool {
    let d_np = table.dist[nbr_idx][p_idx];
    let d_ep = table.dist[failed_idx][p_idx];
    if !d_np.is_finite() || !d_ep.is_finite() {
        return false;
    }
    if node_protect {
        let d_ne = table.dist[nbr_idx][failed_idx];
        d_ne.is_finite() && d_np < d_ne + d_ep - FLEX_EPS_TIE
    } else {
        let d_ns = table.dist[nbr_idx][plr_idx];
        d_ns.is_finite() && d_np < d_ns + link_w + d_ep - FLEX_EPS_TIE
    }
}

/// Mythos 2.3 Bug-1 corrected pre-failure Q-space predicate (strict inequality for ECMP).
pub fn is_q_node(
    table: &FlexAlgoTable,
    q_idx: usize,
    dst_idx: usize,
    plr_idx: usize,
    failed_idx: usize,
    link_w: f64,
    node_protect: bool,
) -> bool {
    let d_qd = table.dist[q_idx][dst_idx];
    let d_ed = table.dist[failed_idx][dst_idx];
    if !d_qd.is_finite() || !d_ed.is_finite() {
        return false;
    }
    if node_protect {
        let d_qe = table.dist[q_idx][failed_idx];
        d_qe.is_finite() && d_qd < d_qe + d_ed - FLEX_EPS_TIE
    } else {
        let d_qs = table.dist[q_idx][plr_idx];
        d_qs.is_finite() && d_qd < d_qs + link_w + d_ed - FLEX_EPS_TIE
    }
}

/// Computes post-convergence shortest path in `G \ F` using Johnson-reduced non-negative weights.
fn post_convergence_path(
    table: &FlexAlgoTable,
    src_idx: usize,
    dst_idx: usize,
    failure: FailureTarget,
) -> Option<(Vec<usize>, f64)> {
    let n = table.participants.len();
    let mut d_red = vec![f64::INFINITY; n];
    let mut parent = vec![usize::MAX; n];
    let mut heap = BinaryHeap::new();
    d_red[src_idx] = 0.0;
    heap.push(HeapItem { cost: 0.0, node: src_idx });
    while let Some(HeapItem { cost, node: u }) = heap.pop() {
        if cost > d_red[u] + 1e-12 {
            continue;
        }
        if u == dst_idx {
            break;
        }
        let u_id = table.participants[u];
        for &(v, w) in &table.adj[u] {
            let v_id = table.participants[v];
            if failure.blocks_edge(u_id, v_id) || failure.blocks_node(v_id) {
                continue;
            }
            let w_red = (w + table.potentials[u] - table.potentials[v]).max(0.0);
            let nd = cost + w_red;
            if nd < d_red[v] - 1e-12 {
                d_red[v] = nd;
                parent[v] = u;
                heap.push(HeapItem { cost: nd, node: v });
            }
        }
    }
    if !d_red[dst_idx].is_finite() {
        return None;
    }
    let mut path = Vec::new();
    let mut cur = dst_idx;
    for _ in 0..=n {
        path.push(cur);
        if cur == src_idx {
            break;
        }
        let p = parent[cur];
        if p == usize::MAX {
            return None;
        }
        cur = p;
    }
    if *path.last()? != src_idx {
        return None;
    }
    path.reverse();
    let cost = d_red[dst_idx] - table.potentials[src_idx] + table.potentials[dst_idx];
    Some((path, cost))
}

/// Greedily encodes a post-convergence path `P` in `G \ F` into a loop-free, F-avoiding SRv6
/// segment list under pre-failure forwarding tables (Mythos 2.3 Bug-2 fix for asymmetric graphs).
fn encode_repair_greedy(
    table: &FlexAlgoTable,
    path: &[usize],
    failure: FailureTarget,
) -> Vec<RepairSegment> {
    if path.len() < 2 {
        return Vec::new();
    }
    let dst = *path.last().unwrap();
    // If direct next-hop `path[1]` already avoids `F` along all pre-failure ECMP paths to `dst`,
    // this is a zero-encap direct LFA!
    if avoids_failure_all_ecmp(table, path[1], dst, failure) {
        return Vec::new();
    }
    let mut segs = Vec::new();
    let mut cur_pos = 0usize;
    while cur_pos < path.len() - 1 {
        let cur = path[cur_pos];
        // Find the farthest node along `path` reachable from `cur` using only pre-failure
        // ECMP shortest paths that strictly avoid `failure`.
        let mut best_k = cur_pos;
        for (k, &cand) in path.iter().enumerate().skip(cur_pos + 1) {
            if avoids_failure_all_ecmp(table, cur, cand, failure) {
                best_k = k;
            } else {
                break;
            }
        }
        if best_k == cur_pos {
            // Even the immediate next hop `path[cur_pos + 1]` cannot be reached safely via
            // pre-failure SPF -> force explicit `AdjSid(cur, next)`!
            let next = path[cur_pos + 1];
            segs.push(RepairSegment::AdjSid(
                table.participants[cur],
                table.participants[next],
            ));
            cur_pos += 1;
        } else {
            let target = path[best_k];
            segs.push(RepairSegment::NodeSid(table.participants[target]));
            if best_k == path.len() - 1 || avoids_failure_all_ecmp(table, target, dst, failure) {
                break;
            }
            cur_pos = best_k;
        }
    }
    segs
}

/// Computes TI-LFA Option A1 repair for `(plr, dst)` protecting primary next-hop `primary_nh`.
/// Defaults to **node protection** of `primary_nh`, falling back to **link protection** when
/// `dst == primary_nh` or node protection disconnects `dst`.
pub fn compute_tilfa_repair(
    table: &FlexAlgoTable,
    plr: NodeId,
    primary_nh: NodeId,
    dst: NodeId,
) -> TiLfaRepair {
    let link_fail = FailureTarget::Link { u: plr, v: primary_nh };
    let node_fail = FailureTarget::Node {
        failed: primary_nh,
        plr,
    };

    let (Some(&plr_i), Some(&dst_i)) = (table.node_idx.get(&plr), table.node_idx.get(&dst)) else {
        return TiLfaRepair {
            plr,
            dst,
            failure: link_fail,
            protection_mode: "none",
            first_hop: None,
            segments: Vec::new(),
            post_conv_path: Vec::new(),
            post_conv_cost: f64::INFINITY,
            slots_used: 0,
            extra_overhead_bytes: 0,
            status: RepairStatus::Unreachable,
        };
    };

    // Try node protection first when dst != primary_nh; otherwise fall back to link protection.
    let (failure, mode, path_opt) = if dst != primary_nh {
        if let Some(p) = post_convergence_path(table, plr_i, dst_i, node_fail) {
            (node_fail, "node", Some(p))
        } else {
            (link_fail, "link-fallback", post_convergence_path(table, plr_i, dst_i, link_fail))
        }
    } else {
        (link_fail, "link", post_convergence_path(table, plr_i, dst_i, link_fail))
    };

    let Some((path_idxs, post_conv_cost)) = path_opt else {
        return TiLfaRepair {
            plr,
            dst,
            failure,
            protection_mode: mode,
            first_hop: None,
            segments: Vec::new(),
            post_conv_path: Vec::new(),
            post_conv_cost: f64::INFINITY,
            slots_used: 0,
            extra_overhead_bytes: 0,
            status: RepairStatus::Unreachable,
        };
    };

    let post_conv_path: Vec<NodeId> = path_idxs.iter().map(|&i| table.participants[i]).collect();
    let first_hop = post_conv_path.get(1).copied();
    let segments = encode_repair_greedy(table, &path_idxs, failure);
    let slots_used: usize = segments.iter().map(RepairSegment::slot_cost).sum();
    let extra_overhead_bytes = if segments.is_empty() { 0 } else { 40 };
    // Include final dst locator (if not already last NodeSid) + tail function inside the 6-slot NEXT-C-SID carrier (Opus P1-1).
    let ends_at_dst = matches!(segments.last(), Some(RepairSegment::NodeSid(n)) if *n == dst);
    let total_carrier_slots = if segments.is_empty() {
        0
    } else {
        slots_used + usize::from(!ends_at_dst) + 1
    };
    let status = if segments.is_empty() {
        RepairStatus::DirectLfa
    } else if slots_used > table.usid_slot_budget || total_carrier_slots > 6 {
        RepairStatus::UnprotectedSlotBudgetExceeded {
            required: total_carrier_slots.max(slots_used),
            budget: table.usid_slot_budget.min(6),
        }
    } else {
        RepairStatus::Protected
    };

    TiLfaRepair {
        plr,
        dst,
        failure,
        protection_mode: mode,
        first_hop,
        segments,
        post_conv_path,
        post_conv_cost,
        slots_used,
        extra_overhead_bytes,
        status,
    }
}
