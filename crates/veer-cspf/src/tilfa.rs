// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::flex_algo::{FlexAlgoTable, FLEX_EPS_TIE};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap};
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

/// Pre-resolved failure descriptor for zero-lookup O(1) shortest-path avoidance checks (H6-X2).
#[derive(Debug, Clone, Copy)]
enum ResolvedFailure {
    None,
    Node(usize),
    Link {
        u: usize,
        v: usize,
        w_uv: Option<f64>,
        w_vu: Option<f64>,
    },
}

impl ResolvedFailure {
    fn resolve(table: &FlexAlgoTable, failure: FailureTarget) -> Self {
        match failure {
            FailureTarget::Node { failed, .. } => match table.node_idx.get(&failed).copied() {
                Some(f_idx) => Self::Node(f_idx),
                None => Self::None,
            },
            FailureTarget::Link { u, v } => {
                match (
                    table.node_idx.get(&u).copied(),
                    table.node_idx.get(&v).copied(),
                ) {
                    (Some(ui), Some(vi)) => Self::Link {
                        u: ui,
                        v: vi,
                        w_uv: table.edge_weights.get(&(ui, vi)).copied(),
                        w_vu: table.edge_weights.get(&(vi, ui)).copied(),
                    },
                    _ => Self::None,
                }
            }
        }
    }

    #[inline]
    fn avoids_all_ecmp(self, table: &FlexAlgoTable, src_idx: usize, dst_idx: usize) -> bool {
        let d_sd = table.dist_idx(src_idx, dst_idx);
        if !d_sd.is_finite() {
            return false;
        }
        match self {
            Self::None => true,
            Self::Node(f_idx) => {
                if src_idx == f_idx || dst_idx == f_idx {
                    return false;
                }
                let d_sf = table.dist_idx(src_idx, f_idx);
                let d_fd = table.dist_idx(f_idx, dst_idx);
                !(d_sf.is_finite()
                    && d_fd.is_finite()
                    && (d_sf + d_fd - d_sd).abs() <= FLEX_EPS_TIE)
            }
            Self::Link { u, v, w_uv, w_vu } => {
                if let Some(w) = w_uv {
                    let d_su = table.dist_idx(src_idx, u);
                    let d_vd = table.dist_idx(v, dst_idx);
                    if d_su.is_finite()
                        && d_vd.is_finite()
                        && (d_su + w + d_vd - d_sd).abs() <= FLEX_EPS_TIE
                    {
                        return false;
                    }
                }
                if let Some(w) = w_vu {
                    let d_sv = table.dist_idx(src_idx, v);
                    let d_ud = table.dist_idx(u, dst_idx);
                    if d_sv.is_finite()
                        && d_ud.is_finite()
                        && (d_sv + w + d_ud - d_sd).abs() <= FLEX_EPS_TIE
                    {
                        return false;
                    }
                }
                true
            }
        }
    }
}

/// Checks in O(1) whether ANY pre-failure ECMP shortest path from `src` to `dst` in `G` touches
/// `failure` (H6-X2). Equivalent to scanning every edge on the shortest-path DAG:
/// - Node `x` lies on some shortest path iff `|d(s, x) + d(x, t) - d(s, t)| <= FLEX_EPS_TIE`.
/// - Link `(u, v)` lies on some shortest path iff either blocked direction satisfies
///   `|d(s, a) + w(a, b) + d(b, t) - d(s, t)| <= FLEX_EPS_TIE`.
pub fn avoids_failure_all_ecmp(
    table: &FlexAlgoTable,
    src_idx: usize,
    dst_idx: usize,
    failure: FailureTarget,
) -> bool {
    ResolvedFailure::resolve(table, failure).avoids_all_ecmp(table, src_idx, dst_idx)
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
    let d_np = table.dist_idx(nbr_idx, p_idx);
    let d_ep = table.dist_idx(failed_idx, p_idx);
    if !d_np.is_finite() || !d_ep.is_finite() {
        return false;
    }
    if node_protect {
        let d_ne = table.dist_idx(nbr_idx, failed_idx);
        d_ne.is_finite() && d_np < d_ne + d_ep - FLEX_EPS_TIE
    } else {
        let d_ns = table.dist_idx(nbr_idx, plr_idx);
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
    let d_qd = table.dist_idx(q_idx, dst_idx);
    let d_ed = table.dist_idx(failed_idx, dst_idx);
    if !d_qd.is_finite() || !d_ed.is_finite() {
        return false;
    }
    if node_protect {
        let d_qe = table.dist_idx(q_idx, failed_idx);
        d_qe.is_finite() && d_qd < d_qe + d_ed - FLEX_EPS_TIE
    } else {
        let d_qs = table.dist_idx(q_idx, plr_idx);
        d_qs.is_finite() && d_qd < d_qs + link_w + d_ed - FLEX_EPS_TIE
    }
}

/// Full single-source post-convergence SPT from `src_idx` in `G \ failure` (H6-X3).
/// Shared across all destinations protected against the same failure target.
struct FailureSpt {
    src_idx: usize,
    d_red: Vec<f64>,
    parent: Vec<usize>,
}

impl FailureSpt {
    fn compute(table: &FlexAlgoTable, src_idx: usize, failure: FailureTarget) -> Self {
        let n = table.participants.len();
        let mut d_red = vec![f64::INFINITY; n];
        let mut parent = vec![usize::MAX; n];
        let mut heap = BinaryHeap::with_capacity(n);
        d_red[src_idx] = 0.0;
        heap.push(HeapItem {
            cost: 0.0,
            node: src_idx,
        });
        while let Some(HeapItem { cost, node: u }) = heap.pop() {
            if cost > d_red[u] + 1e-12 {
                continue;
            }
            let u_id = table.participants[u];
            let pu = table.potentials[u];
            for &(v, w) in &table.adj[u] {
                let v_id = table.participants[v];
                if failure.blocks_edge(u_id, v_id) || failure.blocks_node(v_id) {
                    continue;
                }
                let w_red = (w + pu - table.potentials[v]).max(0.0);
                let nd = cost + w_red;
                if nd < d_red[v] - 1e-12 {
                    d_red[v] = nd;
                    parent[v] = u;
                    heap.push(HeapItem { cost: nd, node: v });
                }
            }
        }
        Self {
            src_idx,
            d_red,
            parent,
        }
    }

    fn extract_path(&self, table: &FlexAlgoTable, dst_idx: usize) -> Option<(Vec<usize>, f64)> {
        if !self.d_red[dst_idx].is_finite() {
            return None;
        }
        let n = table.participants.len();
        let mut path = Vec::new();
        let mut cur = dst_idx;
        for _ in 0..=n {
            path.push(cur);
            if cur == self.src_idx {
                break;
            }
            let p = self.parent[cur];
            if p == usize::MAX {
                return None;
            }
            cur = p;
        }
        if *path.last()? != self.src_idx {
            return None;
        }
        path.reverse();
        let cost = self.d_red[dst_idx] - table.potentials[self.src_idx] + table.potentials[dst_idx];
        Some((path, cost))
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
    heap.push(HeapItem {
        cost: 0.0,
        node: src_idx,
    });
    while let Some(HeapItem { cost, node: u }) = heap.pop() {
        if cost > d_red[u] + 1e-12 {
            continue;
        }
        if u == dst_idx {
            break;
        }
        let u_id = table.participants[u];
        let pu = table.potentials[u];
        for &(v, w) in &table.adj[u] {
            let v_id = table.participants[v];
            if failure.blocks_edge(u_id, v_id) || failure.blocks_node(v_id) {
                continue;
            }
            let w_red = (w + pu - table.potentials[v]).max(0.0);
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
/// segment list under pre-failure forwarding tables (Mythos 2.3 Bug-2 fix; O(L^2) via H6-X2).
fn encode_repair_greedy(
    table: &FlexAlgoTable,
    path: &[usize],
    failure: FailureTarget,
) -> Vec<RepairSegment> {
    if path.len() < 2 {
        return Vec::new();
    }
    let resolved = ResolvedFailure::resolve(table, failure);
    let dst = *path.last().unwrap();
    // If direct next-hop `path[1]` already avoids `F` along all pre-failure ECMP paths to `dst`,
    // this is a zero-encap direct LFA!
    if resolved.avoids_all_ecmp(table, path[1], dst) {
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
            if resolved.avoids_all_ecmp(table, cur, cand) {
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
            if best_k == path.len() - 1 || resolved.avoids_all_ecmp(table, target, dst) {
                break;
            }
            cur_pos = best_k;
        }
    }
    segs
}

fn finalize_repair(
    table: &FlexAlgoTable,
    plr: NodeId,
    dst: NodeId,
    failure: FailureTarget,
    mode: &'static str,
    path_opt: Option<(Vec<usize>, f64)>,
) -> TiLfaRepair {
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

/// Computes TI-LFA Option A1 repair for `(plr, dst)` protecting primary next-hop `primary_nh`.
/// Defaults to **node protection** of `primary_nh`, falling back to **link protection** when
/// `dst == primary_nh` or node protection disconnects `dst`.
pub fn compute_tilfa_repair(
    table: &FlexAlgoTable,
    plr: NodeId,
    primary_nh: NodeId,
    dst: NodeId,
) -> TiLfaRepair {
    let link_fail = FailureTarget::Link {
        u: plr,
        v: primary_nh,
    };
    let node_fail = FailureTarget::Node {
        failed: primary_nh,
        plr,
    };

    let (Some(&plr_i), Some(&dst_i)) = (table.node_idx.get(&plr), table.node_idx.get(&dst)) else {
        return finalize_repair(table, plr, dst, link_fail, "none", None);
    };

    // Try node protection first when dst != primary_nh; otherwise fall back to link protection.
    let (failure, mode, path_opt) = if dst != primary_nh {
        if let Some(p) = post_convergence_path(table, plr_i, dst_i, node_fail) {
            (node_fail, "node", Some(p))
        } else {
            (
                link_fail,
                "link-fallback",
                post_convergence_path(table, plr_i, dst_i, link_fail),
            )
        }
    } else {
        (
            link_fail,
            "link",
            post_convergence_path(table, plr_i, dst_i, link_fail),
        )
    };

    finalize_repair(table, plr, dst, failure, mode, path_opt)
}

/// Batched TI-LFA repair computation for all destinations reachable from `plr` (H6-X3).
/// Groups destinations by their first ECMP `primary_nh` and runs at most ONE full Dijkstra per
/// `(primary_nh, node_fail)` and (lazily when needed) ONE per `(primary_nh, link_fail)`,
/// producing results bit-identical to calling [`compute_tilfa_repair`] per destination.
pub fn compute_tilfa_repairs_for_plr(
    table: &FlexAlgoTable,
    plr: NodeId,
) -> Vec<(NodeId, NodeId, TiLfaRepair)> {
    let Some(&plr_i) = table.node_idx.get(&plr) else {
        return Vec::new();
    };
    let mut by_primary: BTreeMap<NodeId, Vec<(usize, NodeId)>> = BTreeMap::new();
    for (dst_i, &dst) in table.participants.iter().enumerate() {
        if dst == plr {
            continue;
        }
        let primary_nh = if let Some(nhs) = table.stored_next_hops_idx(plr_i, dst_i) {
            nhs.first().map(|&nh_i| table.participants[nh_i])
        } else {
            table.ecmp_next_hops(plr, dst).into_iter().next()
        };
        if let Some(pnh) = primary_nh {
            by_primary.entry(pnh).or_default().push((dst_i, dst));
        }
    }

    let mut out = Vec::with_capacity(table.participants.len().saturating_sub(1));
    for (primary_nh, dsts) in by_primary {
        out.extend(compute_tilfa_repairs_for_single_primary_nh(
            table, plr, plr_i, primary_nh, &dsts,
        ));
    }
    out
}

/// Per-primary-next-hop failure repair batch plus elapsed computation time in milliseconds.
pub type PlrFailureRepairGroup = (NodeId, Vec<(NodeId, NodeId, TiLfaRepair)>, f64);

/// Computes all TI-LFA repairs for a single primary next-hop failure (`Gate W1 P2-16` per-failure timing).
pub fn compute_tilfa_repairs_for_plr_per_failure(
    table: &FlexAlgoTable,
    plr: NodeId,
) -> Vec<PlrFailureRepairGroup> {
    let Some(&plr_i) = table.node_idx.get(&plr) else {
        return Vec::new();
    };
    let mut by_primary: BTreeMap<NodeId, Vec<(usize, NodeId)>> = BTreeMap::new();
    for (dst_i, &dst) in table.participants.iter().enumerate() {
        if dst == plr {
            continue;
        }
        let primary_nh = if let Some(nhs) = table.stored_next_hops_idx(plr_i, dst_i) {
            nhs.first().map(|&nh_i| table.participants[nh_i])
        } else {
            table.ecmp_next_hops(plr, dst).into_iter().next()
        };
        if let Some(pnh) = primary_nh {
            by_primary.entry(pnh).or_default().push((dst_i, dst));
        }
    }
    let mut groups = Vec::with_capacity(by_primary.len());
    for (primary_nh, dsts) in by_primary {
        let t0 = std::time::Instant::now();
        let reps =
            compute_tilfa_repairs_for_single_primary_nh(table, plr, plr_i, primary_nh, &dsts);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        groups.push((primary_nh, reps, ms));
    }
    groups
}

fn compute_tilfa_repairs_for_single_primary_nh(
    table: &FlexAlgoTable,
    plr: NodeId,
    plr_i: usize,
    primary_nh: NodeId,
    dsts: &[(usize, NodeId)],
) -> Vec<(NodeId, NodeId, TiLfaRepair)> {
    let node_fail = FailureTarget::Node {
        failed: primary_nh,
        plr,
    };
    let link_fail = FailureTarget::Link {
        u: plr,
        v: primary_nh,
    };
    let need_node_spt = dsts.iter().any(|&(_, d)| d != primary_nh);
    let node_spt = need_node_spt.then(|| FailureSpt::compute(table, plr_i, node_fail));
    let mut link_spt: Option<FailureSpt> = None;

    let mut out = Vec::with_capacity(dsts.len());
    for &(dst_i, dst) in dsts {
        let (failure, mode, path_opt) = if dst != primary_nh {
            if let Some(p) = node_spt.as_ref().and_then(|s| s.extract_path(table, dst_i)) {
                (node_fail, "node", Some(p))
            } else {
                let ls =
                    link_spt.get_or_insert_with(|| FailureSpt::compute(table, plr_i, link_fail));
                (link_fail, "link-fallback", ls.extract_path(table, dst_i))
            }
        } else {
            let ls = link_spt.get_or_insert_with(|| FailureSpt::compute(table, plr_i, link_fail));
            (link_fail, "link", ls.extract_path(table, dst_i))
        };
        let rep = finalize_repair(table, plr, dst, failure, mode, path_opt);
        out.push((primary_nh, dst, rep));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flex_algo::compute_flex_algo_table_full;
    use crate::verifier::build_random_asymmetric_flex_input;
    use veer_common::{FlexAlgoDef, FlexMetricKind};

    fn ref_avoids_failure_scan(
        table: &FlexAlgoTable,
        src_idx: usize,
        dst_idx: usize,
        failure: FailureTarget,
    ) -> bool {
        if !table.dist_idx(src_idx, dst_idx).is_finite() {
            return false;
        }
        let src_id = table.participants[src_idx];
        let dst_id = table.participants[dst_idx];
        if failure.blocks_node(src_id) || failure.blocks_node(dst_id) {
            return false;
        }
        let n = table.participants.len();
        for u in 0..n {
            if !table.dist_idx(src_idx, u).is_finite() {
                continue;
            }
            let u_id = table.participants[u];
            for &(v, w) in &table.adj[u] {
                if !table.dist_idx(v, dst_idx).is_finite() {
                    continue;
                }
                let on_sp = (table.dist_idx(src_idx, u) + w + table.dist_idx(v, dst_idx)
                    - table.dist_idx(src_idx, dst_idx))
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

    #[test]
    fn o1_avoids_failure_and_batched_spt_match_reference_10k_seeds() {
        let fad = FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: None,
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        };
        let mut checked_repairs = 0usize;
        for seed in 1u64..=10_000u64 {
            let n_nodes = 4 + (seed % 5) as usize; // 4..=8 nodes
            let (input, _) = build_random_asymmetric_flex_input(seed, n_nodes, &fad);
            let Some(table) = compute_flex_algo_table_full(&fad, &input) else {
                continue;
            };
            let plr = table.participants[0];
            let batched = compute_tilfa_repairs_for_plr(&table, plr);
            let mut by_dst = BTreeMap::new();
            for (pnh, dst, rep) in batched {
                by_dst.insert((pnh, dst), rep);
            }
            for (d_i, &dst) in table.participants.iter().enumerate() {
                if dst == plr {
                    continue;
                }
                let Some(&nh_i) = table.next_hops[0][d_i].first() else {
                    continue;
                };
                let pnh = table.participants[nh_i];
                let old = compute_tilfa_repair(&table, plr, pnh, dst);
                let new = by_dst
                    .get(&(pnh, dst))
                    .expect("batched result must contain every reachable dst");
                assert_eq!(old.segments, new.segments, "seed {seed} dst {dst} segments");
                assert_eq!(old.status, new.status, "seed {seed} dst {dst} status");
                assert_eq!(
                    old.first_hop, new.first_hop,
                    "seed {seed} dst {dst} first_hop"
                );
                assert_eq!(
                    old.post_conv_path, new.post_conv_path,
                    "seed {seed} dst {dst} path"
                );
                assert_eq!(
                    old.protection_mode, new.protection_mode,
                    "seed {seed} dst {dst} mode"
                );
                checked_repairs += 1;

                // Cross-check O(1) avoids_failure_all_ecmp vs full edge scan on first 500 seeds.
                if seed <= 500 {
                    for s_i in 0..table.participants.len() {
                        assert_eq!(
                            avoids_failure_all_ecmp(&table, s_i, d_i, old.failure),
                            ref_avoids_failure_scan(&table, s_i, d_i, old.failure),
                            "seed {seed} s={s_i} d={d_i} failure={:?}",
                            old.failure
                        );
                    }
                }
            }
        }
        assert!(
            checked_repairs > 40_000,
            "checked {checked_repairs} repairs across 10k seeds"
        );
    }
}
