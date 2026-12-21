// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::graph::{DenseGraph, TopologyGraph};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use veer_common::{AbstractPath, EdgeKey, NodeId};

static CSPF_PAIR_REJECTED_NON_SIMPLE: AtomicU64 = AtomicU64::new(0);
static CSPF_PAIR_REJECTED_NOT_DISJOINT: AtomicU64 = AtomicU64::new(0);

/// Returns cumulative Color 30 pair-validation rejections `(non_simple, not_disjoint)`.
pub fn cspf_pair_rejected_counts() -> (u64, u64) {
    (
        CSPF_PAIR_REJECTED_NON_SIMPLE.load(Ordering::Relaxed),
        CSPF_PAIR_REJECTED_NOT_DISJOINT.load(Ordering::Relaxed),
    )
}

#[derive(Debug, Clone)]
pub struct DisjointPaths {
    pub primary: AbstractPath,
    /// Optional backup so Color 30 never freezes on a dead primary when no disjoint backup exists (Mythos C1).
    pub backup: Option<AbstractPath>,
    pub node_disjoint: bool,
    pub edge_disjoint: bool,
}

#[derive(Debug, Clone)]
pub struct WidestResult {
    pub path: AbstractPath,
    pub degraded: bool, // true if min_capacity_mbps constraint had to be relaxed
}

/// H11: Compact 16-byte label for 2-label non-backtracking hop-bounded DP.
/// Maintaining two labels per `(k, node)` with distinct immediate predecessors forbids
/// immediate 2-cycle bounces (`u -> v -> u`), making hop-bounded DP exact whenever all
/// negative cycles are 2-cycles (sub-ms intra-region noise) and guaranteeing minimum-hop simple
/// path extraction whenever all negative cycles have length 2 (any undetected longer negative
/// cycle falls back safely via `max_loss = 1.0` / emergency unit-cost search).
#[derive(Debug, Clone, Copy)]
struct DpLabel {
    dist: f64,
    prev_node: u32,
    prev_label: u8,
}

const _: () = assert!(std::mem::size_of::<DpLabel>() == 16);

impl DpLabel {
    const EMPTY: Self = Self {
        dist: f64::INFINITY,
        prev_node: u32::MAX,
        prev_label: 0,
    };
}

#[inline]
fn best_nonbacktracking(prev_slot: &[DpLabel; 2], dst: u32) -> Option<(f64, u8)> {
    let l0 = prev_slot[0];
    if l0.dist.is_finite() {
        if l0.prev_node != dst {
            return Some((l0.dist, 0));
        }
        let l1 = prev_slot[1];
        if l1.dist.is_finite() {
            return Some((l1.dist, 1));
        }
    }
    None
}

#[inline]
fn insert_dp_label(slot: &mut [DpLabel; 2], cand: f64, prev_node: u32, prev_label: u8) {
    let new_lbl = DpLabel {
        dist: cand,
        prev_node,
        prev_label,
    };
    if slot[0].prev_node == prev_node {
        if cand < slot[0].dist - 1e-9 {
            slot[0] = new_lbl;
        }
        return;
    }
    if cand < slot[0].dist - 1e-9 {
        slot[1] = slot[0];
        slot[0] = new_lbl;
        return;
    }
    if slot[1].prev_node == prev_node {
        if cand < slot[1].dist - 1e-9 {
            slot[1] = new_lbl;
        }
        return;
    }
    if cand < slot[1].dist - 1e-9 {
        slot[1] = new_lbl;
    }
}

/// P2-1 + H11: Per-tick single-source non-backtracking 2-label shortest-path DP table shared
/// across policies with identical `(src, max_hops, max_loss_ratio, unit_cost)` keys.
#[derive(Debug, Clone)]
struct SsTable {
    n: usize,
    max_hops: usize,
    src_idx: usize,
    labels: Vec<[DpLabel; 2]>,
}

/// Traces back the minimum-cost **simple** (loop-free) path across `k in 1..=max_hops` and both
/// non-backtracking labels (`0..2`).
fn extract_best_simple_hops(
    nodes: &[NodeId],
    n: usize,
    max_hops: usize,
    dst_idx: usize,
    labels: &[[DpLabel; 2]],
) -> Option<Vec<NodeId>> {
    let mut cands: Vec<(f64, usize, u8)> = Vec::with_capacity(max_hops * 2);
    for k in 1..=max_hops {
        let slot = &labels[k * n + dst_idx];
        for (lbl_idx, l) in slot.iter().enumerate() {
            if l.dist.is_finite() {
                cands.push((l.dist, k, lbl_idx as u8));
            }
        }
    }
    cands.sort_by(|a, b| {
        a.0.total_cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, k, start_lbl) in cands {
        let mut cur_k = k;
        let mut cur = dst_idx;
        let mut cur_lbl = start_lbl;
        let mut hops = Vec::with_capacity(cur_k + 1);
        hops.push(nodes[cur]);
        let mut simple = true;
        while cur_k > 0 {
            let entry = labels[cur_k * n + cur][cur_lbl as usize];
            if entry.prev_node == u32::MAX {
                simple = false;
                break;
            }
            let prev = entry.prev_node as usize;
            let pnode = nodes[prev];
            if hops.contains(&pnode) {
                simple = false;
                break;
            }
            hops.push(pnode);
            cur = prev;
            cur_lbl = entry.prev_label;
            cur_k -= 1;
        }
        if simple {
            hops.reverse();
            return Some(hops);
        }
    }
    None
}

impl SsTable {
    fn extract_hops(&self, dg: &DenseGraph, dst: NodeId) -> Option<Vec<NodeId>> {
        let dst_idx = dg.idx(dst)?;
        if dst_idx == self.src_idx {
            return None;
        }
        extract_best_simple_hops(&dg.nodes, self.n, self.max_hops, dst_idx, &self.labels)
    }
}

#[derive(Debug, Default)]
pub struct SingleSourceCache {
    tables: BTreeMap<(NodeId, usize, u64, bool), Option<SsTable>>,
}

impl SingleSourceCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_color10_hops(
        &mut self,
        dg: &DenseGraph,
        src: NodeId,
        dst: NodeId,
        max_hops: usize,
        max_loss_ratio: f64,
        unit_cost: bool,
    ) -> Option<Vec<NodeId>> {
        let key = (src, max_hops, max_loss_ratio.to_bits(), unit_cost);
        let entry = self
            .tables
            .entry(key)
            .or_insert_with(|| compute_ss_table(dg, src, max_hops, max_loss_ratio, unit_cost));
        entry.as_ref()?.extract_hops(dg, dst)
    }
}

fn compute_ss_table(
    dg: &DenseGraph,
    src: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    unit_cost: bool,
) -> Option<SsTable> {
    let n = dg.len();
    if n == 0 || max_hops == 0 {
        return None;
    }
    let src_idx = dg.idx(src)?;
    let size = (max_hops + 1) * n;
    let mut labels = vec![[DpLabel::EMPTY; 2]; size];
    labels[src_idx][0] = DpLabel {
        dist: 0.0,
        prev_node: u32::MAX,
        prev_label: 0,
    };

    for k in 1..=max_hops {
        let prev_row = (k - 1) * n;
        let cur_row = k * n;
        for u in 0..n {
            let prev_slot = labels[prev_row + u];
            if !prev_slot[0].dist.is_finite() {
                continue;
            }
            let u32_u = u as u32;
            for e in &dg.edges[dg.offsets[u]..dg.offsets[u + 1]] {
                if e.loss_ratio > max_loss_ratio {
                    continue;
                }
                let Some((pd, src_lbl)) = best_nonbacktracking(&prev_slot, e.dst as u32) else {
                    continue;
                };
                let w = if unit_cost { 1.0 } else { e.cost };
                insert_dp_label(&mut labels[cur_row + e.dst], pd + w, u32_u, src_lbl);
            }
        }
    }
    Some(SsTable {
        n,
        max_hops,
        src_idx,
        labels,
    })
}

/// Color 10: hop-bounded Bellman-Ford shortest path on asymmetric directed edge costs.
/// Does NOT clamp negative edge weights (preserves gauge cancellation invariance).
pub fn solve_color10_bellman_ford(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    excluded_nodes: &BTreeSet<NodeId>,
    excluded_edges: &BTreeSet<EdgeKey>,
) -> Option<AbstractPath> {
    if graph.negative_cycle || src == dst || max_hops == 0 {
        return None;
    }
    bellman_ford_cost(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        excluded_nodes,
        excluded_edges,
        false,
    )
}

/// Color 10 with soft degradation & emergency negative-cycle bypass (Mythos C1).
pub fn solve_color10_with_fallback(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    emergency: bool,
) -> Option<(AbstractPath, bool)> {
    let dg = graph.to_dense();
    let mut cache = SingleSourceCache::new();
    solve_color10_cached(graph, &dg, &mut cache, src, dst, max_hops, max_loss_ratio, emergency)
}

#[allow(clippy::too_many_arguments)]
pub fn solve_color10_cached(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    cache: &mut SingleSourceCache,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    emergency: bool,
) -> Option<(AbstractPath, bool)> {
    if src == dst || max_hops == 0 {
        return None;
    }
    if !graph.negative_cycle {
        if let Some(hops) = cache.get_color10_hops(dg, src, dst, max_hops, max_loss_ratio, false) {
            if let Some(p) = graph.summarize_path(&hops) {
                return Some((p, false));
            }
        }
        if let Some(hops) = cache.get_color10_hops(dg, src, dst, max_hops, 1.0, false) {
            if let Some(p) = graph.summarize_path(&hops) {
                return Some((p, true));
            }
        }
    }
    if emergency {
        if let Some(hops) = cache.get_color10_hops(dg, src, dst, max_hops, 1.0, true) {
            if let Some(p) = graph.summarize_path(&hops) {
                return Some((p, true));
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn bellman_ford_cost(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    excluded_nodes: &BTreeSet<NodeId>,
    excluded_edges: &BTreeSet<EdgeKey>,
    unit_cost: bool,
) -> Option<AbstractPath> {
    let nodes = graph.nodes();
    let n = nodes.len();
    if n == 0 || src == dst || max_hops == 0 {
        return None;
    }
    let mut node_idx = BTreeMap::new();
    for (i, &nid) in nodes.iter().enumerate() {
        node_idx.insert(nid, i);
    }
    let s_i = *node_idx.get(&src)?;
    let d_i = *node_idx.get(&dst)?;

    let mut active = Vec::with_capacity(graph.edges.len());
    for (&k, e) in &graph.edges {
        if e.link_down
            || e.loss_ratio > max_loss_ratio
            || excluded_edges.contains(&k)
            || excluded_nodes.contains(&k.src)
            || excluded_nodes.contains(&k.dst)
        {
            continue;
        }
        let w = if unit_cost { 1.0 } else { e.color10_cost() };
        active.push((node_idx[&k.src], node_idx[&k.dst], w));
    }
    if active.is_empty() {
        return None;
    }

    let mut labels = vec![[DpLabel::EMPTY; 2]; (max_hops + 1) * n];
    labels[s_i][0] = DpLabel {
        dist: 0.0,
        prev_node: u32::MAX,
        prev_label: 0,
    };

    for k in 1..=max_hops {
        let prev_row = (k - 1) * n;
        let cur_row = k * n;
        for &(u, v, w) in &active {
            let prev_slot = labels[prev_row + u];
            let Some((pd, src_lbl)) = best_nonbacktracking(&prev_slot, v as u32) else {
                continue;
            };
            insert_dp_label(&mut labels[cur_row + v], pd + w, u as u32, src_lbl);
        }
    }

    let hops = extract_best_simple_hops(&nodes, n, max_hops, d_i, &labels)?;
    graph.summarize_path(&hops)
}

/// Color 20: Exact two-phase Widest-Path using dense flat DP (P2-1).
pub fn solve_color20_widest_path(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_capacity_mbps: Option<f64>,
    max_loss_ratio: f64,
    use_residual_bw: bool,
) -> Option<WidestResult> {
    let dg = graph.to_dense();
    solve_color20_dense(graph, &dg, src, dst, max_hops, min_capacity_mbps, max_loss_ratio, use_residual_bw)
}

#[allow(clippy::too_many_arguments)]
pub fn solve_color20_dense(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_capacity_mbps: Option<f64>,
    max_loss_ratio: f64,
    use_residual_bw: bool,
) -> Option<WidestResult> {
    if src == dst || max_hops == 0 {
        return None;
    }
    if let Some(min_cap) = min_capacity_mbps {
        if let Some(p) = two_phase_widest(graph, dg, src, dst, max_hops, min_cap, max_loss_ratio, use_residual_bw) {
            return Some(WidestResult { path: p, degraded: false });
        }
    }
    if let Some(p) = two_phase_widest(graph, dg, src, dst, max_hops, 0.0, max_loss_ratio, use_residual_bw) {
        return Some(WidestResult {
            path: p,
            degraded: min_capacity_mbps.is_some(),
        });
    }
    let p = two_phase_widest(graph, dg, src, dst, max_hops, 0.0, 1.0, use_residual_bw)?;
    Some(WidestResult { path: p, degraded: true })
}

#[allow(clippy::too_many_arguments)]
fn two_phase_widest(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_cap: f64,
    max_loss: f64,
    use_residual: bool,
) -> Option<AbstractPath> {
    let n = dg.len();
    let s_i = dg.idx(src)?;
    let d_i = dg.idx(dst)?;

    // Phase 1: exact widest bottleneck bandwidth W via flat hop-bounded DP.
    let mut best_w = vec![-1.0f64; (max_hops + 1) * n];
    best_w[s_i] = f64::INFINITY;
    for k in 1..=max_hops {
        let prev_row = (k - 1) * n;
        let cur_row = k * n;
        for u in 0..n {
            let pw = best_w[prev_row + u];
            if pw < 0.0 {
                continue;
            }
            for e in &dg.edges[dg.offsets[u]..dg.offsets[u + 1]] {
                if e.capacity_mbps < min_cap || e.loss_ratio > max_loss {
                    continue;
                }
                let bw = if use_residual { e.residual_mbps } else { e.capacity_mbps };
                let w = pw.min(bw);
                let slot = cur_row + e.dst;
                if w > best_w[slot] {
                    best_w[slot] = w;
                }
            }
        }
    }
    let max_width = (1..=max_hops)
        .map(|k| best_w[k * n + d_i])
        .fold(-1.0f64, f64::max);
    if max_width < 0.0 {
        return None;
    }

    // Phase 2: flat non-backtracking 2-label min-cost DP restricted to edges with bandwidth >= max_width (H11).
    let mut labels = vec![[DpLabel::EMPTY; 2]; (max_hops + 1) * n];
    labels[s_i][0] = DpLabel {
        dist: 0.0,
        prev_node: u32::MAX,
        prev_label: 0,
    };
    for k in 1..=max_hops {
        let prev_row = (k - 1) * n;
        let cur_row = k * n;
        for u in 0..n {
            let prev_slot = labels[prev_row + u];
            if !prev_slot[0].dist.is_finite() {
                continue;
            }
            let u32_u = u as u32;
            for e in &dg.edges[dg.offsets[u]..dg.offsets[u + 1]] {
                let bw = if use_residual { e.residual_mbps } else { e.capacity_mbps };
                if e.capacity_mbps < min_cap || bw < max_width - 1e-6 || e.loss_ratio > max_loss {
                    continue;
                }
                let Some((pd, src_lbl)) = best_nonbacktracking(&prev_slot, e.dst as u32) else {
                    continue;
                };
                let w = if dg.negative_cycle { 1.0 } else { e.cost };
                insert_dp_label(&mut labels[cur_row + e.dst], pd + w, u32_u, src_lbl);
            }
        }
    }
    let hops = extract_best_simple_hops(&dg.nodes, n, max_hops, d_i, &labels)?;
    graph.summarize_path(&hops)
}

/// Color 30: True minimum-total-cost disjoint pair via Bhandari/Suurballe with node splitting
/// and hop-bounded residual search (P2-1).
pub fn solve_color30_disjoint_pair(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
) -> Option<DisjointPaths> {
    let dg = graph.to_dense();
    let mut cache = SingleSourceCache::new();
    solve_color30_cached(graph, &dg, &mut cache, src, dst, max_hops, max_loss_ratio)
}

pub fn solve_color30_cached(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    cache: &mut SingleSourceCache,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
) -> Option<DisjointPaths> {
    if src == dst || max_hops == 0 {
        return None;
    }

    if let Some((p1, p2)) = bhandari_disjoint(graph, dg, src, dst, max_hops, max_loss_ratio, true) {
        return Some(DisjointPaths {
            primary: p1,
            backup: Some(p2),
            node_disjoint: true,
            edge_disjoint: true,
        });
    }
    if let Some((p1, p2)) = bhandari_disjoint(graph, dg, src, dst, max_hops, max_loss_ratio, false) {
        return Some(DisjointPaths {
            primary: p1,
            backup: Some(p2),
            node_disjoint: false,
            edge_disjoint: true,
        });
    }
    if max_loss_ratio < 1.0 {
        if let Some((p1, p2)) = bhandari_disjoint(graph, dg, src, dst, max_hops, 1.0, true) {
            return Some(DisjointPaths {
                primary: p1,
                backup: Some(p2),
                node_disjoint: true,
                edge_disjoint: true,
            });
        }
        if let Some((p1, p2)) = bhandari_disjoint(graph, dg, src, dst, max_hops, 1.0, false) {
            return Some(DisjointPaths {
                primary: p1,
                backup: Some(p2),
                node_disjoint: false,
                edge_disjoint: true,
            });
        }
    }
    let (primary, _) = solve_color10_cached(graph, dg, cache, src, dst, max_hops, max_loss_ratio, true)?;
    Some(DisjointPaths {
        primary,
        backup: None,
        node_disjoint: false,
        edge_disjoint: false,
    })
}

fn bhandari_disjoint(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    node_disjoint: bool,
) -> Option<(AbstractPath, AbstractPath)> {
    let n = dg.len();
    let s_idx = dg.idx(src)?;
    let d_idx = dg.idx(dst)?;

    let mut node_to_in = vec![0usize; n];
    let mut node_to_out = vec![0usize; n];
    let mut vert_to_node = Vec::with_capacity(if node_disjoint { n * 2 } else { n });
    let mut arcs: Vec<(usize, usize, f64, u8)> = Vec::with_capacity(dg.edges.len() + n); // (u, v, w, real_hop)

    for (i, &nid) in dg.nodes.iter().enumerate() {
        let vin = vert_to_node.len();
        vert_to_node.push(nid);
        node_to_in[i] = vin;
        if node_disjoint && i != s_idx && i != d_idx {
            let vout = vert_to_node.len();
            vert_to_node.push(nid);
            node_to_out[i] = vout;
            arcs.push((vin, vout, 0.0, 0));
        } else {
            node_to_out[i] = vin;
        }
    }
    let s_v = node_to_out[s_idx];
    let t_v = node_to_in[d_idx];
    let n_verts = vert_to_node.len();

    for e in &dg.edges {
        if e.loss_ratio > max_loss_ratio {
            continue;
        }
        let u_out = node_to_out[e.src];
        let v_in = node_to_in[e.dst];
        let cost = if dg.negative_cycle { 1.0 } else { e.cost };
        arcs.push((u_out, v_in, cost, 1));
    }

    // 1st shortest path P1 (preferring hop-bounded first, falling back to unbounded so trap graphs stay optimal).
    // In a node-split graph, a k-hop real path has (2*k - 1) arcs: k real arcs + (k-1) split arcs.
    let max_split_steps = if node_disjoint {
        max_hops.saturating_mul(2).saturating_sub(1)
    } else {
        max_hops
    };
    let p1_arcs = sp_bellman_ford_verts(n_verts, s_v, t_v, &arcs, Some(max_split_steps))
        .or_else(|| sp_bellman_ford_verts(n_verts, s_v, t_v, &arcs, None));

    if let Some(p1_arcs) = p1_arcs {
        let p1_set: BTreeSet<(usize, usize)> = p1_arcs.iter().map(|&(u, v, _)| (u, v)).collect();
        let mut res_arcs: Vec<(usize, usize, f64, u8)> = Vec::with_capacity(arcs.len());
        for &(u, v, w, h) in &arcs {
            if p1_set.contains(&(u, v)) {
                res_arcs.push((v, u, -w, h));
            } else {
                res_arcs.push((u, v, w, h));
            }
        }

        // 2nd shortest path P2 in residual graph: try unbounded first (handles Suurballe trap
        // augmentations), then strict hop-bounded DP if unbounded pair exceeded max_hops.
        if let Some(p2) = sp_bellman_ford_verts(n_verts, s_v, t_v, &res_arcs, None) {
            if let Some(pair) = trace_pair_from_arcs(
                graph,
                &vert_to_node,
                s_v,
                t_v,
                &p1_arcs,
                &p2,
                max_hops,
                node_disjoint,
            ) {
                return Some(pair);
            }
        }
        if let Some(p2b) = sp_bellman_ford_verts(n_verts, s_v, t_v, &res_arcs, Some(max_split_steps)) {
            if let Some(pair) = trace_pair_from_arcs(
                graph,
                &vert_to_node,
                s_v,
                t_v,
                &p1_arcs,
                &p2b,
                max_hops,
                node_disjoint,
            ) {
                return Some(pair);
            }
        }
    }

    // Fallback: explicit hop-bounded secondary search excluding P1's intermediate nodes or
    // undirected edges (catches cases where cheaper over-hop paths or reverse-edge collisions
    // caused residual augmentation to be rejected).
    let empty_nodes = BTreeSet::new();
    let empty_edges = BTreeSet::new();
    let p1 = bellman_ford_cost(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        &empty_nodes,
        &empty_edges,
        dg.negative_cycle,
    )?;
    let mut ex_nodes = BTreeSet::new();
    let mut ex_edges = BTreeSet::new();
    if node_disjoint {
        for &mid in p1.hops.iter().skip(1).take(p1.hops.len().saturating_sub(2)) {
            ex_nodes.insert(mid);
        }
        // Prevent reusing the exact same direct edge when p1 has 1 hop.
        if p1.hops.len() == 2 {
            ex_edges.insert(EdgeKey::new(p1.hops[0], p1.hops[1]));
            ex_edges.insert(EdgeKey::new(p1.hops[1], p1.hops[0]));
        }
    } else {
        for w in p1.hops.windows(2) {
            ex_edges.insert(EdgeKey::new(w[0], w[1]));
            ex_edges.insert(EdgeKey::new(w[1], w[0]));
        }
    }
    let p2 = bellman_ford_cost(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        &ex_nodes,
        &ex_edges,
        dg.negative_cycle,
    )?;
    if p1.cost_ms <= p2.cost_ms {
        Some((p1, p2))
    } else {
        Some((p2, p1))
    }
}

#[allow(clippy::too_many_arguments)]
fn trace_pair_from_arcs(
    graph: &TopologyGraph,
    vert_to_node: &[NodeId],
    s_v: usize,
    t_v: usize,
    p1_arcs: &[(usize, usize, f64)],
    p2_arcs: &[(usize, usize, f64)],
    max_hops: usize,
    node_disjoint: bool,
) -> Option<(AbstractPath, AbstractPath)> {
    let mut combined: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for &(u, v, _) in p1_arcs.iter().chain(p2_arcs.iter()) {
        if let Some(cnt) = combined.get_mut(&(v, u)) {
            if *cnt > 1 {
                *cnt -= 1;
            } else {
                combined.remove(&(v, u));
            }
        } else {
            *combined.entry((u, v)).or_insert(0) += 1;
        }
    }
    let mut adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (&(u, v), &cnt) in &combined {
        for _ in 0..cnt {
            adj.entry(u).or_default().push(v);
        }
    }
    let path_a_v = trace_path(s_v, t_v, &mut adj)?;
    let path_b_v = trace_path(s_v, t_v, &mut adj)?;

    let to_nodes = |vs: &[usize]| -> Vec<NodeId> {
        let mut out = Vec::new();
        for &v in vs {
            let nid = vert_to_node[v];
            if out.last() != Some(&nid) {
                out.push(nid);
            }
        }
        out
    };
    let na = to_nodes(&path_a_v);
    let nb = to_nodes(&path_b_v);
    let src_id = vert_to_node[s_v];
    let dst_id = vert_to_node[t_v];
    let is_simple_sd = |p: &[NodeId]| -> bool {
        if p.len() < 2 || p.first() != Some(&src_id) || p.last() != Some(&dst_id) {
            return false;
        }
        let mut seen = BTreeSet::new();
        p.iter().all(|&nid| seen.insert(nid))
    };
    if !is_simple_sd(&na) || !is_simple_sd(&nb) {
        CSPF_PAIR_REJECTED_NON_SIMPLE.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    if na.len() - 1 > max_hops || nb.len() - 1 > max_hops {
        return None;
    }
    if node_disjoint {
        let mid_a: BTreeSet<NodeId> = na[1..na.len() - 1].iter().copied().collect();
        if nb[1..nb.len() - 1].iter().any(|nid| mid_a.contains(nid)) {
            CSPF_PAIR_REJECTED_NOT_DISJOINT.fetch_add(1, Ordering::Relaxed);
            return None;
        }
    } else {
        let undir = |p: &[NodeId]| -> BTreeSet<(NodeId, NodeId)> {
            p.windows(2)
                .map(|w| if w[0] < w[1] { (w[0], w[1]) } else { (w[1], w[0]) })
                .collect()
        };
        if !undir(&na).is_disjoint(&undir(&nb)) {
            CSPF_PAIR_REJECTED_NOT_DISJOINT.fetch_add(1, Ordering::Relaxed);
            return None;
        }
    }
    let pa = graph.summarize_path(&na)?;
    let pb = graph.summarize_path(&nb)?;
    if pa.cost_ms <= pb.cost_ms {
        Some((pa, pb))
    } else {
        Some((pb, pa))
    }
}

fn sp_bellman_ford_verts(
    n: usize,
    src: usize,
    dst: usize,
    arcs: &[(usize, usize, f64, u8)],
    max_steps: Option<usize>,
) -> Option<Vec<(usize, usize, f64)>> {
    if let Some(limit) = max_steps {
        if limit == 0 || n == 0 {
            return None;
        }
        // True step-bounded 2D DP so `limit` strictly bounds arc count (no in-place cascade).
        let mut best_dist = vec![f64::INFINITY; (limit + 1) * n];
        let mut parent: Vec<Option<(usize, f64)>> = vec![None; (limit + 1) * n];
        best_dist[src] = 0.0;
        for k in 1..=limit {
            let prev_row = (k - 1) * n;
            let cur_row = k * n;
            for &(u, v, w, _h) in arcs {
                let du = best_dist[prev_row + u];
                if du.is_finite() && du + w < best_dist[cur_row + v] - 1e-9 {
                    best_dist[cur_row + v] = du + w;
                    parent[cur_row + v] = Some((u, w));
                }
            }
        }
        let mut best_k = None;
        let mut best_cost = f64::INFINITY;
        for k in 1..=limit {
            let c = best_dist[k * n + dst];
            if c < best_cost {
                best_cost = c;
                best_k = Some(k);
            }
        }
        let mut cur_k = best_k?;
        let mut cur = dst;
        let mut out = Vec::with_capacity(cur_k);
        while cur_k > 0 {
            let (u, w) = parent[cur_k * n + cur]?;
            out.push((u, cur, w));
            cur = u;
            cur_k -= 1;
        }
        if cur != src {
            return None;
        }
        out.reverse();
        return Some(out);
    }

    let limit = n.saturating_sub(1);
    let mut dist = vec![f64::INFINITY; n];
    let mut parent: Vec<Option<(usize, f64)>> = vec![None; n];
    dist[src] = 0.0;
    for _ in 0..limit {
        let mut changed = false;
        for &(u, v, w, _h) in arcs {
            if dist[u].is_finite() && dist[u] + w < dist[v] - 1e-9 {
                dist[v] = dist[u] + w;
                parent[v] = Some((u, w));
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    if !dist[dst].is_finite() {
        return None;
    }
    let mut out = Vec::new();
    let mut cur = dst;
    let mut steps = 0;
    while cur != src {
        steps += 1;
        if steps > n {
            return None;
        }
        let (u, w) = parent[cur]?;
        out.push((u, cur, w));
        cur = u;
    }
    out.reverse();
    Some(out)
}

fn trace_path(src: usize, dst: usize, adj: &mut BTreeMap<usize, Vec<usize>>) -> Option<Vec<usize>> {
    let mut path = vec![src];
    let mut cur = src;
    for _ in 0..64 {
        if cur == dst {
            return Some(path);
        }
        let list = adj.get_mut(&cur)?;
        if list.is_empty() {
            return None;
        }
        let nxt = list.remove(0);
        path.push(nxt);
        cur = nxt;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GraphEdge;

    fn mk(delay_ms: f64, cap: f64, loss: f64) -> GraphEdge {
        GraphEdge {
            delay_ms,
            jitter_ms: 0.0,
            loss_ratio: loss,
            rtt_ms: delay_ms.abs() * 2.0,
            capacity_mbps: cap,
            residual_mbps: cap,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        }
    }

    #[test]
    fn suurballe_solves_stage2_trap_graph_node_disjoint() {
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mut g = TopologyGraph::new();
        g.insert_edge(n1, n2, mk(27.0, 300.0, 0.0));
        g.insert_edge(n2, n1, mk(35.0, 600.0, 0.0));
        g.insert_edge(n2, n3, mk(47.0, 1700.0, 0.0));
        g.insert_edge(n3, n2, mk(53.0, 1700.0, 0.0));
        g.insert_edge(n3, n4, mk(5.0, 480.0, 0.0));
        g.insert_edge(n4, n3, mk(3.0, 480.0, 0.0));
        g.insert_edge(n2, n4, mk(82.0, 480.0, 0.0));
        g.insert_edge(n4, n2, mk(55.0, 480.0, 0.0));
        g.insert_edge(n1, n3, mk(94.0, 200.0, 0.0));
        g.insert_edge(n3, n1, mk(85.0, 300.0, 0.0));

        let pair = solve_color30_disjoint_pair(&g, n1, n4, 5, 0.02).unwrap();
        assert!(pair.node_disjoint, "expected strictly node-disjoint pair!");
        let bk = pair.backup.expect("expected backup path");
        assert_eq!(pair.primary.hops, vec![n1, n3, n4]);
        assert_eq!(bk.hops, vec![n1, n2, n4]);
    }

    #[test]
    fn color30_returns_primary_even_when_no_backup_exists() {
        let (n1, _n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mut g = TopologyGraph::new();
        g.insert_edge(n1, n3, mk(90.0, 200.0, 0.0));
        g.insert_edge(n3, n4, mk(5.0, 480.0, 0.0));
        let pair = solve_color30_disjoint_pair(&g, n1, n4, 5, 0.02).unwrap();
        assert_eq!(pair.primary.hops, vec![n1, n3, n4]);
        assert!(pair.backup.is_none());
    }

    #[test]
    fn color20_two_phase_avoids_substructure_bug() {
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mut g = TopologyGraph::new();
        g.insert_edge(n1, n2, mk(100.0, 500.0, 0.0));
        g.insert_edge(n2, n3, mk(10.0, 500.0, 0.0));
        g.insert_edge(n1, n3, mk(10.0, 300.0, 0.0));
        g.insert_edge(n3, n4, mk(1.0, 200.0, 0.0));
        let res = solve_color20_widest_path(&g, n1, n4, 5, None, 0.02, false).unwrap();
        assert_eq!(res.path.hops, vec![n1, n3, n4]);
        assert!(!res.degraded);
    }

    #[test]
    fn color10_fallback_handles_high_loss_and_negative_cycle() {
        let (n1, n2) = (NodeId::new(1).unwrap(), NodeId::new(2).unwrap());
        let mut g = TopologyGraph::new();
        g.insert_edge(n1, n2, mk(10.0, 100.0, 0.05));
        assert!(solve_color10_bellman_ford(&g, n1, n2, 5, 0.02, &BTreeSet::new(), &BTreeSet::new()).is_none());
        let (p, degraded) = solve_color10_with_fallback(&g, n1, n2, 5, 0.02, true).unwrap();
        assert_eq!(p.hops, vec![n1, n2]);
        assert!(degraded);

        g.negative_cycle = true;
        let (p2, deg2) = solve_color10_with_fallback(&g, n1, n2, 5, 0.02, true).unwrap();
        assert_eq!(p2.hops, vec![n1, n2]);
        assert!(deg2);
    }

    #[test]
    fn dense_single_source_100_pop_100_policy_scale() {
        let mut g = TopologyGraph::new();
        for i in 1u16..=100u16 {
            let u = NodeId::new(i).unwrap();
            for step in [1u16, 2, 5, 10, 20, 50] {
                let j = ((i - 1 + step) % 100) + 1;
                if j != i {
                    let v = NodeId::new(j).unwrap();
                    let d = 5.0 + ((i * 7 + j * 3) % 40) as f64;
                    let cap = 200.0 + ((i * 11 + j) % 800) as f64;
                    g.insert_edge(u, v, mk(d, cap, 0.0));
                }
            }
        }
        let src = NodeId::new(1).unwrap();
        let dg = g.to_dense();
        let mut cache = SingleSourceCache::new();
        let t0 = std::time::Instant::now();
        let mut ok_count = 0usize;
        for dst_i in 2u16..=100u16 {
            let dst = NodeId::new(dst_i).unwrap();
            if solve_color10_cached(&g, &dg, &mut cache, src, dst, 6, 0.02, false).is_some() {
                ok_count += 1;
            }
        }
        let elapsed = t0.elapsed();
        eprintln!(
            "BENCH dense_single_source_100_pop_100_policy: ok={ok_count}/99 elapsed={elapsed:?} ({:.1} us/policy)",
            elapsed.as_micros() as f64 / 99.0
        );
        assert_eq!(ok_count, 99);
        // Debug mode is slower; assert generous bound in debug and print exact elapsed.
        assert!(elapsed.as_millis() < 500, "dense 100-PoP solve too slow: {elapsed:?}");
    }

    #[test]
    fn to_dense_and_summarize_skip_link_down_edges() {
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mut g = TopologyGraph::new();
        g.insert_edge(n1, n2, mk(15.0, 1000.0, 0.0));
        g.insert_edge(n2, n4, mk(25.0, 1000.0, 0.0));
        g.insert_edge(n1, n3, mk(40.0, 1000.0, 0.0));
        g.insert_edge(n3, n4, mk(5.0, 1000.0, 0.0));

        // Mutate link_down in place (matches urgent LSA / RTMGRP_LINK / silent timeout paths).
        g.edges.get_mut(&EdgeKey::new(n2, n4)).unwrap().link_down = true;
        let (p, deg) = solve_color10_with_fallback(&g, n1, n4, 5, 0.02, true).unwrap();
        assert_eq!(p.hops, vec![n1, n3, n4]);
        assert!(!deg);
        assert!(g.summarize_path(&[n1, n2, n4]).is_none());
    }

    #[test]
    fn color30_finds_hop_bounded_backup_despite_cheaper_overhop_path() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let mut g = TopologyGraph::new();
        // P1: 1 -> 2 -> 4 (2 hops, cost 10)
        g.insert_edge(n(1), n(2), mk(5.0, 100.0, 0.0));
        g.insert_edge(n(2), n(4), mk(5.0, 100.0, 0.0));
        // Over-hop cheaper path: 1 -> 3 -> 5 -> 6 -> 4 (4 hops > max_hops=3, cost 12)
        g.insert_edge(n(1), n(3), mk(3.0, 100.0, 0.0));
        g.insert_edge(n(3), n(5), mk(3.0, 100.0, 0.0));
        g.insert_edge(n(5), n(6), mk(3.0, 100.0, 0.0));
        g.insert_edge(n(6), n(4), mk(3.0, 100.0, 0.0));
        // Valid hop-bounded backup: 1 -> 7 -> 4 (2 hops <= max_hops=3, cost 20)
        g.insert_edge(n(1), n(7), mk(10.0, 100.0, 0.0));
        g.insert_edge(n(7), n(4), mk(10.0, 100.0, 0.0));

        let pair = solve_color30_disjoint_pair(&g, n(1), n(4), 3, 0.02).unwrap();
        assert!(pair.node_disjoint);
        assert_eq!(pair.primary.hops, vec![n(1), n(2), n(4)]);
        let bk = pair.backup.expect("expected hop-bounded disjoint backup [1, 7, 4]");
        assert_eq!(bk.hops, vec![n(1), n(7), n(4)]);
    }

    #[test]
    fn sub_ms_negative_2cycle_still_extracts_simple_path_without_degrading() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let mut g = TopologyGraph::new();
        // Intra-region sub-ms pair (2 <-> 3) whose reciprocal sum is slightly negative (-0.25 ms),
        // above gauge.rs's -1.0 ms hard-cycle cutoff.
        g.insert_edge(n(1), n(2), mk(0.30, 1000.0, 0.0));
        g.insert_edge(n(2), n(3), mk(-0.15, 1000.0, 0.0));
        g.insert_edge(n(3), n(2), mk(-0.10, 1000.0, 0.0));
        g.insert_edge(n(2), n(4), mk(10.0, 1000.0, 0.0));
        g.insert_edge(n(3), n(4), mk(12.0, 1000.0, 0.0));

        // Both cached single-source and uncached solvers must extract the simple path [1, 2, 4]
        // instead of selecting a looping walk [1, 2, 3, 2, 4] and returning None (degraded).
        let (p, degraded) = solve_color10_with_fallback(&g, n(1), n(4), 5, 0.02, true)
            .expect("must extract simple path despite sub-ms negative 2-cycle");
        assert!(!degraded, "must not mark path degraded when simple path exists");
        assert_eq!(p.hops, vec![n(1), n(2), n(4)]);

        let dg = g.to_dense();
        let mut cache = SingleSourceCache::new();
        let (p_cached, deg_cached) = solve_color10_cached(&g, &dg, &mut cache, n(1), n(4), 5, 0.02, true)
            .expect("cached solver must also extract simple path");
        assert!(!deg_cached);
        assert_eq!(p_cached.hops, vec![n(1), n(2), n(4)]);

        let w = solve_color20_widest_path(&g, n(1), n(4), 5, Some(100.0), 0.02, false)
            .expect("color20 widest-path must also extract simple path");
        assert!(!w.degraded);
        assert_eq!(w.path.hops, vec![n(1), n(2), n(4)]);
    }

    #[test]
    fn color30_never_emits_repeated_nodes_with_negative_2cycles() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let is_simple = |hops: &[NodeId]| -> bool {
            let mut seen = BTreeSet::new();
            hops.iter().all(|&x| seen.insert(x))
        };
        for seed in 1u64..=500u64 {
            let mut st = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut next_u64 = || {
                st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = st;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            };
            let mut g = TopologyGraph::new();
            let nodes = 8u16;
            for u in 1..=nodes {
                for v in 1..=nodes {
                    if u == v || (next_u64() % 100) > 45 {
                        continue;
                    }
                    let d = if (u == 2 && v == 3) || (u == 3 && v == 2) {
                        -0.15
                    } else {
                        1.0 + (next_u64() % 30) as f64
                    };
                    g.insert_edge(n(u), n(v), mk(d, 500.0, 0.0));
                }
            }
            if let Some(pair) = solve_color30_disjoint_pair(&g, n(1), n(8), 5, 0.05) {
                assert!(is_simple(&pair.primary.hops), "seed {seed}: non-simple primary {:?}", pair.primary.hops);
                if let Some(ref bk) = pair.backup {
                    assert!(is_simple(&bk.hops), "seed {seed}: non-simple backup {:?}", bk.hops);
                    if pair.node_disjoint {
                        let ma: BTreeSet<_> = pair.primary.hops[1..pair.primary.hops.len() - 1].iter().copied().collect();
                        assert!(
                            bk.hops[1..bk.hops.len() - 1].iter().all(|x| !ma.contains(x)),
                            "seed {seed}: overlapping intermediates {:?} vs {:?}",
                            pair.primary.hops,
                            bk.hops
                        );
                    }
                }
            }
            // H7: Shared dense graph + SingleSourceCache matches uncached wrappers identically.
            let dg = g.to_dense();
            let mut cc = SingleSourceCache::new();
            let c10_old = solve_color10_with_fallback(&g, n(1), n(8), 5, 0.05, true);
            let c10_new = solve_color10_cached(&g, &dg, &mut cc, n(1), n(8), 5, 0.05, true);
            assert_eq!(
                c10_old.as_ref().map(|(p, d)| (&p.hops, *d)),
                c10_new.as_ref().map(|(p, d)| (&p.hops, *d)),
                "seed {seed}: Color 10 cached vs uncached mismatch"
            );
            let c20_old = solve_color20_widest_path(&g, n(1), n(8), 5, Some(100.0), 0.05, false);
            let c20_new = solve_color20_dense(&g, &dg, n(1), n(8), 5, Some(100.0), 0.05, false);
            assert_eq!(
                c20_old.as_ref().map(|w| (&w.path.hops, w.degraded)),
                c20_new.as_ref().map(|w| (&w.path.hops, w.degraded)),
                "seed {seed}: Color 20 dense vs uncached mismatch"
            );
        }
    }

    /// Brute-force simple-path DFS oracle for small graphs (N <= 8, max_hops <= 5).
    fn brute_force_best_simple(
        g: &TopologyGraph,
        src: NodeId,
        dst: NodeId,
        max_hops: usize,
        max_loss: f64,
    ) -> Option<f64> {
        let mut best = f64::INFINITY;
        let mut visited = BTreeSet::new();
        visited.insert(src);
        #[allow(clippy::too_many_arguments)]
        fn dfs(
            g: &TopologyGraph,
            cur: NodeId,
            dst: NodeId,
            hops_left: usize,
            max_loss: f64,
            cost: f64,
            visited: &mut BTreeSet<NodeId>,
            best: &mut f64,
        ) {
            if cur == dst {
                if cost < *best {
                    *best = cost;
                }
                return;
            }
            if hops_left == 0 {
                return;
            }
            for (&k, e) in &g.edges {
                if k.src == cur && !e.link_down && e.loss_ratio <= max_loss && !visited.contains(&k.dst) {
                    visited.insert(k.dst);
                    dfs(g, k.dst, dst, hops_left - 1, max_loss, cost + e.color10_cost(), visited, best);
                    visited.remove(&k.dst);
                }
            }
        }
        dfs(g, src, dst, max_hops, max_loss, 0.0, &mut visited, &mut best);
        if best.is_finite() { Some(best) } else { None }
    }

    #[test]
    fn nonbacktracking_matches_bruteforce_oracle() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let is_simple = |hops: &[NodeId]| -> bool {
            let mut seen = BTreeSet::new();
            hops.iter().all(|&x| seen.insert(x))
        };
        let mut checked_nonempty = 0usize;
        for seed in 1u64..=10_000u64 {
            let mut st = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut next_u64 = || {
                st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = st;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            };
            let nodes = 4 + (next_u64() % 5) as u16; // N in 4..=8
            let max_hops = 3 + (next_u64() % 3) as usize; // H in 3..=5
            // Give each node a random clock potential so directed edges can be negative while
            // all >=3-cycles remain non-negative; then inject sub-ms negative 2-cycles on 1..2 pairs.
            let pots: Vec<f64> = (0..=nodes as usize)
                .map(|_| ((next_u64() % 40) as f64) - 20.0)
                .collect();
            let neg_pair_u = 1 + (next_u64() % (nodes - 1) as u64) as u16;
            let neg_pair_v = neg_pair_u + 1;
            let mut g = TopologyGraph::new();
            for u in 1..=nodes {
                for v in (u + 1)..=nodes {
                    if (next_u64() % 100) > 55 && !(u == neg_pair_u && v == neg_pair_v) {
                        continue;
                    }
                    let (base_uv, base_vu) = if u == neg_pair_u && v == neg_pair_v {
                        // Sub-ms negative 2-cycle: sum = -0.35 ms (all >=3-cycles stay >= 0).
                        (-0.20, -0.15)
                    } else {
                        (
                            1.0 + (next_u64() % 15) as f64,
                            1.0 + (next_u64() % 15) as f64,
                        )
                    };
                    let d_uv = base_uv + (pots[v as usize] - pots[u as usize]);
                    let d_vu = base_vu + (pots[u as usize] - pots[v as usize]);
                    g.insert_edge(n(u), n(v), mk(d_uv, 500.0, 0.0));
                    g.insert_edge(n(v), n(u), mk(d_vu, 500.0, 0.0));
                }
            }
            let src = n(1);
            let dst = n(nodes);
            let oracle = brute_force_best_simple(&g, src, dst, max_hops, 0.05);
            let res_c10 = solve_color10_bellman_ford(
                &g, src, dst, max_hops, 0.05, &BTreeSet::new(), &BTreeSet::new(),
            );
            let res_ss = solve_color10_with_fallback(&g, src, dst, max_hops, 0.05, false);
            match oracle {
                None => {
                    assert!(res_c10.is_none(), "seed {seed}: bellman_ford returned path when none exists");
                    assert!(res_ss.is_none(), "seed {seed}: ss_table returned path when none exists");
                }
                Some(opt_cost) => {
                    checked_nonempty += 1;
                    let p_bf = res_c10.expect("seed must find simple path in bellman_ford");
                    let (p_ss, deg) = res_ss.expect("seed must find simple path in ss_table");
                    assert!(!deg, "seed {seed}: must not degrade when valid simple path exists");
                    assert!(is_simple(&p_bf.hops), "seed {seed}: non-simple bf {:?}", p_bf.hops);
                    assert!(is_simple(&p_ss.hops), "seed {seed}: non-simple ss {:?}", p_ss.hops);
                    assert!(
                        (p_bf.cost_ms - opt_cost).abs() <= 1e-6,
                        "seed {seed}: bf cost {} != oracle {} (hops {:?})",
                        p_bf.cost_ms, opt_cost, p_bf.hops
                    );
                    assert!(
                        (p_ss.cost_ms - opt_cost).abs() <= 1e-6,
                        "seed {seed}: ss cost {} != oracle {} (hops {:?})",
                        p_ss.cost_ms, opt_cost, p_ss.hops
                    );
                }
            }
        }
        assert!(checked_nonempty > 5_000, "expected >5000 connected oracle checks, got {checked_nonempty}");
    }

    #[test]
    fn never_none_when_simple_path_exists() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let is_simple = |hops: &[NodeId]| -> bool {
            let mut seen = BTreeSet::new();
            hops.iter().all(|&x| seen.insert(x))
        };
        // Adversarial graph containing BOTH negative 2-cycles AND negative 3-cycles alongside
        // long (4-hop) unique simple paths: non-backtracking DP must NEVER return None.
        for seed in 1u64..=1_000u64 {
            let mut st = seed.wrapping_mul(0xa076_1d64_78bd_642f);
            let mut next_u64 = || {
                st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = st;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            };
            let mut g = TopologyGraph::new();
            // Guaranteed 4-hop simple backbone: 1 -> 2 -> 3 -> 4 -> 5
            g.insert_edge(n(1), n(2), mk(5.0, 500.0, 0.0));
            g.insert_edge(n(2), n(3), mk(5.0, 500.0, 0.0));
            g.insert_edge(n(3), n(4), mk(5.0, 500.0, 0.0));
            g.insert_edge(n(4), n(5), mk(5.0, 500.0, 0.0));
            // Attach adversarial negative 2-cycle (2 <-> 6) and negative 3-cycle (2 -> 7 -> 8 -> 2).
            g.insert_edge(n(2), n(6), mk(-3.0, 500.0, 0.0));
            g.insert_edge(n(6), n(2), mk(-3.0, 500.0, 0.0));
            g.insert_edge(n(2), n(7), mk(-4.0, 500.0, 0.0));
            g.insert_edge(n(7), n(8), mk(-4.0, 500.0, 0.0));
            g.insert_edge(n(8), n(2), mk(-4.0, 500.0, 0.0));
            // Random extra edges including negative weights on nodes 1..=8.
            for u in 1u16..=8 {
                for v in 1u16..=8 {
                    if u == v || (next_u64() % 100) > 25 {
                        continue;
                    }
                    let d = ((next_u64() % 20) as f64) - 5.0;
                    g.edges.entry(EdgeKey::new(n(u), n(v))).or_insert_with(|| mk(d, 500.0, 0.0));
                }
            }
            let (p_c10, deg) = solve_color10_with_fallback(&g, n(1), n(5), 5, 0.05, false)
                .expect("Color 10 must never return None when a 4-hop simple path exists");
            assert!(!deg);
            assert!(is_simple(&p_c10.hops), "seed {seed}: non-simple Color 10 {:?}", p_c10.hops);
            let p_bf = solve_color10_bellman_ford(
                &g, n(1), n(5), 5, 0.05, &BTreeSet::new(), &BTreeSet::new(),
            )
            .expect("bellman_ford_cost must never return None when simple path exists");
            assert!(is_simple(&p_bf.hops), "seed {seed}: non-simple bf {:?}", p_bf.hops);
            let w_c20 = solve_color20_widest_path(&g, n(1), n(5), 5, None, 0.05, false)
                .expect("Color 20 must never return None when simple path exists");
            assert!(is_simple(&w_c20.path.hops), "seed {seed}: non-simple Color 20 {:?}", w_c20.path.hops);
        }
    }
}
