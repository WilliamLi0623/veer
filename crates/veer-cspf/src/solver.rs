// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::graph::{DenseGraph, MtuTiers, SoftCapPenalty, TopologyGraph};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use veer_common::{AbstractPath, EdgeKey, NodeId};

static CSPF_PAIR_REJECTED_NON_SIMPLE: AtomicU64 = AtomicU64::new(0);
static CSPF_PAIR_REJECTED_NOT_DISJOINT: AtomicU64 = AtomicU64::new(0);

/// Returns cumulative Color 30 pair-validation rejections `(non_simple, not_disjoint)`.
pub fn cspf_pair_rejected_counts() -> (u64, u64) {
    (
        CSPF_PAIR_REJECTED_NON_SIMPLE.load(AtomicOrdering::Relaxed),
        CSPF_PAIR_REJECTED_NOT_DISJOINT.load(AtomicOrdering::Relaxed),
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

/// Non-negative Johnson-reduced priority-queue entry for H10 Suurballe-Tarjan Dijkstras.
#[derive(Debug, Clone, Copy)]
struct StHeapItem {
    cost: f64,
    vert: u32,
}
impl Eq for StHeapItem {}
impl PartialEq for StHeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.vert == other.vert && self.cost.to_bits() == other.cost.to_bits()
    }
}
impl Ord for StHeapItem {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .to_bits()
            .cmp(&self.cost.to_bits())
            .then_with(|| other.vert.cmp(&self.vert))
    }
}
impl PartialOrd for StHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

enum SuurballeOutcome {
    Pair(AbstractPath, AbstractPath),
    NoPairExists,
    NeedsHopBoundedFallback,
}

/// H10: Cached one-to-all Johnson-reduced P1 SPT + branch-partitioned flat CSR residual solver
/// for Color 30, shared across policies matching `(src, max_loss_bits, node_disjoint, mtu_tier, unit_cost)`.
#[derive(Debug, Clone)]
struct SuurballeSpt {
    s_v: usize,
    node_to_in: Vec<usize>,
    node_to_out: Vec<usize>,
    vert_to_node: Vec<NodeId>,
    /// Flat CSR of split graph `G_split` with precomputed non-negative reduced weights `w_red >= 0`.
    offsets: Vec<usize>,
    dsts: Vec<u32>,
    w_raw: Vec<f64>,
    w_red: Vec<f64>,
    /// P1 shortest-path tree from `s_v`: `(parent_vert, csr_edge_idx)` per vertex.
    p1_parent: Vec<Option<(usize, usize)>>,
    p1_dist: Vec<f64>,
    /// Top-level SPT branch ID per vertex (`u32::MAX` for `s_v` and unreachable vertices).
    top_branch: Vec<u32>,
    /// Per-branch precomputed minimum-`w_red` entry edges from `V \ T_b` into `T_b`:
    /// `(target_w_in_Tb, src_u_outside_Tb, w_red, w_raw)`.
    branch_entries: Vec<Vec<(u32, u32, f64, f64)>>,
    // Reusable scratch buffers for zero-allocation per-destination residual Dijkstra.
    stamp: u32,
    rev_edge_mark: Vec<u32>,
    rev_at_stamp: Vec<u32>,
    rev_at_target: Vec<(usize, f64)>, // (u_prev, -w_raw) for reversed tree edge (v -> u_prev)
    d2: Vec<f64>,
    d2_stamp: Vec<u32>,
    p2_parent: Vec<(usize, f64)>,
    heap: BinaryHeap<StHeapItem>,
}

impl SuurballeSpt {
    fn build(
        dg: &DenseGraph,
        src: NodeId,
        max_loss_ratio: f64,
        node_disjoint: bool,
        min_mtu: u16,
        unit_cost: bool,
        cap_pen: SoftCapPenalty,
    ) -> Option<Self> {
        let n = dg.len();
        let s_idx = dg.idx(src)?;
        let mut node_to_in = vec![0usize; n];
        let mut node_to_out = vec![0usize; n];
        let mut vert_to_node = Vec::with_capacity(if node_disjoint { n * 2 } else { n });
        let mut raw_arcs: Vec<(usize, usize, f64)> = Vec::with_capacity(dg.edges.len() + n);

        // Build shared split graph (split every node != s_idx; destination t uses node_to_in[t]).
        for (i, &nid) in dg.nodes.iter().enumerate() {
            let vin = vert_to_node.len();
            vert_to_node.push(nid);
            node_to_in[i] = vin;
            if node_disjoint && i != s_idx {
                let vout = vert_to_node.len();
                vert_to_node.push(nid);
                node_to_out[i] = vout;
                raw_arcs.push((vin, vout, 0.0));
            } else {
                node_to_out[i] = vin;
            }
        }
        let s_v = node_to_out[s_idx];
        let n_verts = vert_to_node.len();

        let mut has_neg = false;
        for e in &dg.edges {
            if e.loss_ratio > max_loss_ratio || e.mtu < min_mtu {
                continue;
            }
            let u_out = node_to_out[e.src as usize];
            let v_in = node_to_in[e.dst as usize];
            let w = if unit_cost {
                1.0
            } else {
                e.cost + cap_pen.edge_penalty(e.capacity_mbps)
            };
            if w < 0.0 {
                has_neg = true;
            }
            raw_arcs.push((u_out, v_in, w));
        }

        // Pack into flat CSR.
        let mut counts = vec![0usize; n_verts];
        for &(u, _, _) in &raw_arcs {
            counts[u] += 1;
        }
        let mut offsets = vec![0usize; n_verts + 1];
        for i in 0..n_verts {
            offsets[i + 1] = offsets[i] + counts[i];
        }
        let m = offsets[n_verts];
        let mut cursor = offsets[..n_verts].to_vec();
        let mut dsts = vec![0u32; m];
        let mut w_raw = vec![0.0f64; m];
        for (u, v, w) in raw_arcs {
            let pos = cursor[u];
            cursor[u] += 1;
            dsts[pos] = v as u32;
            w_raw[pos] = w;
        }

        // Step 1: Compute exact P1 SPT from `s_v` (1 BF if any negative edge, else 1 Dijkstra).
        let mut p1_dist = vec![f64::INFINITY; n_verts];
        let mut p1_parent: Vec<Option<(usize, usize)>> = vec![None; n_verts];
        p1_dist[s_v] = 0.0;

        if has_neg {
            // Single-source Bellman-Ford on CSR (detects negative cycles cleanly).
            for iter in 0..n_verts {
                let mut changed = false;
                for u in 0..n_verts {
                    let du = p1_dist[u];
                    if !du.is_finite() {
                        continue;
                    }
                    for eidx in offsets[u]..offsets[u + 1] {
                        let v = dsts[eidx] as usize;
                        let cand = du + w_raw[eidx];
                        if cand < p1_dist[v] - 1e-12 {
                            if iter + 1 == n_verts {
                                return None; // negative cycle -> fall back to bhandari_disjoint
                            }
                            p1_dist[v] = cand;
                            p1_parent[v] = Some((u, eidx));
                            changed = true;
                        }
                    }
                }
                if !changed {
                    break;
                }
            }
        } else {
            let mut heap = BinaryHeap::with_capacity(n_verts);
            heap.push(StHeapItem {
                cost: 0.0,
                vert: s_v as u32,
            });
            while let Some(StHeapItem { cost, vert }) = heap.pop() {
                let u = vert as usize;
                if cost > p1_dist[u] + 1e-12 {
                    continue;
                }
                for eidx in offsets[u]..offsets[u + 1] {
                    let v = dsts[eidx] as usize;
                    let cand = cost + w_raw[eidx];
                    if cand < p1_dist[v] - 1e-12 {
                        p1_dist[v] = cand;
                        p1_parent[v] = Some((u, eidx));
                        heap.push(StHeapItem {
                            cost: cand,
                            vert: v as u32,
                        });
                    }
                }
            }
        }

        // Precompute non-negative Johnson-reduced weights `w_red(u, v) = (w + d[u] - d[v]).max(0.0)` ONCE.
        let mut w_red = vec![f64::INFINITY; m];
        for u in 0..n_verts {
            let du = p1_dist[u];
            if !du.is_finite() {
                continue;
            }
            for eidx in offsets[u]..offsets[u + 1] {
                let v = dsts[eidx] as usize;
                let dv = p1_dist[v];
                if dv.is_finite() {
                    w_red[eidx] = (w_raw[eidx] + du - dv).max(0.0);
                }
            }
        }

        // Partition reachable SPT vertices into top-level branches rooted at children of `s_v`,
        // and compute tree depth (hop count) for tie-breaking equal-cost entry edges.
        let mut top_branch = vec![u32::MAX; n_verts];
        let mut p1_depth = vec![u32::MAX; n_verts];
        let mut num_branches = 0u32;
        p1_depth[s_v] = 0;
        for v in 0..n_verts {
            if let Some((p, _)) = p1_parent[v] {
                if p == s_v {
                    top_branch[v] = num_branches;
                    p1_depth[v] = 1;
                    num_branches += 1;
                }
            }
        }
        // Resolve remaining reachable vertices via memoized parent walk.
        let mut chain = Vec::with_capacity(16);
        for v in 0..n_verts {
            if v == s_v || !p1_dist[v].is_finite() || top_branch[v] != u32::MAX {
                continue;
            }
            chain.clear();
            let mut cur = v;
            while top_branch[cur] == u32::MAX {
                chain.push(cur);
                match p1_parent[cur] {
                    Some((p, _)) if p != s_v => cur = p,
                    _ => break,
                }
            }
            let b = top_branch[cur];
            let mut d = p1_depth[cur];
            for &node in chain.iter().rev() {
                d = d.saturating_add(1);
                top_branch[node] = b;
                p1_depth[node] = d;
            }
        }

        // Precompute once per tick the best (min w_red, tie-break min p1_depth[u]) incoming
        // boundary edge from `V \ T_b` into each vertex `w in T_b`.
        let mut best_entry: Vec<(f64, u32, u32, f64)> =
            vec![(f64::INFINITY, u32::MAX, u32::MAX, 0.0); n_verts];
        for u in 0..n_verts {
            if !p1_dist[u].is_finite() {
                continue;
            }
            let bu = top_branch[u];
            let du_hops = p1_depth[u];
            for eidx in offsets[u]..offsets[u + 1] {
                let wr = w_red[eidx];
                if !wr.is_finite() {
                    continue;
                }
                let w = dsts[eidx] as usize;
                let bw = top_branch[w];
                if bw == u32::MAX || bu == bw {
                    continue;
                }
                // Exclude the tree edge `(s_v, root_of_Tb)` because it is always reversed for any `t in T_b`.
                if u == s_v && p1_parent[w].is_some_and(|(p, pe)| p == s_v && pe == eidx) {
                    continue;
                }
                let (cur_wr, cur_hops, _, _) = best_entry[w];
                if wr < cur_wr - 1e-12 || ((wr - cur_wr).abs() <= 1e-12 && du_hops < cur_hops) {
                    best_entry[w] = (wr, du_hops, u as u32, w_raw[eidx]);
                }
            }
        }
        let mut branch_entries = vec![Vec::new(); num_branches as usize];
        for w in 0..n_verts {
            let bw = top_branch[w];
            if bw != u32::MAX && best_entry[w].0.is_finite() {
                let (wr, _, u32_u, raw) = best_entry[w];
                branch_entries[bw as usize].push((w as u32, u32_u, wr, raw));
            }
        }

        Some(Self {
            s_v,
            node_to_in,
            node_to_out,
            vert_to_node,
            offsets,
            dsts,
            w_raw,
            w_red,
            p1_parent,
            p1_dist,
            top_branch,
            branch_entries,
            stamp: 0,
            rev_edge_mark: vec![0u32; m],
            rev_at_stamp: vec![0u32; n_verts],
            rev_at_target: vec![(0, 0.0); n_verts],
            d2: vec![f64::INFINITY; n_verts],
            d2_stamp: vec![0u32; n_verts],
            p2_parent: vec![(usize::MAX, 0.0); n_verts],
            heap: BinaryHeap::with_capacity(n_verts.min(256)),
        })
    }

    #[inline]
    fn next_stamp(&mut self) -> u32 {
        self.stamp = self.stamp.wrapping_add(1);
        if self.stamp == 0 {
            self.rev_edge_mark.fill(0);
            self.rev_at_stamp.fill(0);
            self.d2_stamp.fill(0);
            self.stamp = 1;
        }
        self.stamp
    }

    /// Runs a zero-clone early-exit residual Dijkstra from `s_v` to `t_v = node_to_in[d_idx]`
    /// on the precomputed non-negative reduced CSR.
    fn solve_for_dst(
        &mut self,
        graph: &TopologyGraph,
        d_idx: usize,
        max_hops: usize,
        node_disjoint: bool,
        cap_pen: SoftCapPenalty,
    ) -> SuurballeOutcome {
        let Some(&t_v) = self.node_to_in.get(d_idx) else {
            return SuurballeOutcome::NoPairExists;
        };
        if !self.p1_dist[t_v].is_finite() {
            return SuurballeOutcome::NoPairExists;
        }
        let n_verts = self.vert_to_node.len();
        let st = self.next_stamp();

        // Extract P1(t) arcs and mark them reversed in O(|P1|).
        let mut p1_arcs: Vec<(usize, usize, f64)> = Vec::with_capacity(max_hops * 2 + 2);
        let mut cur = t_v;
        for _ in 0..=n_verts {
            if cur == self.s_v {
                break;
            }
            let Some((u, eidx)) = self.p1_parent[cur] else {
                return SuurballeOutcome::NoPairExists;
            };
            let w = self.w_raw[eidx];
            p1_arcs.push((u, cur, w));
            self.rev_edge_mark[eidx] = st;
            self.rev_at_stamp[cur] = st;
            self.rev_at_target[cur] = (u, -w);
            cur = u;
        }
        if cur != self.s_v {
            return SuurballeOutcome::NoPairExists;
        }
        p1_arcs.reverse();

        // Branch-partitioned exact early-exit Dijkstra strictly inside `T_b` (`b = top_branch[t_v]`):
        // Every `u not in T_b` has exact residual distance 0.0 via `P1(u)`, so seeding from
        // `branch_entries[b]` and staying inside `T_b` is mathematically identical to full-graph
        // residual Dijkstra while exploring ~1/out_deg of the vertices.
        let b = self.top_branch[t_v];
        if b == u32::MAX {
            return SuurballeOutcome::NoPairExists;
        }
        self.heap.clear();
        for &(w32, u32_u, wr, raw) in &self.branch_entries[b as usize] {
            let w = w32 as usize;
            self.d2_stamp[w] = st;
            self.d2[w] = wr;
            self.p2_parent[w] = (u32_u as usize, raw);
            self.heap.push(StHeapItem {
                cost: wr,
                vert: w32,
            });
        }

        let mut reached_t = false;
        while let Some(StHeapItem { cost, vert }) = self.heap.pop() {
            let u = vert as usize;
            if self.d2_stamp[u] == st && cost > self.d2[u] + 1e-12 {
                continue;
            }
            if u == t_v {
                reached_t = true;
                break;
            }
            // Relax reversed P1 tree arc (u -> prev_u, reduced weight 0.0) inside `T_b`.
            if self.rev_at_stamp[u] == st {
                let (v, neg_w) = self.rev_at_target[u];
                if self.top_branch[v] == b {
                    let old_dv = if self.d2_stamp[v] == st {
                        self.d2[v]
                    } else {
                        f64::INFINITY
                    };
                    if cost < old_dv - 1e-12 {
                        self.d2_stamp[v] = st;
                        self.d2[v] = cost;
                        self.p2_parent[v] = (u, neg_w);
                        self.heap.push(StHeapItem {
                            cost,
                            vert: v as u32,
                        });
                    }
                }
            }
            for eidx in self.offsets[u]..self.offsets[u + 1] {
                if self.rev_edge_mark[eidx] == st {
                    continue;
                }
                let v = self.dsts[eidx] as usize;
                if self.top_branch[v] != b {
                    continue;
                }
                let wr = self.w_red[eidx];
                if !wr.is_finite() {
                    continue;
                }
                let cand = cost + wr;
                let old_dv = if self.d2_stamp[v] == st {
                    self.d2[v]
                } else {
                    f64::INFINITY
                };
                if cand < old_dv - 1e-12 {
                    self.d2_stamp[v] = st;
                    self.d2[v] = cand;
                    self.p2_parent[v] = (u, self.w_raw[eidx]);
                    self.heap.push(StHeapItem {
                        cost: cand,
                        vert: v as u32,
                    });
                }
            }
        }
        if !reached_t {
            // By Menger's theorem, no augmenting path in G_res(t) implies max flow < 2 (no disjoint pair).
            return SuurballeOutcome::NoPairExists;
        }

        // Reconstruct P2 arcs: walk `p2_parent` inside `T_b` until crossing out of `T_b`,
        // then prepend the untouched tree path `P1(u_entry)` back to `s_v`.
        let mut p2_arcs: Vec<(usize, usize, f64)> = Vec::with_capacity(max_hops * 2 + 2);
        let mut c = t_v;
        for _ in 0..=n_verts {
            if c == self.s_v || self.top_branch[c] != b {
                break;
            }
            let (u, w) = self.p2_parent[c];
            if u == usize::MAX {
                return SuurballeOutcome::NeedsHopBoundedFallback;
            }
            p2_arcs.push((u, c, w));
            c = u;
        }
        for _ in 0..=n_verts {
            if c == self.s_v {
                break;
            }
            let Some((u, eidx)) = self.p1_parent[c] else {
                return SuurballeOutcome::NeedsHopBoundedFallback;
            };
            p2_arcs.push((u, c, self.w_raw[eidx]));
            c = u;
        }
        if c != self.s_v {
            return SuurballeOutcome::NeedsHopBoundedFallback;
        }
        p2_arcs.reverse();

        match trace_pair_from_arcs(
            graph,
            &self.vert_to_node,
            self.s_v,
            t_v,
            &p1_arcs,
            &p2_arcs,
            max_hops,
            node_disjoint,
            cap_pen,
        ) {
            Some((a, b)) => SuurballeOutcome::Pair(a, b),
            None => SuurballeOutcome::NeedsHopBoundedFallback,
        }
    }

    /// Fast hop-bounded fallback operating directly on the cached split CSR and `DenseGraph`
    /// when the unconstrained Suurballe pair exceeded `max_hops` or hit an undirected collision.
    #[allow(clippy::too_many_arguments)]
    fn solve_hop_bounded_for_dst(
        &mut self,
        graph: &TopologyGraph,
        dg: &DenseGraph,
        p1_hops: &[NodeId],
        d_idx: usize,
        max_hops: usize,
        max_loss_ratio: f64,
        node_disjoint: bool,
        min_mtu: u16,
        cap_pen: SoftCapPenalty,
    ) -> Option<(AbstractPath, AbstractPath)> {
        let t_v = *self.node_to_in.get(d_idx)?;
        let n_verts = self.vert_to_node.len();
        let st = self.next_stamp();

        // Convert hop-bounded P1 hops into split-graph arcs and mark reversed on cached CSR.
        let mut p1_arcs: Vec<(usize, usize, f64)> = Vec::with_capacity(p1_hops.len() * 2);
        let mut prev_node_idx = dg.idx(p1_hops[0])?;
        for &next_nid in &p1_hops[1..] {
            let next_idx = dg.idx(next_nid)?;
            let u = self.node_to_out[prev_node_idx];
            let v = self.node_to_in[next_idx];
            let mut found = None;
            for eidx in self.offsets[u]..self.offsets[u + 1] {
                if self.dsts[eidx] as usize == v {
                    found = Some((eidx, self.w_raw[eidx]));
                    break;
                }
            }
            let (eidx, w) = found?;
            p1_arcs.push((u, v, w));
            self.rev_edge_mark[eidx] = st;
            self.rev_at_stamp[v] = st;
            self.rev_at_target[v] = (u, -w);

            if node_disjoint && next_idx != d_idx {
                let v_out = self.node_to_out[next_idx];
                if v_out != v {
                    for eidx2 in self.offsets[v]..self.offsets[v + 1] {
                        if self.dsts[eidx2] as usize == v_out {
                            p1_arcs.push((v, v_out, 0.0));
                            self.rev_edge_mark[eidx2] = st;
                            self.rev_at_stamp[v_out] = st;
                            self.rev_at_target[v_out] = (v, 0.0);
                            break;
                        }
                    }
                }
            }
            prev_node_idx = next_idx;
        }

        // Step 0 (Opus W4 P1-2): Unbounded residual search on hop-bounded P1 is ONLY cycle-free
        // when `cost(p1_hops) == p1_dist[t_v]` (when `cost(p1_hops) > p1_dist[t_v]`,
        // `P1_unbounded U rev(p1_hops)` forms a strictly negative cycle through `s_v` and `t_v`,
        // so unbounded BF/SPFA can never yield a simple path). When equal-cost tie-breaking chose
        // a shorter `p1_hops`, `w_red >= 0` still holds on `G_res(p1_hops)`, so a single fast
        // non-negative Dijkstra solves it in ~10 us without SPFA blowup.
        let p1_cost: f64 = p1_arcs.iter().map(|&(_, _, w)| w).sum();
        if (p1_cost - self.p1_dist[t_v]).abs() <= 1e-9 {
            self.d2_stamp[self.s_v] = st;
            self.d2[self.s_v] = 0.0;
            self.p2_parent[self.s_v] = (usize::MAX, 0.0);
            self.heap.clear();
            self.heap.push(StHeapItem {
                cost: 0.0,
                vert: self.s_v as u32,
            });
            let mut reached = false;
            while let Some(StHeapItem { cost, vert }) = self.heap.pop() {
                let u = vert as usize;
                if self.d2_stamp[u] == st && cost > self.d2[u] + 1e-12 {
                    continue;
                }
                if u == t_v {
                    reached = true;
                    break;
                }
                if self.rev_at_stamp[u] == st {
                    let (v, neg_w) = self.rev_at_target[u];
                    let old_dv = if self.d2_stamp[v] == st {
                        self.d2[v]
                    } else {
                        f64::INFINITY
                    };
                    if cost < old_dv - 1e-12 {
                        self.d2_stamp[v] = st;
                        self.d2[v] = cost;
                        self.p2_parent[v] = (u, neg_w);
                        self.heap.push(StHeapItem {
                            cost,
                            vert: v as u32,
                        });
                    }
                }
                for eidx in self.offsets[u]..self.offsets[u + 1] {
                    if self.rev_edge_mark[eidx] == st {
                        continue;
                    }
                    let wr = self.w_red[eidx];
                    if !wr.is_finite() {
                        continue;
                    }
                    let v = self.dsts[eidx] as usize;
                    let cand = cost + wr;
                    let old_dv = if self.d2_stamp[v] == st {
                        self.d2[v]
                    } else {
                        f64::INFINITY
                    };
                    if cand < old_dv - 1e-12 {
                        self.d2_stamp[v] = st;
                        self.d2[v] = cand;
                        self.p2_parent[v] = (u, self.w_raw[eidx]);
                        self.heap.push(StHeapItem {
                            cost: cand,
                            vert: v as u32,
                        });
                    }
                }
            }
            if reached {
                let mut cur = t_v;
                let mut p2_unb = Vec::with_capacity(max_hops * 2 + 2);
                let mut ok = true;
                for _ in 0..=n_verts {
                    if cur == self.s_v {
                        break;
                    }
                    let (u, w) = self.p2_parent[cur];
                    if u == usize::MAX {
                        ok = false;
                        break;
                    }
                    p2_unb.push((u, cur, w));
                    cur = u;
                }
                if ok && cur == self.s_v {
                    p2_unb.reverse();
                    if let Some(pair) = trace_pair_from_arcs(
                        graph,
                        &self.vert_to_node,
                        self.s_v,
                        t_v,
                        &p1_arcs,
                        &p2_unb,
                        max_hops,
                        node_disjoint,
                        cap_pen,
                    ) {
                        return Some(pair);
                    }
                }
            }
        }

        // Step 1: Frontier-tracked step-bounded residual DP on cached CSR (at most 2*max_hops - 1 passes).
        let max_split_steps = if node_disjoint {
            max_hops.saturating_mul(2).saturating_sub(1)
        } else {
            max_hops
        };
        let mut dist = vec![f64::INFINITY; (max_split_steps + 1) * n_verts];
        let mut parent = vec![(usize::MAX, 0.0f64); (max_split_steps + 1) * n_verts];
        let mut frontier = Vec::with_capacity(64);
        let mut next_frontier = Vec::with_capacity(64);
        let mut in_next = vec![0u32; n_verts];
        dist[self.s_v] = 0.0;
        frontier.push(self.s_v);

        for k in 1..=max_split_steps {
            let prev_row = (k - 1) * n_verts;
            let cur_row = k * n_verts;
            next_frontier.clear();
            let k_mark = k as u32;
            for &u in &frontier {
                let du = dist[prev_row + u];
                if self.rev_at_stamp[u] == st {
                    let (v, neg_w) = self.rev_at_target[u];
                    let cand = du + neg_w;
                    if cand < dist[cur_row + v] - 1e-9 {
                        dist[cur_row + v] = cand;
                        parent[cur_row + v] = (u, neg_w);
                        if in_next[v] != k_mark {
                            in_next[v] = k_mark;
                            next_frontier.push(v);
                        }
                    }
                }
                for eidx in self.offsets[u]..self.offsets[u + 1] {
                    if self.rev_edge_mark[eidx] == st {
                        continue;
                    }
                    let v = self.dsts[eidx] as usize;
                    let w = self.w_raw[eidx];
                    let cand = du + w;
                    if cand < dist[cur_row + v] - 1e-9 {
                        dist[cur_row + v] = cand;
                        parent[cur_row + v] = (u, w);
                        if in_next[v] != k_mark {
                            in_next[v] = k_mark;
                            next_frontier.push(v);
                        }
                    }
                }
            }
            if next_frontier.is_empty() {
                break;
            }
            std::mem::swap(&mut frontier, &mut next_frontier);
        }

        let mut best_k = None;
        let mut best_cost = f64::INFINITY;
        for k in 1..=max_split_steps {
            let c = dist[k * n_verts + t_v];
            if c < best_cost {
                best_cost = c;
                best_k = Some(k);
            }
        }
        if let Some(mut cur_k) = best_k {
            let mut cur = t_v;
            let mut p2_arcs = Vec::with_capacity(cur_k);
            let mut ok = true;
            while cur_k > 0 {
                let (u, w) = parent[cur_k * n_verts + cur];
                if u == usize::MAX {
                    ok = false;
                    break;
                }
                p2_arcs.push((u, cur, w));
                cur = u;
                cur_k -= 1;
            }
            if ok && cur == self.s_v {
                p2_arcs.reverse();
                if let Some(pair) = trace_pair_from_arcs(
                    graph,
                    &self.vert_to_node,
                    self.s_v,
                    t_v,
                    &p1_arcs,
                    &p2_arcs,
                    max_hops,
                    node_disjoint,
                    cap_pen,
                ) {
                    return Some(pair);
                }
            }
        }

        // Step 2: Fast dense hop-bounded secondary search excluding P1's intermediate nodes/edges.
        let p1 = graph.summarize_path_with_penalty(p1_hops, cap_pen)?;
        let n = dg.len();
        let s_idx = dg.idx(p1_hops[0])?;
        let mut ex_node = vec![false; n];
        let mut ex_edges: Vec<(usize, usize)> = Vec::new();
        if node_disjoint {
            for &mid in p1_hops.iter().skip(1).take(p1_hops.len().saturating_sub(2)) {
                if let Some(i) = dg.idx(mid) {
                    ex_node[i] = true;
                }
            }
            if p1_hops.len() == 2 {
                ex_edges.push((s_idx, d_idx));
                ex_edges.push((d_idx, s_idx));
            }
        } else {
            for w in p1_hops.windows(2) {
                if let (Some(a), Some(b)) = (dg.idx(w[0]), dg.idx(w[1])) {
                    ex_edges.push((a, b));
                    ex_edges.push((b, a));
                }
            }
        }

        let mut labels = vec![[DpLabel::EMPTY; 2]; (max_hops + 1) * n];
        labels[s_idx][0] = DpLabel {
            dist: 0.0,
            prev_node: u32::MAX,
            prev_label: 0,
        };
        let unit_cost = dg.negative_cycle;
        for k in 1..=max_hops {
            let prev_row = (k - 1) * n;
            let cur_row = k * n;
            for u in 0..n {
                if ex_node[u] {
                    continue;
                }
                let prev_slot = labels[prev_row + u];
                if !prev_slot[0].dist.is_finite() {
                    continue;
                }
                let u32_u = u as u32;
                for e in &dg.edges[dg.offsets[u]..dg.offsets[u + 1]] {
                    let v = e.dst as usize;
                    if ex_node[v] || e.loss_ratio > max_loss_ratio || e.mtu < min_mtu {
                        continue;
                    }
                    if !ex_edges.is_empty() && ex_edges.contains(&(u, v)) {
                        continue;
                    }
                    let Some((pd, src_lbl)) = best_nonbacktracking(&prev_slot, e.dst) else {
                        continue;
                    };
                    let w = if unit_cost {
                        1.0
                    } else {
                        e.cost + cap_pen.edge_penalty(e.capacity_mbps)
                    };
                    insert_dp_label(&mut labels[cur_row + v], pd + w, u32_u, src_lbl);
                }
            }
        }
        let p2_hops = extract_best_simple_hops(&dg.nodes, n, max_hops, d_idx, &labels)?;
        let p2 = graph.summarize_path_with_penalty(&p2_hops, cap_pen)?;
        if p1.cost_ms <= p2.cost_ms {
            Some((p1, p2))
        } else {
            Some((p2, p1))
        }
    }
}

type SsTableKey = (NodeId, usize, u64, bool, u8, (u64, u64));
type SuurballeKey = (NodeId, u64, bool, u8, bool, (u64, u64));

#[derive(Debug, Default)]
pub struct SingleSourceCache {
    mtu_tiers: Option<MtuTiers>,
    /// Key: `(src, max_hops, max_loss_bits, unit_cost, mtu_tier, cap_pen_key)` (`F3`, `H21`).
    tables: BTreeMap<SsTableKey, Option<SsTable>>,
    /// Key: `(src, max_loss_bits, node_disjoint, mtu_tier, unit_cost, cap_pen_key)` (`H10`, `H21`).
    suurballe: BTreeMap<SuurballeKey, Option<SuurballeSpt>>,
}

impl SingleSourceCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolves `(mtu_tier_id, effective_min_mtu)` for a required underlay MTU using at most
    /// 8 conservative buckets derived once per tick from `dg` (`F3`).
    pub fn resolve_mtu_tier(
        &mut self,
        dg: &DenseGraph,
        required_underlay_mtu: u16,
    ) -> Option<(u8, u16)> {
        if required_underlay_mtu == 0 {
            return Some((0, 0));
        }
        let tiers = self
            .mtu_tiers
            .get_or_insert_with(|| MtuTiers::from_dense(dg));
        tiers.tier_for_threshold(required_underlay_mtu)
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
        self.get_color10_hops_mtu(dg, src, dst, max_hops, max_loss_ratio, unit_cost, 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_color10_hops_mtu(
        &mut self,
        dg: &DenseGraph,
        src: NodeId,
        dst: NodeId,
        max_hops: usize,
        max_loss_ratio: f64,
        unit_cost: bool,
        required_underlay_mtu: u16,
    ) -> Option<Vec<NodeId>> {
        self.get_color10_hops_mtu_pen(
            dg,
            src,
            dst,
            max_hops,
            max_loss_ratio,
            unit_cost,
            required_underlay_mtu,
            SoftCapPenalty::NONE,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_color10_hops_mtu_pen(
        &mut self,
        dg: &DenseGraph,
        src: NodeId,
        dst: NodeId,
        max_hops: usize,
        max_loss_ratio: f64,
        unit_cost: bool,
        required_underlay_mtu: u16,
        cap_pen: SoftCapPenalty,
    ) -> Option<Vec<NodeId>> {
        let (mtu_tier, eff_min_mtu) = self.resolve_mtu_tier(dg, required_underlay_mtu)?;
        let key = (
            src,
            max_hops,
            max_loss_ratio.to_bits(),
            unit_cost,
            mtu_tier,
            cap_pen.cache_key(),
        );
        let entry = self.tables.entry(key).or_insert_with(|| {
            compute_ss_table(
                dg,
                src,
                max_hops,
                max_loss_ratio,
                unit_cost,
                eff_min_mtu,
                cap_pen,
            )
        });
        entry.as_ref()?.extract_hops(dg, dst)
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn solve_suurballe_cached(
        &mut self,
        graph: &TopologyGraph,
        dg: &DenseGraph,
        src: NodeId,
        dst: NodeId,
        max_hops: usize,
        max_loss_ratio: f64,
        node_disjoint: bool,
        mtu_tier: u8,
        eff_min_mtu: u16,
    ) -> Option<(AbstractPath, AbstractPath)> {
        let d_idx = dg.idx(dst)?;
        let unit_cost = dg.negative_cycle;
        let cap_pen = SoftCapPenalty::NONE;
        let key = (
            src,
            max_loss_ratio.to_bits(),
            node_disjoint,
            mtu_tier,
            unit_cost,
            cap_pen.cache_key(),
        );
        let entry = self.suurballe.entry(key).or_insert_with(|| {
            SuurballeSpt::build(
                dg,
                src,
                max_loss_ratio,
                node_disjoint,
                eff_min_mtu,
                unit_cost,
                cap_pen,
            )
        });
        match entry
            .as_mut()?
            .solve_for_dst(graph, d_idx, max_hops, node_disjoint, cap_pen)
        {
            SuurballeOutcome::Pair(a, b) => Some((a, b)),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn solve_color30_pair_fast(
        &mut self,
        graph: &TopologyGraph,
        dg: &DenseGraph,
        src: NodeId,
        dst: NodeId,
        max_hops: usize,
        max_loss_ratio: f64,
        node_disjoint: bool,
        mtu_tier: u8,
        eff_min_mtu: u16,
        cap_pen: SoftCapPenalty,
    ) -> Option<(AbstractPath, AbstractPath)> {
        let d_idx = dg.idx(dst)?;
        let unit_cost = dg.negative_cycle;
        let key = (
            src,
            max_loss_ratio.to_bits(),
            node_disjoint,
            mtu_tier,
            unit_cost,
            cap_pen.cache_key(),
        );
        let has_spt = self
            .suurballe
            .entry(key)
            .or_insert_with(|| {
                SuurballeSpt::build(
                    dg,
                    src,
                    max_loss_ratio,
                    node_disjoint,
                    eff_min_mtu,
                    unit_cost,
                    cap_pen,
                )
            })
            .is_some();
        if !has_spt {
            return bhandari_disjoint(
                graph,
                dg,
                src,
                dst,
                max_hops,
                max_loss_ratio,
                node_disjoint,
                eff_min_mtu,
                cap_pen,
            );
        }
        let outcome = self
            .suurballe
            .get_mut(&key)
            .and_then(|o| o.as_mut())
            .expect("spt checked present")
            .solve_for_dst(graph, d_idx, max_hops, node_disjoint, cap_pen);
        match outcome {
            SuurballeOutcome::Pair(a, b) => Some((a, b)),
            SuurballeOutcome::NoPairExists => None,
            SuurballeOutcome::NeedsHopBoundedFallback => {
                let p1_hops = self.get_color10_hops_mtu_pen(
                    dg,
                    src,
                    dst,
                    max_hops,
                    max_loss_ratio,
                    unit_cost,
                    eff_min_mtu,
                    cap_pen,
                )?;
                let spt = self
                    .suurballe
                    .get_mut(&key)
                    .and_then(|o| o.as_mut())
                    .expect("spt checked present");
                spt.solve_hop_bounded_for_dst(
                    graph,
                    dg,
                    &p1_hops,
                    d_idx,
                    max_hops,
                    max_loss_ratio,
                    node_disjoint,
                    eff_min_mtu,
                    cap_pen,
                )
            }
        }
    }
}

fn compute_ss_table(
    dg: &DenseGraph,
    src: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    unit_cost: bool,
    min_mtu: u16,
    cap_pen: SoftCapPenalty,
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
                if e.loss_ratio > max_loss_ratio || e.mtu < min_mtu {
                    continue;
                }
                let Some((pd, src_lbl)) = best_nonbacktracking(&prev_slot, e.dst) else {
                    continue;
                };
                let w = if unit_cost {
                    1.0
                } else {
                    e.cost + cap_pen.edge_penalty(e.capacity_mbps)
                };
                insert_dp_label(
                    &mut labels[cur_row + e.dst as usize],
                    pd + w,
                    u32_u,
                    src_lbl,
                );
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
    bellman_ford_cost_mtu(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        excluded_nodes,
        excluded_edges,
        false,
        0,
        SoftCapPenalty::NONE,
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
    solve_color10_cached(
        graph,
        &dg,
        &mut cache,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        emergency,
    )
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
    solve_color10_cached_mtu(
        graph,
        dg,
        cache,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        emergency,
        0,
    )
}

/// Color 10 with hard bucketed underlay MTU pruning (`F3`: never relaxes `required_underlay_mtu`).
#[allow(clippy::too_many_arguments)]
pub fn solve_color10_cached_mtu(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    cache: &mut SingleSourceCache,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    emergency: bool,
    required_underlay_mtu: u16,
) -> Option<(AbstractPath, bool)> {
    solve_color10_cached_mtu_pen(
        graph,
        dg,
        cache,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        emergency,
        required_underlay_mtu,
        SoftCapPenalty::NONE,
    )
}

/// Color 10 with hard bucketed underlay MTU pruning (`F3`) and optional H21 soft capacity penalty.
#[allow(clippy::too_many_arguments)]
pub fn solve_color10_cached_mtu_pen(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    cache: &mut SingleSourceCache,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    emergency: bool,
    required_underlay_mtu: u16,
    cap_pen: SoftCapPenalty,
) -> Option<(AbstractPath, bool)> {
    if src == dst || max_hops == 0 {
        return None;
    }
    // Fail fast if no edge tier satisfies required_underlay_mtu (hard constraint, no fallback!).
    let _ = cache.resolve_mtu_tier(dg, required_underlay_mtu)?;
    if !graph.negative_cycle {
        if let Some(hops) = cache.get_color10_hops_mtu_pen(
            dg,
            src,
            dst,
            max_hops,
            max_loss_ratio,
            false,
            required_underlay_mtu,
            cap_pen,
        ) {
            if let Some(p) = graph.summarize_path_with_penalty(&hops, cap_pen) {
                return Some((p, false));
            }
        }
        if let Some(hops) = cache.get_color10_hops_mtu_pen(
            dg,
            src,
            dst,
            max_hops,
            1.0,
            false,
            required_underlay_mtu,
            cap_pen,
        ) {
            if let Some(p) = graph.summarize_path_with_penalty(&hops, cap_pen) {
                return Some((p, true));
            }
        }
    }
    if emergency {
        // Unit cost: hold the policy's loss bound before relaxing it.
        for loss_lim in [max_loss_ratio, 1.0] {
            if let Some(hops) = cache.get_color10_hops_mtu_pen(
                dg,
                src,
                dst,
                max_hops,
                loss_lim,
                true,
                required_underlay_mtu,
                SoftCapPenalty::NONE,
            ) {
                if let Some(p) = graph.summarize_path_with_penalty(&hops, cap_pen) {
                    return Some((p, true));
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn bellman_ford_cost_mtu(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    excluded_nodes: &BTreeSet<NodeId>,
    excluded_edges: &BTreeSet<EdgeKey>,
    unit_cost: bool,
    min_mtu: u16,
    cap_pen: SoftCapPenalty,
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
        let edge_mtu = if e.mtu_verified {
            e.effective_mtu
        } else {
            1280
        };
        if e.link_down
            || e.loss_ratio > max_loss_ratio
            || edge_mtu < min_mtu
            || excluded_edges.contains(&k)
            || excluded_nodes.contains(&k.src)
            || excluded_nodes.contains(&k.dst)
        {
            continue;
        }
        let w = if unit_cost {
            1.0
        } else {
            e.color10_cost() + cap_pen.edge_penalty(e.capacity_mbps)
        };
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
    graph.summarize_path_with_penalty(&hops, cap_pen)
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
    solve_color20_dense(
        graph,
        &dg,
        src,
        dst,
        max_hops,
        min_capacity_mbps,
        max_loss_ratio,
        use_residual_bw,
    )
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
    solve_color20_dense_mtu(
        graph,
        dg,
        src,
        dst,
        max_hops,
        min_capacity_mbps,
        max_loss_ratio,
        use_residual_bw,
        0,
    )
}

/// Color 20 with hard underlay MTU pruning reusing `SingleSourceCache` `MtuTiers` (`F3`, Opus W4 P2-21).
#[allow(clippy::too_many_arguments)]
pub fn solve_color20_cached_mtu(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    cache: &mut SingleSourceCache,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_capacity_mbps: Option<f64>,
    max_loss_ratio: f64,
    use_residual_bw: bool,
    required_underlay_mtu: u16,
) -> Option<WidestResult> {
    if src == dst || max_hops == 0 {
        return None;
    }
    let (_, eff_min_mtu) = cache.resolve_mtu_tier(dg, required_underlay_mtu)?;
    solve_color20_with_min_mtu(
        graph,
        dg,
        src,
        dst,
        max_hops,
        min_capacity_mbps,
        max_loss_ratio,
        use_residual_bw,
        eff_min_mtu,
    )
}

/// Color 20 with hard underlay MTU pruning in both phases (`F3`: never relaxes `required_underlay_mtu`).
#[allow(clippy::too_many_arguments)]
pub fn solve_color20_dense_mtu(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_capacity_mbps: Option<f64>,
    max_loss_ratio: f64,
    use_residual_bw: bool,
    required_underlay_mtu: u16,
) -> Option<WidestResult> {
    if src == dst || max_hops == 0 {
        return None;
    }
    let eff_min_mtu = if required_underlay_mtu == 0 {
        0
    } else {
        MtuTiers::from_dense(dg)
            .tier_for_threshold(required_underlay_mtu)?
            .1
    };
    solve_color20_with_min_mtu(
        graph,
        dg,
        src,
        dst,
        max_hops,
        min_capacity_mbps,
        max_loss_ratio,
        use_residual_bw,
        eff_min_mtu,
    )
}

#[allow(clippy::too_many_arguments)]
fn solve_color20_with_min_mtu(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_capacity_mbps: Option<f64>,
    max_loss_ratio: f64,
    use_residual_bw: bool,
    eff_min_mtu: u16,
) -> Option<WidestResult> {
    if let Some(min_cap) = min_capacity_mbps {
        if let Some(p) = two_phase_widest(
            graph,
            dg,
            src,
            dst,
            max_hops,
            min_cap,
            max_loss_ratio,
            use_residual_bw,
            eff_min_mtu,
        ) {
            return Some(WidestResult {
                path: p,
                degraded: false,
            });
        }
    }
    if let Some(p) = two_phase_widest(
        graph,
        dg,
        src,
        dst,
        max_hops,
        0.0,
        max_loss_ratio,
        use_residual_bw,
        eff_min_mtu,
    ) {
        return Some(WidestResult {
            path: p,
            degraded: min_capacity_mbps.is_some(),
        });
    }
    let p = two_phase_widest(
        graph,
        dg,
        src,
        dst,
        max_hops,
        0.0,
        1.0,
        use_residual_bw,
        eff_min_mtu,
    )?;
    Some(WidestResult {
        path: p,
        degraded: true,
    })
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
    min_mtu: u16,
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
                if e.capacity_mbps < min_cap || e.loss_ratio > max_loss || e.mtu < min_mtu {
                    continue;
                }
                let bw = if use_residual {
                    e.residual_mbps
                } else {
                    e.capacity_mbps
                };
                let w = pw.min(bw);
                let slot = cur_row + e.dst as usize;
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
                let bw = if use_residual {
                    e.residual_mbps
                } else {
                    e.capacity_mbps
                };
                if e.capacity_mbps < min_cap
                    || bw < max_width - 1e-6
                    || e.loss_ratio > max_loss
                    || e.mtu < min_mtu
                {
                    continue;
                }
                let Some((pd, src_lbl)) = best_nonbacktracking(&prev_slot, e.dst) else {
                    continue;
                };
                let w = if dg.negative_cycle { 1.0 } else { e.cost };
                insert_dp_label(
                    &mut labels[cur_row + e.dst as usize],
                    pd + w,
                    u32_u,
                    src_lbl,
                );
            }
        }
    }
    let hops = extract_best_simple_hops(&dg.nodes, n, max_hops, d_i, &labels)?;
    graph.summarize_path(&hops)
}

/// Color 30: True minimum-total-cost disjoint pair via Suurballe-Tarjan (H10) with Bhandari
/// fallback and hard underlay MTU pruning (F3).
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
    solve_color30_cached_mtu(graph, dg, cache, src, dst, max_hops, max_loss_ratio, 0)
}

/// Color 30 with hard bucketed underlay MTU pruning (`F3`) and cached one-to-all Suurballe-Tarjan (`H10`).
#[allow(clippy::too_many_arguments)]
pub fn solve_color30_cached_mtu(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    cache: &mut SingleSourceCache,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    required_underlay_mtu: u16,
) -> Option<DisjointPaths> {
    solve_color30_cached_mtu_pen(
        graph,
        dg,
        cache,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        required_underlay_mtu,
        SoftCapPenalty::NONE,
    )
}

/// Color 30 with hard bucketed underlay MTU pruning (`F3`), Suurballe-Tarjan (`H10`), and H21 soft capacity penalty.
#[allow(clippy::too_many_arguments)]
pub fn solve_color30_cached_mtu_pen(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    cache: &mut SingleSourceCache,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    required_underlay_mtu: u16,
    cap_pen: SoftCapPenalty,
) -> Option<DisjointPaths> {
    if src == dst || max_hops == 0 {
        return None;
    }
    let (mtu_tier, eff_min_mtu) = cache.resolve_mtu_tier(dg, required_underlay_mtu)?;

    let mut try_disjoint =
        |loss_lim: f64, node_disjoint: bool| -> Option<(AbstractPath, AbstractPath)> {
            cache.solve_color30_pair_fast(
                graph,
                dg,
                src,
                dst,
                max_hops,
                loss_lim,
                node_disjoint,
                mtu_tier,
                eff_min_mtu,
                cap_pen,
            )
        };

    if let Some((p1, p2)) = try_disjoint(max_loss_ratio, true) {
        return Some(DisjointPaths {
            primary: p1,
            backup: Some(p2),
            node_disjoint: true,
            edge_disjoint: true,
        });
    }
    if let Some((p1, p2)) = try_disjoint(max_loss_ratio, false) {
        return Some(DisjointPaths {
            primary: p1,
            backup: Some(p2),
            node_disjoint: false,
            edge_disjoint: true,
        });
    }
    if max_loss_ratio < 1.0 {
        // No pair has both legs within the bound, and the search orders legs by cost alone: when
        // only the second one complies, it carries the traffic.
        let within = |p: &AbstractPath| {
            p.hops.windows(2).all(|w| {
                graph
                    .edges
                    .get(&EdgeKey::new(w[0], w[1]))
                    .is_some_and(|e| e.loss_ratio <= max_loss_ratio)
            })
        };
        let compliant_first = |p1: AbstractPath, p2: AbstractPath| {
            if !within(&p1) && within(&p2) {
                (p2, p1)
            } else {
                (p1, p2)
            }
        };
        if let Some((p1, p2)) = try_disjoint(1.0, true).map(|(a, b)| compliant_first(a, b)) {
            return Some(DisjointPaths {
                primary: p1,
                backup: Some(p2),
                node_disjoint: true,
                edge_disjoint: true,
            });
        }
        if let Some((p1, p2)) = try_disjoint(1.0, false).map(|(a, b)| compliant_first(a, b)) {
            return Some(DisjointPaths {
                primary: p1,
                backup: Some(p2),
                node_disjoint: false,
                edge_disjoint: true,
            });
        }
    }
    let (primary, _) = solve_color10_cached_mtu_pen(
        graph,
        dg,
        cache,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        true,
        required_underlay_mtu,
        cap_pen,
    )?;
    Some(DisjointPaths {
        primary,
        backup: None,
        node_disjoint: false,
        edge_disjoint: false,
    })
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn bhandari_disjoint(
    graph: &TopologyGraph,
    dg: &DenseGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    node_disjoint: bool,
    min_mtu: u16,
    cap_pen: SoftCapPenalty,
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
        if e.loss_ratio > max_loss_ratio || e.mtu < min_mtu {
            continue;
        }
        let u_out = node_to_out[e.src as usize];
        let v_in = node_to_in[e.dst as usize];
        let cost = if dg.negative_cycle {
            1.0
        } else {
            e.cost + cap_pen.edge_penalty(e.capacity_mbps)
        };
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
                cap_pen,
            ) {
                return Some(pair);
            }
        }
        if let Some(p2b) =
            sp_bellman_ford_verts(n_verts, s_v, t_v, &res_arcs, Some(max_split_steps))
        {
            if let Some(pair) = trace_pair_from_arcs(
                graph,
                &vert_to_node,
                s_v,
                t_v,
                &p1_arcs,
                &p2b,
                max_hops,
                node_disjoint,
                cap_pen,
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
    let p1 = bellman_ford_cost_mtu(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        &empty_nodes,
        &empty_edges,
        dg.negative_cycle,
        min_mtu,
        cap_pen,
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
    let p2 = bellman_ford_cost_mtu(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        &ex_nodes,
        &ex_edges,
        dg.negative_cycle,
        min_mtu,
        cap_pen,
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
    cap_pen: SoftCapPenalty,
) -> Option<(AbstractPath, AbstractPath)> {
    // Symmetric-difference arc cancellation on a compact flat Vec (zero BTreeMap/BTreeSet allocs).
    let mut edges: Vec<(usize, usize)> = Vec::with_capacity(p1_arcs.len() + p2_arcs.len());
    for &(u, v, _) in p1_arcs.iter().chain(p2_arcs.iter()) {
        if let Some(pos) = edges.iter().position(|&(a, b)| a == v && b == u) {
            edges.swap_remove(pos);
        } else {
            edges.push((u, v));
        }
    }
    let trace_one = |pool: &mut Vec<(usize, usize)>| -> Option<Vec<NodeId>> {
        let mut nodes = Vec::with_capacity(max_hops + 2);
        let mut cur = s_v;
        nodes.push(vert_to_node[cur]);
        for _ in 0..64 {
            if cur == t_v {
                return Some(nodes);
            }
            let mut best_pos = None;
            let mut best_nxt = usize::MAX;
            for (idx, &(u, v)) in pool.iter().enumerate() {
                if u == cur && v < best_nxt {
                    best_nxt = v;
                    best_pos = Some(idx);
                }
            }
            let pos = best_pos?;
            pool.swap_remove(pos);
            cur = best_nxt;
            let nid = vert_to_node[cur];
            if nodes.last() != Some(&nid) {
                nodes.push(nid);
            }
        }
        None
    };
    let na = trace_one(&mut edges)?;
    let nb = trace_one(&mut edges)?;
    let src_id = vert_to_node[s_v];
    let dst_id = vert_to_node[t_v];
    let is_simple_sd = |p: &[NodeId]| -> bool {
        if p.len() < 2 || p.first() != Some(&src_id) || p.last() != Some(&dst_id) {
            return false;
        }
        for i in 0..p.len() {
            for j in (i + 1)..p.len() {
                if p[i] == p[j] {
                    return false;
                }
            }
        }
        true
    };
    if !is_simple_sd(&na) || !is_simple_sd(&nb) {
        CSPF_PAIR_REJECTED_NON_SIMPLE.fetch_add(1, AtomicOrdering::Relaxed);
        return None;
    }
    if na.len() - 1 > max_hops || nb.len() - 1 > max_hops {
        return None;
    }
    if node_disjoint {
        let mid_a = &na[1..na.len() - 1];
        if nb[1..nb.len() - 1].iter().any(|nid| mid_a.contains(nid)) {
            CSPF_PAIR_REJECTED_NOT_DISJOINT.fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        }
    } else {
        let mut conflict = false;
        'outer: for wa in na.windows(2) {
            let ea = if wa[0] < wa[1] {
                (wa[0], wa[1])
            } else {
                (wa[1], wa[0])
            };
            for wb in nb.windows(2) {
                let eb = if wb[0] < wb[1] {
                    (wb[0], wb[1])
                } else {
                    (wb[1], wb[0])
                };
                if ea == eb {
                    conflict = true;
                    break 'outer;
                }
            }
        }
        if conflict {
            CSPF_PAIR_REJECTED_NOT_DISJOINT.fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        }
    }
    let pa = graph.summarize_path_with_penalty(&na, cap_pen)?;
    let pb = graph.summarize_path_with_penalty(&nb, cap_pen)?;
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
        assert!(solve_color10_bellman_ford(
            &g,
            n1,
            n2,
            5,
            0.02,
            &BTreeSet::new(),
            &BTreeSet::new()
        )
        .is_none());
        let (p, degraded) = solve_color10_with_fallback(&g, n1, n2, 5, 0.02, true).unwrap();
        assert_eq!(p.hops, vec![n1, n2]);
        assert!(degraded);

        g.negative_cycle = true;
        let (p2, deg2) = solve_color10_with_fallback(&g, n1, n2, 5, 0.02, true).unwrap();
        assert_eq!(p2.hops, vec![n1, n2]);
        assert!(deg2);
    }

    /// Negative-cycle graph: direct `1 -> 2` at 50% loss, `1 -> 3 -> 2` with `via_loss` on `3 -> 2`.
    fn unit_cost_graph(via_loss: f64) -> TopologyGraph {
        let n = |i: u16| NodeId::new(i).unwrap();
        let mut g = TopologyGraph::new();
        g.insert_edge(n(1), n(2), mk(10.0, 100.0, 0.5));
        g.insert_edge(n(1), n(3), mk(10.0, 100.0, 0.0));
        g.insert_edge(n(3), n(2), mk(10.0, 100.0, via_loss));
        g.negative_cycle = true;
        g
    }

    #[test]
    fn color10_unit_cost_prefers_within_loss() {
        let n = |i: u16| NodeId::new(i).unwrap();
        let g = unit_cost_graph(0.0);
        let (p, degraded) = solve_color10_with_fallback(&g, n(1), n(2), 5, 0.02, true).unwrap();
        assert_eq!(p.hops, vec![n(1), n(3), n(2)]);
        assert!(degraded);
        assert!(solve_color10_with_fallback(&g, n(1), n(2), 5, 0.02, false).is_none());
    }

    #[test]
    fn color10_unit_cost_relaxes_loss_when_bound_unreachable() {
        let n = |i: u16| NodeId::new(i).unwrap();
        // No within-loss path at all, then a clean one that exceeds max_hops.
        for (via_loss, max_hops) in [(0.5, 5), (0.0, 1)] {
            let g = unit_cost_graph(via_loss);
            let (p, degraded) =
                solve_color10_with_fallback(&g, n(1), n(2), max_hops, 0.02, true).unwrap();
            assert_eq!(p.hops, vec![n(1), n(2)]);
            assert!(degraded);
        }
    }

    #[test]
    fn color30_single_path_fallback_holds_loss_bound_at_unit_cost() {
        let n = |i: u16| NodeId::new(i).unwrap();
        let mut g = TopologyGraph::new();
        for (a, b, loss) in [(1, 3, 0.0), (3, 2, 0.5), (3, 4, 0.0), (4, 2, 0.0)] {
            g.insert_edge(n(a), n(b), mk(10.0, 100.0, loss));
        }
        g.negative_cycle = true;
        let pair = solve_color30_disjoint_pair(&g, n(1), n(2), 5, 0.02).unwrap();
        assert_eq!(pair.primary.hops, vec![n(1), n(3), n(4), n(2)]);
        assert!(pair.backup.is_none());
    }

    #[test]
    fn color30_relaxed_pair_leads_with_the_leg_within_the_loss_bound() {
        let n = |i: u16| NodeId::new(i).unwrap();
        // 1 -> 3 -> 2 is the cheaper leg (35 ms with its loss) but over the bound, 1 -> 2 is
        // slower and clean.
        let mut g = TopologyGraph::new();
        g.insert_edge(n(1), n(3), mk(2.5, 100.0, 0.03));
        g.insert_edge(n(3), n(2), mk(2.5, 100.0, 0.0));
        g.insert_edge(n(1), n(2), mk(50.0, 100.0, 0.0));
        let lossy = vec![n(1), n(3), n(2)];
        let clean = vec![n(1), n(2)];
        let pair = solve_color30_disjoint_pair(&g, n(1), n(2), 5, 0.02).unwrap();
        assert_eq!(pair.primary.hops, clean);
        assert_eq!(pair.backup.map(|b| b.hops), Some(lossy.clone()));

        // With neither leg within the bound the cost order stands.
        g.insert_edge(n(1), n(2), mk(50.0, 100.0, 0.03));
        let pair = solve_color30_disjoint_pair(&g, n(1), n(2), 5, 0.02).unwrap();
        assert_eq!(pair.primary.hops, lossy);
        assert_eq!(pair.backup.map(|b| b.hops), Some(clean));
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
        assert!(
            elapsed.as_millis() < 500,
            "dense 100-PoP solve too slow: {elapsed:?}"
        );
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
        let bk = pair
            .backup
            .expect("expected hop-bounded disjoint backup [1, 7, 4]");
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
        assert!(
            !degraded,
            "must not mark path degraded when simple path exists"
        );
        assert_eq!(p.hops, vec![n(1), n(2), n(4)]);

        let dg = g.to_dense();
        let mut cache = SingleSourceCache::new();
        let (p_cached, deg_cached) =
            solve_color10_cached(&g, &dg, &mut cache, n(1), n(4), 5, 0.02, true)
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
                assert!(
                    is_simple(&pair.primary.hops),
                    "seed {seed}: non-simple primary {:?}",
                    pair.primary.hops
                );
                if let Some(ref bk) = pair.backup {
                    assert!(
                        is_simple(&bk.hops),
                        "seed {seed}: non-simple backup {:?}",
                        bk.hops
                    );
                    if pair.node_disjoint {
                        let ma: BTreeSet<_> = pair.primary.hops[1..pair.primary.hops.len() - 1]
                            .iter()
                            .copied()
                            .collect();
                        assert!(
                            bk.hops[1..bk.hops.len() - 1]
                                .iter()
                                .all(|x| !ma.contains(x)),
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
                if k.src == cur
                    && !e.link_down
                    && e.loss_ratio <= max_loss
                    && !visited.contains(&k.dst)
                {
                    visited.insert(k.dst);
                    dfs(
                        g,
                        k.dst,
                        dst,
                        hops_left - 1,
                        max_loss,
                        cost + e.color10_cost(),
                        visited,
                        best,
                    );
                    visited.remove(&k.dst);
                }
            }
        }
        dfs(
            g,
            src,
            dst,
            max_hops,
            max_loss,
            0.0,
            &mut visited,
            &mut best,
        );
        if best.is_finite() {
            Some(best)
        } else {
            None
        }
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
                &g,
                src,
                dst,
                max_hops,
                0.05,
                &BTreeSet::new(),
                &BTreeSet::new(),
            );
            let res_ss = solve_color10_with_fallback(&g, src, dst, max_hops, 0.05, false);
            match oracle {
                None => {
                    assert!(
                        res_c10.is_none(),
                        "seed {seed}: bellman_ford returned path when none exists"
                    );
                    assert!(
                        res_ss.is_none(),
                        "seed {seed}: ss_table returned path when none exists"
                    );
                }
                Some(opt_cost) => {
                    checked_nonempty += 1;
                    let p_bf = res_c10.expect("seed must find simple path in bellman_ford");
                    let (p_ss, deg) = res_ss.expect("seed must find simple path in ss_table");
                    assert!(
                        !deg,
                        "seed {seed}: must not degrade when valid simple path exists"
                    );
                    assert!(
                        is_simple(&p_bf.hops),
                        "seed {seed}: non-simple bf {:?}",
                        p_bf.hops
                    );
                    assert!(
                        is_simple(&p_ss.hops),
                        "seed {seed}: non-simple ss {:?}",
                        p_ss.hops
                    );
                    assert!(
                        (p_bf.cost_ms - opt_cost).abs() <= 1e-6,
                        "seed {seed}: bf cost {} != oracle {} (hops {:?})",
                        p_bf.cost_ms,
                        opt_cost,
                        p_bf.hops
                    );
                    assert!(
                        (p_ss.cost_ms - opt_cost).abs() <= 1e-6,
                        "seed {seed}: ss cost {} != oracle {} (hops {:?})",
                        p_ss.cost_ms,
                        opt_cost,
                        p_ss.hops
                    );
                }
            }
        }
        assert!(
            checked_nonempty > 5_000,
            "expected >5000 connected oracle checks, got {checked_nonempty}"
        );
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
                    g.edges
                        .entry(EdgeKey::new(n(u), n(v)))
                        .or_insert_with(|| mk(d, 500.0, 0.0));
                }
            }
            let (p_c10, deg) = solve_color10_with_fallback(&g, n(1), n(5), 5, 0.05, false)
                .expect("Color 10 must never return None when a 4-hop simple path exists");
            assert!(!deg);
            assert!(
                is_simple(&p_c10.hops),
                "seed {seed}: non-simple Color 10 {:?}",
                p_c10.hops
            );
            let p_bf = solve_color10_bellman_ford(
                &g,
                n(1),
                n(5),
                5,
                0.05,
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
            .expect("bellman_ford_cost must never return None when simple path exists");
            assert!(
                is_simple(&p_bf.hops),
                "seed {seed}: non-simple bf {:?}",
                p_bf.hops
            );
            let w_c20 = solve_color20_widest_path(&g, n(1), n(5), 5, None, 0.05, false)
                .expect("Color 20 must never return None when simple path exists");
            assert!(
                is_simple(&w_c20.path.hops),
                "seed {seed}: non-simple Color 20 {:?}",
                w_c20.path.hops
            );
        }
    }

    #[test]
    fn no_soft_fallback_on_mtu() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let mk_mtu = |delay_ms: f64, cap: f64, mtu: u16| GraphEdge {
            delay_ms,
            jitter_ms: 0.1,
            loss_ratio: 0.0,
            rtt_ms: delay_ms * 2.0,
            capacity_mbps: cap,
            residual_mbps: cap,
            effective_mtu: mtu,
            mtu_verified: true,
            link_down: false,
        };
        let mut g = TopologyGraph::new();
        // Fast low-MTU direct link (1420 B, 1000 Mbps, 5 ms) vs higher-MTU relay (1540 B, 500 Mbps, 20 ms).
        g.insert_edge(n(1), n(3), mk_mtu(5.0, 1000.0, 1420));
        g.insert_edge(n(1), n(2), mk_mtu(10.0, 500.0, 1540));
        g.insert_edge(n(2), n(3), mk_mtu(10.0, 500.0, 1540));
        let dg = g.to_dense();
        let mut cache = SingleSourceCache::new();

        // Threshold 1540 B MUST pick relay [1, 2, 3] across Color 10, 20, and 30.
        let (p10, d10) =
            solve_color10_cached_mtu(&g, &dg, &mut cache, n(1), n(3), 5, 0.02, true, 1540).unwrap();
        assert!(!d10);
        assert_eq!(p10.hops, vec![n(1), n(2), n(3)]);
        let w20 = solve_color20_dense_mtu(&g, &dg, n(1), n(3), 5, Some(800.0), 0.02, false, 1540)
            .unwrap();
        assert!(
            w20.degraded,
            "min_capacity may relax from 800 to 500 while MTU stays hard"
        );
        assert_eq!(w20.path.hops, vec![n(1), n(2), n(3)]);
        let p30 = solve_color30_cached_mtu(&g, &dg, &mut cache, n(1), n(3), 5, 0.02, 1540).unwrap();
        assert_eq!(p30.primary.hops, vec![n(1), n(2), n(3)]);
        assert!(
            p30.backup.is_none(),
            "low-MTU direct link must never be used as backup"
        );

        // Threshold 1600 B is infeasible across ALL objectives (including emergency=true -> NO soft fallback!).
        assert!(
            solve_color10_cached_mtu(&g, &dg, &mut cache, n(1), n(3), 5, 0.02, true, 1600)
                .is_none()
        );
        assert!(solve_color20_dense_mtu(&g, &dg, n(1), n(3), 5, None, 1.0, false, 1600).is_none());
        assert!(solve_color30_cached_mtu(&g, &dg, &mut cache, n(1), n(3), 5, 1.0, 1600).is_none());
    }

    #[test]
    fn suurballe_tarjan_matches_bhandari_10k_seeds() {
        let fad = veer_common::FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: veer_common::FlexMetricKind::QuantizedBaselineDelay,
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
        let mut accepted = 0usize;
        for seed in 1u64..=10_000u64 {
            let n_nodes = 5 + (seed % 5) as usize; // 5..=9 nodes
            let (input, _) =
                crate::verifier::build_random_asymmetric_flex_input(seed, n_nodes, &fad);
            let mut g = TopologyGraph::new();
            for (&ek, meta) in &input.edges {
                g.insert_edge(
                    ek.src,
                    ek.dst,
                    GraphEdge {
                        delay_ms: meta.quantized_delay_ms,
                        jitter_ms: 0.0,
                        loss_ratio: 0.0,
                        rtt_ms: meta.rtt_ms,
                        capacity_mbps: 1000.0,
                        residual_mbps: 1000.0,
                        effective_mtu: 1500,
                        mtu_verified: true,
                        link_down: false,
                    },
                );
            }
            let dg = g.to_dense();
            let mut cache = SingleSourceCache::new();
            let src = NodeId::new(1).unwrap();
            let dst = NodeId::new(n_nodes as u16).unwrap();
            for node_disjoint in [true, false] {
                let st_res =
                    cache.solve_suurballe_cached(&g, &dg, src, dst, 5, 0.02, node_disjoint, 0, 0);
                let fast_res = cache.solve_color30_pair_fast(
                    &g,
                    &dg,
                    src,
                    dst,
                    5,
                    0.02,
                    node_disjoint,
                    0,
                    0,
                    SoftCapPenalty::NONE,
                );
                let bh_res = bhandari_disjoint(
                    &g,
                    &dg,
                    src,
                    dst,
                    5,
                    0.02,
                    node_disjoint,
                    0,
                    SoftCapPenalty::NONE,
                );
                if let Some((sa, sb)) = st_res {
                    accepted += 1;
                    let (ba, bb) = bh_res
                        .as_ref()
                        .expect("if Suurballe finds pair, Bhandari must also find pair");
                    let st_cost = sa.cost_ms + sb.cost_ms;
                    let bh_cost = ba.cost_ms + bb.cost_ms;
                    assert!(
                        (st_cost - bh_cost).abs() <= 1e-9,
                        "seed {seed} nd={node_disjoint}: Suurballe cost {st_cost} != Bhandari cost {bh_cost}"
                    );
                }
                // Bidirectional completeness (Opus W4 P1-2): whenever Bhandari finds a pair,
                // the full Color 30 fast path + fallback must also find a pair with cost <= Bhandari.
                if let Some((ba, bb)) = bh_res {
                    let (fa, fb) = fast_res.unwrap_or_else(|| {
                        panic!("seed {seed} nd={node_disjoint}: Bhandari found pair but fast path returned None")
                    });
                    assert!(
                        fa.cost_ms + fb.cost_ms <= ba.cost_ms + bb.cost_ms + 1e-9,
                        "seed {seed} nd={node_disjoint}: fast cost {} > Bhandari cost {}",
                        fa.cost_ms + fb.cost_ms,
                        ba.cost_ms + bb.cost_ms
                    );
                }
            }
        }
        assert!(
            accepted > 10_000,
            "expected >10000 accepted differential pairs, got {accepted}"
        );

        // Larger-graph hop-bounded bidirectional differential test (20..36 nodes, max_hops in 3..=5).
        let mut hop_bounded_checked = 0usize;
        for seed in 1u64..=300u64 {
            let n_nodes = 20 + (seed % 17) as usize;
            let max_h = 3 + (seed % 3) as usize;
            let mut g = TopologyGraph::new();
            let mut rng = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let mut next_u64 = || {
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                rng
            };
            for u in 1u16..=(n_nodes as u16) {
                let uid = NodeId::new(u).unwrap();
                for &off in &[1i32, -1, 3, -3, 7, -7] {
                    let v = ((((u as i32 - 1) + off).rem_euclid(n_nodes as i32)) + 1) as u16;
                    let vid = NodeId::new(v).unwrap();
                    let d = 1.0 + ((next_u64() >> 32) % 30) as f64;
                    g.insert_edge(uid, vid, mk(d, 1000.0, 0.0));
                }
            }
            let dg = g.to_dense();
            let mut cache = SingleSourceCache::new();
            let src = NodeId::new(1).unwrap();
            let dst = NodeId::new((n_nodes / 2 + 1) as u16).unwrap();
            for node_disjoint in [true, false] {
                let fast_res = cache.solve_color30_pair_fast(
                    &g,
                    &dg,
                    src,
                    dst,
                    max_h,
                    0.02,
                    node_disjoint,
                    0,
                    0,
                    SoftCapPenalty::NONE,
                );
                let bh_res = bhandari_disjoint(
                    &g,
                    &dg,
                    src,
                    dst,
                    max_h,
                    0.02,
                    node_disjoint,
                    0,
                    SoftCapPenalty::NONE,
                );
                if let Some((ba, bb)) = bh_res {
                    hop_bounded_checked += 1;
                    let (fa, fb) = fast_res.unwrap_or_else(|| {
                        panic!("large seed {seed} n={n_nodes} h={max_h} nd={node_disjoint}: Bhandari found pair, fast path missed")
                    });
                    assert!(
                        fa.cost_ms + fb.cost_ms <= ba.cost_ms + bb.cost_ms + 1e-9,
                        "large seed {seed} n={n_nodes} h={max_h} nd={node_disjoint}: fast cost {} > Bhandari {}",
                        fa.cost_ms + fb.cost_ms,
                        ba.cost_ms + bb.cost_ms
                    );
                }
            }
        }
        assert!(
            hop_bounded_checked >= 200,
            "expected >= 200 large-graph hop-bounded checks, got {hop_bounded_checked}"
        );
    }

    #[test]
    fn suurballe_tarjan_n200_p100_bench() {
        let n_nodes: u16 = 200;
        let offsets: [i32; 10] = [1, -1, 2, -2, 5, -5, 17, -17, 41, -41];
        let mut g = TopologyGraph::new();
        for u in 1u16..=n_nodes {
            let uid = NodeId::new(u).unwrap();
            for &off in &offsets {
                let v = ((((u as i32 - 1) + off).rem_euclid(n_nodes as i32)) + 1) as u16;
                let vid = NodeId::new(v).unwrap();
                let d = 5.0 + ((u.wrapping_mul(31) ^ v.wrapping_mul(17)) % 20) as f64;
                g.insert_edge(uid, vid, mk(d, 1000.0, 0.0));
            }
        }
        let dg = g.to_dense();
        let mut cache = SingleSourceCache::new();
        let src = NodeId::new(1).unwrap();
        let t0 = std::time::Instant::now();
        let mut pairs_found = 0usize;
        for p in 2u16..=101u16 {
            let dst = NodeId::new(p).unwrap();
            let res = solve_color30_cached_mtu(&g, &dg, &mut cache, src, dst, 5, 0.02, 0);
            if res.as_ref().is_some_and(|r| r.backup.is_some()) {
                pairs_found += 1;
            }
        }
        let elapsed_us = t0.elapsed().as_micros();
        eprintln!("BENCH color30_suurballe_n200_p100: {elapsed_us}us pairs={pairs_found}/100");
        assert!(pairs_found >= 95);
    }

    #[test]
    fn low_capacity_penalty_avoids_micro_nominally_and_detours_on_asymmetric_fault() {
        // Reproduces the 11-node WAN S3 finding:
        // SJC(1) <-> TYO(2): 2500 Mbps direct (100 ms nominal)
        // SJC(1) <-> KIX(3) <-> TYO(2): 50 Mbps Micro relay (55 + 55 = 110 ms, or faster 40+40=80 ms!)
        // Even if the Micro relay is slightly faster (90 ms vs 100 ms), +50 ms penalty per sub-cap
        // edge (or +50 ms on the Micro relay) avoids Micro nominally (90+100 = 190 ms > 100 ms),
        // while an asymmetric +80 ms fault ONLY on 1->2 (180 ms) detours 1->2 via 1->3->2 if
        // total penalty < 80 ms (e.g. 25 ms per edge => 110 + 50 = 160 ms < 180 ms), while the
        // healthy return direction 2->1 stays on the direct 2500 Mbps link (100 ms < 160 ms)!
        let n = |id: u16| NodeId::new(id).unwrap();
        let cap_pen = SoftCapPenalty::from_options(Some(100.0), Some(25.0));

        // 1) Nominal: direct 1<->2 = 100 ms (2500 Mbps); Micro relay 1<->3<->2 = 45+45 = 90 ms (50 Mbps).
        //    With +25 ms per sub-100 Mbps edge, relay costs 90 + 50 = 140 ms > 100 ms -> avoids Micro!
        let mut g_nom = TopologyGraph::new();
        g_nom.insert_edge(n(1), n(2), mk(100.0, 2500.0, 0.0));
        g_nom.insert_edge(n(2), n(1), mk(100.0, 2500.0, 0.0));
        g_nom.insert_edge(n(1), n(3), mk(45.0, 50.0, 0.0));
        g_nom.insert_edge(n(3), n(1), mk(45.0, 50.0, 0.0));
        g_nom.insert_edge(n(3), n(2), mk(45.0, 50.0, 0.0));
        g_nom.insert_edge(n(2), n(3), mk(45.0, 50.0, 0.0));
        let dg_nom = g_nom.to_dense();
        let mut c_nom = SingleSourceCache::new();
        let (fwd_nom, _) = solve_color10_cached_mtu_pen(
            &g_nom,
            &dg_nom,
            &mut c_nom,
            n(1),
            n(2),
            4,
            0.02,
            false,
            0,
            cap_pen,
        )
        .unwrap();
        let (rev_nom, _) = solve_color10_cached_mtu_pen(
            &g_nom,
            &dg_nom,
            &mut c_nom,
            n(2),
            n(1),
            4,
            0.02,
            false,
            0,
            cap_pen,
        )
        .unwrap();
        assert_eq!(
            fwd_nom.hops,
            vec![n(1), n(2)],
            "nominal fwd must avoid Micro relay"
        );
        assert_eq!(
            rev_nom.hops,
            vec![n(2), n(1)],
            "nominal rev must avoid Micro relay"
        );
        let c30_nom = solve_color30_cached_mtu_pen(
            &g_nom,
            &dg_nom,
            &mut c_nom,
            n(1),
            n(2),
            4,
            0.02,
            0,
            cap_pen,
        )
        .unwrap();
        assert_eq!(
            c30_nom.primary.hops,
            vec![n(1), n(2)],
            "Color 30 nominal primary avoids Micro"
        );
        assert_eq!(
            c30_nom.backup.as_ref().unwrap().hops,
            vec![n(1), n(3), n(2)]
        );

        // 2) Asymmetric +80 ms fault on 1->2 ONLY (180 ms > 140 ms penalized relay); 2->1 stays 100 ms.
        let mut g_fault = g_nom.clone();
        g_fault.insert_edge(n(1), n(2), mk(180.0, 2500.0, 0.0));
        let dg_f = g_fault.to_dense();
        let mut c_f = SingleSourceCache::new();
        let (fwd_f, _) = solve_color10_cached_mtu_pen(
            &g_fault,
            &dg_f,
            &mut c_f,
            n(1),
            n(2),
            4,
            0.02,
            false,
            0,
            cap_pen,
        )
        .unwrap();
        let (rev_f, _) = solve_color10_cached_mtu_pen(
            &g_fault,
            &dg_f,
            &mut c_f,
            n(2),
            n(1),
            4,
            0.02,
            false,
            0,
            cap_pen,
        )
        .unwrap();
        assert_eq!(
            fwd_f.hops,
            vec![n(1), n(3), n(2)],
            "degraded fwd must detour via Micro"
        );
        assert_eq!(
            rev_f.hops,
            vec![n(2), n(1)],
            "healthy rev must stay on direct 2500 Mbps"
        );
        let c30_f = solve_color30_cached_mtu_pen(
            &g_fault,
            &dg_f,
            &mut c_f,
            n(1),
            n(2),
            4,
            0.02,
            0,
            cap_pen,
        )
        .unwrap();
        assert_eq!(
            c30_f.primary.hops,
            vec![n(1), n(3), n(2)],
            "Color 30 degraded primary detours via Micro"
        );
    }
}
