// SPDX-License-Identifier: MIT OR Apache-2.0
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap};
use veer_common::{EdgeFlexMeta, EdgeKey, FlexAlgoAdvert, FlexAlgoDef, NodeId};

pub const FLEX_EPS_TIE: f64 = 1e-7;

/// Complete deterministic LSDB input for a single Flex-Algo computation.
/// Every participating node builds the identical structure from flooded LSDB state.
#[derive(Debug, Clone)]
pub struct FlexGraphInput {
    pub nodes: Vec<NodeId>,
    pub edges: BTreeMap<EdgeKey, EdgeFlexMeta>,
    pub adverts: BTreeMap<NodeId, FlexAlgoAdvert>,
}

/// Output of Flex-Algo election, strict positive-cycle check, Johnson potentials, and APSP.
#[derive(Debug, Clone)]
pub struct FlexAlgoTable {
    pub algo: u8,
    pub winning_origin: NodeId,
    pub winning_priority: u8,
    pub winning_digest: [u8; 16],
    /// Participating nodes (sorted ascending by `NodeId`).
    pub participants: Vec<NodeId>,
    pub node_idx: BTreeMap<NodeId, usize>,
    /// Filtered directed edges `(u_idx, v_idx, effective_weight)` with both endpoints participating.
    pub adj: Vec<Vec<(usize, f64)>>,
    /// Raw edge weights (post-fallback if `used_rtt_fallback == true`), indexed by `(u, v)`.
    pub edge_weights: BTreeMap<(usize, usize), f64>,
    /// Johnson potentials `h[u]` such that `w'(u, v) = w(u, v) + h[u] - h[v] >= 0`.
    pub potentials: Vec<f64>,
    /// True if raw additive metric violated strict cycle-sum >= epsilon and fell back to `rtt_ms / 2.0`.
    pub used_rtt_fallback: bool,
    /// Minimum directed cycle weight observed (after fallback if triggered).
    pub min_cycle_weight: f64,
    /// Exact unshifted all-pairs shortest distances stored contiguously in row-major order
    /// (`dist[u * n + v]`, `f64::INFINITY` if unreachable) (H6-X5).
    pub dist: Vec<f64>,
    /// Exact ECMP next-hop sets (`indices` into `participants`).
    /// When `next_hops_owner == None` (full table, e.g. `verify-k1`), holds all `n` rows
    /// (`next_hops[u][d]`). When `next_hops_owner == Some(me_idx)` (daemon mode), holds only
    /// row `me_idx` at `next_hops[0][d]` (empty if `me` is not participating).
    pub next_hops: Vec<Vec<Vec<usize>>>,
    /// Optional single-row owner index for compact daemon-mode `next_hops` storage (H6-X5).
    pub next_hops_owner: Option<usize>,
    /// Explicit unreachable block for this algo (never falls back to algo 0).
    pub unreachable_block: String,
    pub usid_slot_budget: usize,
    pub plr_hold_s: u64,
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
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        // Non-negative finite Johnson-reduced costs preserve exact order under IEEE-754 `to_bits()`.
        other
            .cost
            .to_bits()
            .cmp(&self.cost.to_bits())
            .then_with(|| other.node.cmp(&self.node))
    }
}
impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Computes Johnson potentials from virtual super-source (all nodes initialized to 0.0).
/// Returns `None` if a negative cycle exists.
fn compute_johnson_potentials(n: usize, adj: &[Vec<(usize, f64)>]) -> Option<Vec<f64>> {
    let mut h = vec![0.0f64; n];
    for iter in 0..n {
        let mut changed = false;
        for u in 0..n {
            for &(v, w) in &adj[u] {
                let cand = h[u] + w;
                if cand < h[v] - 1e-12 {
                    if iter + 1 == n {
                        return None; // negative cycle
                    }
                    h[v] = cand;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    Some(h)
}

/// Single-source Dijkstra over a flat L1-cache-resident CSR of precomputed non-negative
/// Johnson-reduced weights `w_red = (w + h[u] - h[v]).max(0.0)`.
fn dijkstra_csr_into(
    offsets: &[usize],
    red_edges: &[(usize, f64)],
    potentials: &[f64],
    src: usize,
    out_row: &mut [f64],
    d_red: &mut [f64],
    heap: &mut BinaryHeap<HeapItem>,
) {
    let n = potentials.len();
    d_red.fill(f64::INFINITY);
    heap.clear();
    d_red[src] = 0.0;
    heap.push(HeapItem { cost: 0.0, node: src });
    while let Some(HeapItem { cost, node: u }) = heap.pop() {
        if cost > d_red[u] + 1e-12 {
            continue;
        }
        for &(v, w_red) in &red_edges[offsets[u]..offsets[u + 1]] {
            let nd = cost + w_red;
            if nd < d_red[v] - 1e-12 {
                d_red[v] = nd;
                heap.push(HeapItem { cost: nd, node: v });
            }
        }
    }
    let ps = potentials[src];
    for v in 0..n {
        out_row[v] = if d_red[v].is_finite() {
            d_red[v] - ps + potentials[v]
        } else {
            f64::INFINITY
        };
    }
}

/// Single-source Dijkstra on Johnson-reduced non-negative weights `w'(u, v) = w(u, v) + h[u] - h[v]`.
/// Returns unshifted distances `d(src, v)` for all `v`.
pub fn dijkstra_johnson_from(
    n: usize,
    adj: &[Vec<(usize, f64)>],
    potentials: &[f64],
    src: usize,
) -> Vec<f64> {
    let mut d_red = vec![f64::INFINITY; n];
    let mut heap = BinaryHeap::new();
    d_red[src] = 0.0;
    heap.push(HeapItem { cost: 0.0, node: src });
    while let Some(HeapItem { cost, node: u }) = heap.pop() {
        if cost > d_red[u] + 1e-12 {
            continue;
        }
        let pu = potentials[u];
        for &(v, w) in &adj[u] {
            let w_red = (w + pu - potentials[v]).max(0.0);
            let nd = cost + w_red;
            if nd < d_red[v] - 1e-12 {
                d_red[v] = nd;
                heap.push(HeapItem { cost: nd, node: v });
            }
        }
    }
    let ps = potentials[src];
    let mut dist = vec![f64::INFINITY; n];
    for v in 0..n {
        if d_red[v].is_finite() {
            dist[v] = d_red[v] - ps + potentials[v];
        }
    }
    dist
}

/// Computes all-pairs unshifted distances into one flat `n * n` `Vec<f64>`, precomputing
/// Johnson-reduced non-negative edge weights into one contiguous L1-resident CSR once.
fn compute_apsp_flat(n: usize, adj: &[Vec<(usize, f64)>], potentials: &[f64]) -> Vec<f64> {
    let total_edges: usize = adj.iter().map(Vec::len).sum();
    let mut offsets = Vec::with_capacity(n + 1);
    let mut red_edges = Vec::with_capacity(total_edges);
    offsets.push(0);
    for (u, outs) in adj.iter().enumerate() {
        let pu = potentials[u];
        for &(v, w) in outs {
            red_edges.push((v, (w + pu - potentials[v]).max(0.0)));
        }
        offsets.push(red_edges.len());
    }
    let mut dist = vec![f64::INFINITY; n * n];
    let mut d_red = vec![f64::INFINITY; n];
    let mut heap = BinaryHeap::with_capacity(n);
    for s in 0..n {
        let row = &mut dist[s * n..(s + 1) * n];
        dijkstra_csr_into(&offsets, &red_edges, potentials, s, row, &mut d_red, &mut heap);
    }
    dist
}

/// Minimum directed cycle sum on a graph with valid Johnson potentials `h`.
/// Because `w'(u, v) >= 0`, `min_{u->v} (w(u, v) + dist[v * n + u])` is exact.
fn min_directed_cycle_weight(n: usize, adj: &[Vec<(usize, f64)>], dist: &[f64]) -> f64 {
    let mut best = f64::INFINITY;
    for (u, outs) in adj.iter().enumerate() {
        for &(v, w) in outs {
            let back = dist[v * n + u];
            if back.is_finite() {
                let csum = w + back;
                if csum < best {
                    best = csum;
                }
            }
        }
    }
    best
}

type AdjAndWeights = (Vec<Vec<(usize, f64)>>, BTreeMap<(usize, usize), f64>);

fn build_adj_and_weights(
    participants: &[NodeId],
    node_idx: &BTreeMap<NodeId, usize>,
    edges: &BTreeMap<EdgeKey, EdgeFlexMeta>,
    fad: &FlexAlgoDef,
    use_rtt_fallback: bool,
) -> AdjAndWeights {
    let n = participants.len();
    let mut adj = vec![Vec::new(); n];
    let mut ew = BTreeMap::new();
    let mut last_src: Option<(NodeId, Option<usize>)> = None;
    for (&ek, meta) in edges {
        if ek.src == ek.dst {
            continue;
        }
        let u_opt = match last_src {
            Some((prev, idx)) if prev == ek.src => idx,
            _ => {
                let idx = node_idx.get(&ek.src).copied();
                last_src = Some((ek.src, idx));
                idx
            }
        };
        let (Some(u), Some(&v)) = (u_opt, node_idx.get(&ek.dst)) else {
            continue;
        };
        if !meta.passes_constraints(fad) {
            continue;
        }
        // Two-way usability check (RFC 9350 semantics): reverse edge must exist and pass constraints.
        let rev = EdgeKey::new(ek.dst, ek.src);
        let Some(rev_meta) = edges.get(&rev) else {
            continue;
        };
        if !rev_meta.passes_constraints(fad) {
            continue;
        }
        let w = if use_rtt_fallback {
            (meta.rtt_ms / 2.0).max(fad.cycle_epsilon_ms)
        } else {
            meta.additive_metric(fad.metric, fad.cycle_epsilon_ms)
        };
        if !w.is_finite() {
            continue;
        }
        adj[u].push((v, w));
        ew.insert((u, v), w);
    }
    (adj, ew)
}

/// Computes the full `N`-row Flex-Algo routing table (used by `verify-k1` and full-table callers).
pub fn compute_flex_algo_table_full(fad: &FlexAlgoDef, input: &FlexGraphInput) -> Option<FlexAlgoTable> {
    compute_flex_algo_table_for_node(fad, input, None)
}

/// Computes the deterministic Flex-Algo routing table (RFC 9350 semantics):
/// 1. Elects winning `(priority, origin)` FAD digest.
/// 2. Keeps only participating nodes whose advertised digest matches the winner.
/// 3. Checks strict directed cycle sum `>= cycle_epsilon_ms` via Johnson potentials; falls back
///    deterministically to `rtt_ms / 2.0` on ALL nodes if violated.
/// 4. Computes exact APSP distances into a flat `n * n` `Vec<f64>` and populates ECMP next-hop
///    sets for all `N` rows (for backwards compatibility; daemon mode uses
///    [`compute_flex_algo_table_for_node`] to populate only row `me`).
pub fn compute_flex_algo_table(fad: &FlexAlgoDef, input: &FlexGraphInput) -> Option<FlexAlgoTable> {
    compute_flex_algo_table_full(fad, input)
}

/// Computes the deterministic Flex-Algo routing table, optionally storing `next_hops` ONLY for
/// `me` (H6-X5 daemon mode, cutting `O(N^2)` next-hop allocations down to `O(N)`).
pub fn compute_flex_algo_table_for_node(
    fad: &FlexAlgoDef,
    input: &FlexGraphInput,
    me: Option<NodeId>,
) -> Option<FlexAlgoTable> {
    let winner = input
        .adverts
        .values()
        .filter(|a| a.algo == fad.algo && a.participating)
        .max_by_key(|a| (a.priority, a.origin))?;

    // Opus P1-2: Do not compute using local FAD if the elected winner advertises a different digest.
    if fad.digest() != winner.fad_digest {
        return None;
    }

    let mut participants: Vec<NodeId> = input
        .nodes
        .iter()
        .copied()
        .filter(|nid| {
            input
                .adverts
                .get(nid)
                .is_some_and(|a| a.algo == fad.algo && a.participating && a.fad_digest == winner.fad_digest)
        })
        .collect();
    participants.sort();
    participants.dedup();
    if participants.is_empty() {
        return None;
    }

    let n = participants.len();
    let mut node_idx = BTreeMap::new();
    for (i, &nid) in participants.iter().enumerate() {
        node_idx.insert(nid, i);
    }

    let (mut adj, mut ew) = build_adj_and_weights(&participants, &node_idx, &input.edges, fad, false);
    let mut used_rtt_fallback = false;
    let mut cached_dist_mc: Option<(Vec<f64>, f64)> = None;
    let potentials = match compute_johnson_potentials(n, &adj) {
        Some(h) => {
            let trial_dist = compute_apsp_flat(n, &adj, &h);
            let mc = min_directed_cycle_weight(n, &adj, &trial_dist);
            if mc < fad.cycle_epsilon_ms {
                used_rtt_fallback = true;
                let (a2, e2) = build_adj_and_weights(&participants, &node_idx, &input.edges, fad, true);
                adj = a2;
                ew = e2;
                compute_johnson_potentials(n, &adj)?
            } else {
                // H6-X1: Reuse trial_dist directly when potentials are kept (bit-identical, halves APSP).
                cached_dist_mc = Some((trial_dist, mc));
                h
            }
        }
        None => {
            used_rtt_fallback = true;
            let (a2, e2) = build_adj_and_weights(&participants, &node_idx, &input.edges, fad, true);
            adj = a2;
            ew = e2;
            compute_johnson_potentials(n, &adj)?
        }
    };

    let (dist, min_cycle_weight) = match cached_dist_mc {
        Some(pair) => pair,
        None => {
            let d = compute_apsp_flat(n, &adj, &potentials);
            let mc = min_directed_cycle_weight(n, &adj, &d);
            (d, mc)
        }
    };

    let build_row = |u: usize| -> Vec<Vec<usize>> {
        let mut row = vec![Vec::new(); n];
        let u_base = u * n;
        for d in 0..n {
            let dud = dist[u_base + d];
            if u == d || !dud.is_finite() {
                continue;
            }
            for &(v, w) in &adj[u] {
                let dvd = dist[v * n + d];
                if dvd.is_finite() && (w + dvd - dud).abs() <= FLEX_EPS_TIE {
                    row[d].push(v);
                }
            }
            row[d].sort_unstable();
        }
        row
    };

    let (next_hops, next_hops_owner) = match me {
        None => ((0..n).map(build_row).collect(), None),
        Some(my_nid) => match node_idx.get(&my_nid).copied() {
            Some(me_idx) => (vec![build_row(me_idx)], Some(me_idx)),
            None => (Vec::new(), Some(usize::MAX)),
        },
    };

    Some(FlexAlgoTable {
        algo: fad.algo,
        winning_origin: winner.origin,
        winning_priority: winner.priority,
        winning_digest: winner.fad_digest,
        participants,
        node_idx,
        adj,
        edge_weights: ew,
        potentials,
        used_rtt_fallback,
        min_cycle_weight,
        dist,
        next_hops,
        next_hops_owner,
        unreachable_block: format!("{}::/32", fad.ula_prefix.trim_end_matches(':')),
        usid_slot_budget: fad.usid_slot_budget,
        plr_hold_s: fad.plr_hold_s,
    })
}

impl FlexAlgoTable {
    pub fn is_participating(&self, node: NodeId) -> bool {
        self.node_idx.contains_key(&node)
    }

    /// Flat row-major distance accessor `dist[u * n + v]` (H6-X5).
    #[inline]
    pub fn dist_idx(&self, u: usize, v: usize) -> f64 {
        self.dist[u * self.participants.len() + v]
    }

    /// Returns exact steady-state distance between `src` and `dst`, or `None` if unreachable.
    pub fn distance(&self, src: NodeId, dst: NodeId) -> Option<f64> {
        let u = *self.node_idx.get(&src)?;
        let v = *self.node_idx.get(&dst)?;
        let d = self.dist_idx(u, v);
        d.is_finite().then_some(d)
    }

    /// Returns precomputed ECMP next-hop participant indices for `(u, d)` if row `u` is stored.
    #[inline]
    pub fn stored_next_hops_idx(&self, u: usize, d: usize) -> Option<&[usize]> {
        match self.next_hops_owner {
            None => self.next_hops.get(u)?.get(d).map(Vec::as_slice),
            Some(owner) if owner == u => self.next_hops.first()?.get(d).map(Vec::as_slice),
            Some(_) => None,
        }
    }

    /// Returns exact ECMP next-hop `NodeId`s from `src` toward `dst`.
    pub fn ecmp_next_hops(&self, src: NodeId, dst: NodeId) -> Vec<NodeId> {
        let (Some(&u), Some(&d)) = (self.node_idx.get(&src), self.node_idx.get(&dst)) else {
            return Vec::new();
        };
        if let Some(row) = self.stored_next_hops_idx(u, d) {
            return row.iter().map(|&v| self.participants[v]).collect();
        }
        let dud = self.dist_idx(u, d);
        if u == d || !dud.is_finite() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for &(v, w) in &self.adj[u] {
            let dvd = self.dist_idx(v, d);
            if dvd.is_finite() && (w + dvd - dud).abs() <= FLEX_EPS_TIE {
                out.push(v);
            }
        }
        out.sort_unstable();
        out.into_iter().map(|v| self.participants[v]).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flex_table_bit_identical_x1_matches_fresh_apsp() {
        let fad = FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: veer_common::FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        };
        for seed in 1u64..=200u64 {
            let (input, _) = crate::verifier::build_random_asymmetric_flex_input(seed, 10, &fad);
            let tbl = compute_flex_algo_table(&fad, &input).expect("table");
            let n = tbl.participants.len();
            let fresh: Vec<Vec<f64>> = (0..n)
                .map(|s| dijkstra_johnson_from(n, &tbl.adj, &tbl.potentials, s))
                .collect();
            for (u, row) in fresh.iter().enumerate() {
                for (v, &val) in row.iter().enumerate() {
                    assert_eq!(
                        tbl.dist_idx(u, v).to_bits(),
                        val.to_bits(),
                        "seed {seed} pair ({u},{v}) mismatch"
                    );
                }
            }
            // H6-X5: Daemon single-row mode stores only row `me` yet matches full table next-hops.
            let me = tbl.participants[0];
            let tbl_me = compute_flex_algo_table_for_node(&fad, &input, Some(me)).expect("me table");
            assert_eq!(tbl_me.next_hops.len(), 1);
            assert_eq!(tbl_me.next_hops_owner, Some(0));
            for &dst in &tbl.participants {
                assert_eq!(tbl_me.ecmp_next_hops(me, dst), tbl.ecmp_next_hops(me, dst));
            }
        }
    }
}
