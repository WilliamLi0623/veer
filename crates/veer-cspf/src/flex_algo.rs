// SPDX-License-Identifier: MIT OR Apache-2.0
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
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
    /// Exact unshifted all-pairs shortest distances `dist[u][v]` (`f64::INFINITY` if unreachable).
    pub dist: Vec<Vec<f64>>,
    /// Exact ECMP next-hop sets `next_hops[u][v]` (indices into `participants`).
    pub next_hops: Vec<Vec<Vec<usize>>>,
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
        for &(v, w) in &adj[u] {
            let w_red = (w + potentials[u] - potentials[v]).max(0.0);
            let nd = cost + w_red;
            if nd < d_red[v] - 1e-12 {
                d_red[v] = nd;
                heap.push(HeapItem { cost: nd, node: v });
            }
        }
    }
    let mut dist = vec![f64::INFINITY; n];
    for v in 0..n {
        if d_red[v].is_finite() {
            dist[v] = d_red[v] - potentials[src] + potentials[v];
        }
    }
    dist
}

/// Minimum directed cycle sum on a graph with valid Johnson potentials `h`.
/// Because `w'(u, v) >= 0`, `min_{u->v} (w(u, v) + dist[v][u])` is exact.
fn min_directed_cycle_weight(adj: &[Vec<(usize, f64)>], dist: &[Vec<f64>]) -> f64 {
    let mut best = f64::INFINITY;
    for (u, outs) in adj.iter().enumerate() {
        for &(v, w) in outs {
            let back = dist[v][u];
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
    let pset: BTreeSet<NodeId> = participants.iter().copied().collect();
    let mut adj = vec![Vec::new(); n];
    let mut ew = BTreeMap::new();
    for (&ek, meta) in edges {
        if ek.src == ek.dst || !pset.contains(&ek.src) || !pset.contains(&ek.dst) {
            continue;
        }
        // Two-way usability check (RFC 9350 semantics): reverse edge must exist and pass constraints.
        let rev = EdgeKey::new(ek.dst, ek.src);
        let Some(rev_meta) = edges.get(&rev) else {
            continue;
        };
        if !meta.passes_constraints(fad) || !rev_meta.passes_constraints(fad) {
            continue;
        }
        let u = node_idx[&ek.src];
        let v = node_idx[&ek.dst];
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

/// Computes the deterministic Flex-Algo routing table (RFC 9350 semantics):
/// 1. Elects winning `(priority, origin)` FAD digest.
/// 2. Keeps only participating nodes whose advertised digest matches the winner.
/// 3. Checks strict directed cycle sum `>= cycle_epsilon_ms` via Johnson potentials; falls back
///    deterministically to `rtt_ms / 2.0` on ALL nodes if violated.
/// 4. Computes exact APSP distances and ECMP next-hop sets via `N` Dijkstras.
pub fn compute_flex_algo_table(fad: &FlexAlgoDef, input: &FlexGraphInput) -> Option<FlexAlgoTable> {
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
    let mut cached_dist_mc: Option<(Vec<Vec<f64>>, f64)> = None;
    let potentials = match compute_johnson_potentials(n, &adj) {
        Some(h) => {
            let trial_dist: Vec<Vec<f64>> = (0..n)
                .map(|s| dijkstra_johnson_from(n, &adj, &h, s))
                .collect();
            let mc = min_directed_cycle_weight(&adj, &trial_dist);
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
            let d: Vec<Vec<f64>> = (0..n)
                .map(|s| dijkstra_johnson_from(n, &adj, &potentials, s))
                .collect();
            let mc = min_directed_cycle_weight(&adj, &d);
            (d, mc)
        }
    };

    let mut next_hops = vec![vec![Vec::new(); n]; n];
    for u in 0..n {
        for d in 0..n {
            if u == d || !dist[u][d].is_finite() {
                continue;
            }
            for &(v, w) in &adj[u] {
                if dist[v][d].is_finite() && (w + dist[v][d] - dist[u][d]).abs() <= FLEX_EPS_TIE {
                    next_hops[u][d].push(v);
                }
            }
            next_hops[u][d].sort_unstable();
        }
    }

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
        unreachable_block: format!("{}::/32", fad.ula_prefix.trim_end_matches(':')),
        usid_slot_budget: fad.usid_slot_budget,
        plr_hold_s: fad.plr_hold_s,
    })
}

impl FlexAlgoTable {
    pub fn is_participating(&self, node: NodeId) -> bool {
        self.node_idx.contains_key(&node)
    }

    /// Returns exact steady-state distance between `src` and `dst`, or `None` if unreachable.
    pub fn distance(&self, src: NodeId, dst: NodeId) -> Option<f64> {
        let u = *self.node_idx.get(&src)?;
        let v = *self.node_idx.get(&dst)?;
        let d = self.dist[u][v];
        d.is_finite().then_some(d)
    }

    /// Returns exact ECMP next-hop `NodeId`s from `src` toward `dst`.
    pub fn ecmp_next_hops(&self, src: NodeId, dst: NodeId) -> Vec<NodeId> {
        let (Some(&u), Some(&d)) = (self.node_idx.get(&src), self.node_idx.get(&dst)) else {
            return Vec::new();
        };
        self.next_hops[u][d]
            .iter()
            .map(|&v| self.participants[v])
            .collect()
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
            for u in 0..n {
                for v in 0..n {
                    assert_eq!(
                        tbl.dist[u][v].to_bits(),
                        fresh[u][v].to_bits(),
                        "seed {seed} pair ({u},{v}) mismatch"
                    );
                }
            }
        }
    }
}
