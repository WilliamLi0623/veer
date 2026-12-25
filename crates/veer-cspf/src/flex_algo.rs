// SPDX-License-Identifier: MIT OR Apache-2.0
use std::cell::RefCell;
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

/// Bounded true-LRU row cache with pinned rows (`me` + direct neighbors) and reused Dijkstra
/// scratch buffers (`W5 #7`). Keeps `FlexAlgoTable` `!Sync` (single-threaded reactor/verifier)
/// with zero lock overhead and zero per-row scratch heap allocations.
#[derive(Debug)]
struct RowLru {
    rows: BTreeMap<usize, (u64, Vec<f64>)>,
    clock: u64,
    cap: usize,
    /// Sorted, deduplicated participant indices that are never evicted (`me` + direct neighbors).
    pinned: Vec<usize>,
    d_red: Vec<f64>,
    heap: BinaryHeap<HeapItem>,
}

impl Clone for RowLru {
    fn clone(&self) -> Self {
        Self {
            rows: self.rows.clone(),
            clock: self.clock,
            cap: self.cap,
            pinned: self.pinned.clone(),
            d_red: Vec::new(),
            heap: BinaryHeap::new(),
        }
    }
}

impl RowLru {
    const DEFAULT_CAP: usize = 256;

    fn empty() -> Self {
        Self {
            rows: BTreeMap::new(),
            clock: 0,
            cap: Self::DEFAULT_CAP,
            pinned: Vec::new(),
            d_red: Vec::new(),
            heap: BinaryHeap::new(),
        }
    }

    fn with_pinned(
        mut pinned: Vec<usize>,
        rows: BTreeMap<usize, Vec<f64>>,
        d_red: Vec<f64>,
        heap: BinaryHeap<HeapItem>,
    ) -> Self {
        pinned.sort_unstable();
        pinned.dedup();
        let mut clock = 0u64;
        let mut lru_rows = BTreeMap::new();
        for (k, v) in rows {
            clock = clock.wrapping_add(1);
            lru_rows.insert(k, (clock, v));
        }
        Self {
            rows: lru_rows,
            clock,
            cap: Self::DEFAULT_CAP,
            pinned,
            d_red,
            heap,
        }
    }

    #[inline]
    fn is_pinned(&self, idx: usize) -> bool {
        self.pinned.binary_search(&idx).is_ok()
    }

    fn get_or_compute(
        &mut self,
        u: usize,
        n: usize,
        red_offsets: &[usize],
        red_edges: &[(usize, f64)],
        potentials: &[f64],
    ) -> &Vec<f64> {
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        if let Some((last_used, _)) = self.rows.get_mut(&u) {
            *last_used = tick;
            return &self.rows[&u].1;
        }
        let mut row = if self.rows.len() >= self.cap {
            // True LRU eviction among unpinned rows; reuse the evicted Vec allocation.
            let victim = self
                .rows
                .iter()
                .filter(|(&k, _)| !self.is_pinned(k))
                .min_by_key(|(_, &(ts, _))| ts)
                .map(|(&k, _)| k);
            if let Some(vk) = victim {
                let (_, mut recycled) = self.rows.remove(&vk).unwrap();
                recycled.resize(n, f64::INFINITY);
                recycled.fill(f64::INFINITY);
                recycled
            } else {
                vec![f64::INFINITY; n]
            }
        } else {
            vec![f64::INFINITY; n]
        };
        if self.d_red.len() < n {
            self.d_red.resize(n, f64::INFINITY);
        }
        dijkstra_csr_into(
            red_offsets,
            red_edges,
            potentials,
            u,
            &mut row,
            &mut self.d_red[..n],
            &mut self.heap,
        );
        self.rows.insert(u, (tick, row));
        &self.rows[&u].1
    }

    fn heap_bytes(&self) -> usize {
        use std::mem::size_of;
        let rows_b: usize = self
            .rows
            .values()
            .map(|(_, r)| r.capacity() * size_of::<f64>() + 40)
            .sum();
        let pin_b = self.pinned.capacity() * size_of::<usize>();
        let scratch_b =
            self.d_red.capacity() * size_of::<f64>() + self.heap.capacity() * size_of::<HeapItem>();
        rows_b + pin_b + scratch_b
    }
}

/// Output of Flex-Algo election, strict positive-cycle check, Johnson potentials, and APSP/SPT-DAG.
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
    /// Empty in `veer/v3` SPT-DAG mode (`used_spt_dag == true`), where rows are computed on
    /// demand from `red_offsets`/`red_edges` and memoized in `on_demand_rows` (`A4`/`W5 #7`).
    pub dist: Vec<f64>,
    /// True when computed via `veer/v3` SPT-DAG (`CAP16_FAD_SEMANTICS_2`, `A4`); false for `v2` APSP.
    pub used_spt_dag: bool,
    /// Precomputed CSR of Johnson-reduced non-negative edge weights for O(N + E) on-demand SPTs (`A4`).
    red_offsets: Vec<usize>,
    red_edges: Vec<(usize, f64)>,
    /// Memoized on-demand SPT rows in `SPT-DAG` mode (`RefCell<RowLru>`, cap 256, pinned `me` + neighbors, `W5 #7`).
    on_demand_rows: RefCell<RowLru>,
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

#[derive(Debug, Clone, Copy)]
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
    heap.push(HeapItem {
        cost: 0.0,
        node: src,
    });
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
    heap.push(HeapItem {
        cost: 0.0,
        node: src,
    });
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

/// Builds a contiguous L1-resident CSR of non-negative Johnson-reduced edge weights once.
fn build_reduced_csr(
    n: usize,
    adj: &[Vec<(usize, f64)>],
    potentials: &[f64],
) -> (Vec<usize>, Vec<(usize, f64)>) {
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
    (offsets, red_edges)
}

/// Computes all-pairs unshifted distances into one flat `n * n` `Vec<f64>`, precomputing
/// Johnson-reduced non-negative edge weights into one contiguous L1-resident CSR once.
fn compute_apsp_flat(n: usize, adj: &[Vec<(usize, f64)>], potentials: &[f64]) -> Vec<f64> {
    let (offsets, red_edges) = build_reduced_csr(n, adj, potentials);
    let mut dist = vec![f64::INFINITY; n * n];
    let mut d_red = vec![f64::INFINITY; n];
    let mut heap = BinaryHeap::with_capacity(n);
    for s in 0..n {
        let row = &mut dist[s * n..(s + 1) * n];
        dijkstra_csr_into(
            &offsets, &red_edges, potentials, s, row, &mut d_red, &mut heap,
        );
    }
    dist
}

/// O(V + E) tight-edge Tarjan SCC loop-freedom check (`A4`, bit-identical across `veer/v3` nodes).
///
/// With valid Johnson potentials `h`, every reduced edge weight `w'(u, v) = w(u, v) + h[u] - h[v]`
/// is non-negative and every directed cycle `C` satisfies `sum w'(C) == sum w(C)`. Therefore any
/// directed cycle with total weight `< eps` consists exclusively of tight edges `w'(u, v) <= eps`.
/// - If the tight-edge subgraph has zero non-trivial SCCs, NO cycle `< eps` can exist (O(V + E)).
/// - If a non-trivial tight SCC exists, bounded-cutoff Dijkstra restricted to that SCC checks the
///   exact minimum directed cycle sum against `eps`, ensuring 100% agreement with APSP.
fn spt_dag_check_min_cycle_ge_eps(
    n: usize,
    offsets: &[usize],
    red_edges: &[(usize, f64)],
    eps: f64,
) -> (bool, f64) {
    let cutoff = eps + 1e-9;
    let mut tight_adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    let mut has_any_tight = false;
    for u in 0..n {
        for &(v, w_red) in &red_edges[offsets[u]..offsets[u + 1]] {
            if w_red <= cutoff {
                if u == v && w_red < eps {
                    return (false, w_red);
                }
                tight_adj[u].push((v, w_red));
                has_any_tight = true;
            }
        }
    }
    if !has_any_tight {
        return (true, f64::INFINITY);
    }

    // Iterative Tarjan SCC over `tight_adj` (O(V + E), zero recursion stack risk at N=1000).
    let mut index = vec![usize::MAX; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut next_idx = 0usize;
    let mut scc_id = vec![usize::MAX; n];
    let mut sccs: Vec<Vec<usize>> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if index[start] != usize::MAX || tight_adj[start].is_empty() {
            continue;
        }
        index[start] = next_idx;
        lowlink[start] = next_idx;
        next_idx += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((u, ei)) = call_stack.last_mut() {
            let u_val = *u;
            if *ei < tight_adj[u_val].len() {
                let v = tight_adj[u_val][*ei].0;
                *ei += 1;
                if index[v] == usize::MAX {
                    index[v] = next_idx;
                    lowlink[v] = next_idx;
                    next_idx += 1;
                    tarjan_stack.push(v);
                    on_stack[v] = true;
                    call_stack.push((v, 0));
                } else if on_stack[v] {
                    lowlink[u_val] = lowlink[u_val].min(index[v]);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[u_val]);
                }
                if lowlink[u_val] == index[u_val] {
                    let cid = sccs.len();
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        scc_id[w] = cid;
                        comp.push(w);
                        if w == u_val {
                            break;
                        }
                    }
                    sccs.push(comp);
                }
            }
        }
    }

    // Check only non-trivial SCCs (`len >= 2`) via cutoff Dijkstra restricted to the SCC.
    let mut best_cycle = f64::INFINITY;
    let mut d_local = vec![f64::INFINITY; n];
    let mut touched: Vec<usize> = Vec::new();
    let mut heap = BinaryHeap::new();
    for (cid, comp) in sccs.iter().enumerate() {
        if comp.len() < 2 {
            continue;
        }
        // Fast 2-cycle check inside the SCC.
        for &u in comp {
            for &(v, w_uv) in &tight_adj[u] {
                if scc_id[v] != cid {
                    continue;
                }
                if let Some(&(_, w_vu)) = tight_adj[v].iter().find(|&&(x, _)| x == u) {
                    let c2 = w_uv + w_vu;
                    if c2 < best_cycle {
                        best_cycle = c2;
                    }
                    if c2 < eps {
                        return (false, c2);
                    }
                }
            }
        }
        // Cutoff Dijkstra inside SCC (`cutoff = eps`): exact check for any >=3-hop cycle < eps.
        for &src in comp {
            heap.clear();
            for &t in &touched {
                d_local[t] = f64::INFINITY;
            }
            touched.clear();
            for &(v, w) in &tight_adj[src] {
                if scc_id[v] == cid && w < eps && w < d_local[v] {
                    if !d_local[v].is_finite() {
                        touched.push(v);
                    }
                    d_local[v] = w;
                    heap.push(HeapItem { cost: w, node: v });
                }
            }
            while let Some(HeapItem { cost, node: u }) = heap.pop() {
                if cost >= eps || cost > d_local[u] + 1e-12 {
                    continue;
                }
                if u == src {
                    if cost < best_cycle {
                        best_cycle = cost;
                    }
                    if cost < eps {
                        return (false, cost);
                    }
                    break;
                }
                for &(v, w) in &tight_adj[u] {
                    if scc_id[v] != cid {
                        continue;
                    }
                    let nd = cost + w;
                    if nd < eps && nd < d_local[v] - 1e-12 {
                        if !d_local[v].is_finite() {
                            touched.push(v);
                        }
                        d_local[v] = nd;
                        heap.push(HeapItem { cost: nd, node: v });
                    }
                }
            }
        }
    }
    (best_cycle >= eps, best_cycle)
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
pub fn compute_flex_algo_table_full(
    fad: &FlexAlgoDef,
    input: &FlexGraphInput,
) -> Option<FlexAlgoTable> {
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
/// Uses the legacy `v2` APSP path; call [`compute_flex_algo_table_for_node_with_mode`] with
/// `use_spt_dag = true` when all participants advertise `CAP16_FAD_SEMANTICS_2` (`A4`).
pub fn compute_flex_algo_table_for_node(
    fad: &FlexAlgoDef,
    input: &FlexGraphInput,
    me: Option<NodeId>,
) -> Option<FlexAlgoTable> {
    compute_flex_algo_table_for_node_with_mode(fad, input, me, false)
}

/// Computes the deterministic Flex-Algo routing table using either:
/// - `use_spt_dag == true` (`veer/v3` `CAP16_FAD_SEMANTICS_2`, `A4`): Johnson potentials + O(E)
///   tight-edge SCC loop-freedom check + forward SPT from `me` and `me`'s direct neighbors +
///   memoized on-demand SPTs for TI-LFA repair nodes (`O(d * E log N)` time, `<= 4 MiB` at N=1000);
/// - `use_spt_dag == false` (`v2` mixed-epoch fallback): exact `O(N * E log N)` APSP.
pub fn compute_flex_algo_table_for_node_with_mode(
    fad: &FlexAlgoDef,
    input: &FlexGraphInput,
    me: Option<NodeId>,
    use_spt_dag: bool,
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
            input.adverts.get(nid).is_some_and(|a| {
                a.algo == fad.algo && a.participating && a.fad_digest == winner.fad_digest
            })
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

    let (mut adj, mut ew) =
        build_adj_and_weights(&participants, &node_idx, &input.edges, fad, false);
    let mut used_rtt_fallback = false;

    if use_spt_dag {
        type CheckedCsr = (Vec<usize>, Vec<(usize, f64)>, f64);
        let mut potentials_opt = compute_johnson_potentials(n, &adj);
        let mut csr_opt: Option<CheckedCsr> = None;
        if let Some(ref h) = potentials_opt {
            let (offs, reds) = build_reduced_csr(n, &adj, h);
            let (ok, mc) = spt_dag_check_min_cycle_ge_eps(n, &offs, &reds, fad.cycle_epsilon_ms);
            if ok {
                csr_opt = Some((offs, reds, mc));
            } else {
                potentials_opt = None;
            }
        }
        let (potentials, red_offsets, red_edges, min_cycle_weight) = match (potentials_opt, csr_opt)
        {
            (Some(h), Some((offs, reds, mc))) => (h, offs, reds, mc),
            _ => {
                used_rtt_fallback = true;
                let (a2, e2) =
                    build_adj_and_weights(&participants, &node_idx, &input.edges, fad, true);
                adj = a2;
                ew = e2;
                let h = compute_johnson_potentials(n, &adj)?;
                let (offs, reds) = build_reduced_csr(n, &adj, &h);
                let (_ok, mc) =
                    spt_dag_check_min_cycle_ge_eps(n, &offs, &reds, fad.cycle_epsilon_ms);
                (h, offs, reds, mc)
            }
        };

        let mut rows: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
        let mut pinned: Vec<usize> = Vec::new();
        let mut d_red = vec![f64::INFINITY; n];
        let mut heap = BinaryHeap::with_capacity(n);
        let (next_hops, next_hops_owner) = match me {
            Some(my_nid) => match node_idx.get(&my_nid).copied() {
                Some(me_idx) => {
                    // Precompute forward SPT from `me` and from every direct neighbor of `me`
                    // (1 + d Dijkstras total -> bit-identical ECMP next-hops & warmed TI-LFA failed-nh rows).
                    pinned.push(me_idx);
                    let mut row_me = vec![f64::INFINITY; n];
                    dijkstra_csr_into(
                        &red_offsets,
                        &red_edges,
                        &potentials,
                        me_idx,
                        &mut row_me,
                        &mut d_red,
                        &mut heap,
                    );
                    let mut nbr_rows: Vec<(usize, f64)> = Vec::with_capacity(adj[me_idx].len());
                    for &(v, w) in &adj[me_idx] {
                        pinned.push(v);
                        nbr_rows.push((v, w));
                        rows.entry(v).or_insert_with(|| {
                            let mut rv = vec![f64::INFINITY; n];
                            dijkstra_csr_into(
                                &red_offsets,
                                &red_edges,
                                &potentials,
                                v,
                                &mut rv,
                                &mut d_red,
                                &mut heap,
                            );
                            rv
                        });
                    }
                    let mut nh_row = vec![Vec::new(); n];
                    for d in 0..n {
                        let dud = row_me[d];
                        if me_idx == d || !dud.is_finite() {
                            continue;
                        }
                        for &(v, w) in &nbr_rows {
                            let dvd = rows[&v][d];
                            if dvd.is_finite() && (w + dvd - dud).abs() <= FLEX_EPS_TIE {
                                nh_row[d].push(v);
                            }
                        }
                        nh_row[d].sort_unstable();
                    }
                    rows.insert(me_idx, row_me);
                    (vec![nh_row], Some(me_idx))
                }
                None => (Vec::new(), Some(usize::MAX)),
            },
            None => (Vec::new(), None),
        };

        let mut table = FlexAlgoTable {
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
            dist: Vec::new(),
            used_spt_dag: true,
            red_offsets,
            red_edges,
            on_demand_rows: RefCell::new(RowLru::with_pinned(pinned, rows, d_red, heap)),
            next_hops,
            next_hops_owner,
            unreachable_block: format!("{}::/32", fad.ula_prefix.trim_end_matches(':')),
            usid_slot_budget: fad.usid_slot_budget,
            plr_hold_s: fad.plr_hold_s,
        };
        if table.next_hops_owner.is_none() {
            // Full verifier mode (`me == None`): materialize all `next_hops[u][d]` via `RowLru`.
            let mut full_nh = vec![vec![Vec::new(); n]; n];
            for (u, row_nh) in full_nh.iter_mut().enumerate() {
                for (d, slot) in row_nh.iter_mut().enumerate() {
                    let dud = table.dist_idx(u, d);
                    if u == d || !dud.is_finite() {
                        continue;
                    }
                    for &(v, w) in &table.adj[u] {
                        let dvd = table.dist_idx(v, d);
                        if dvd.is_finite() && (w + dvd - dud).abs() <= FLEX_EPS_TIE {
                            slot.push(v);
                        }
                    }
                    slot.sort_unstable();
                }
            }
            table.next_hops = full_nh;
        }
        return Some(table);
    }

    let mut cached_dist_mc: Option<(Vec<f64>, f64)> = None;
    let potentials = match compute_johnson_potentials(n, &adj) {
        Some(h) => {
            let trial_dist = compute_apsp_flat(n, &adj, &h);
            let mc = min_directed_cycle_weight(n, &adj, &trial_dist);
            if mc < fad.cycle_epsilon_ms {
                used_rtt_fallback = true;
                let (a2, e2) =
                    build_adj_and_weights(&participants, &node_idx, &input.edges, fad, true);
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
        used_spt_dag: false,
        red_offsets: Vec::new(),
        red_edges: Vec::new(),
        on_demand_rows: RefCell::new(RowLru::empty()),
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

    /// Exact distance accessor `dist(u, v)` supporting both `v2` flat APSP matrix and `veer/v3`
    /// memoized on-demand CSR SPT rows (`A4` + `W5 #7` `RefCell<RowLru>`).
    #[inline]
    pub fn dist_idx(&self, u: usize, v: usize) -> f64 {
        let n = self.participants.len();
        if !self.dist.is_empty() {
            return self.dist[u * n + v];
        }
        let mut cache = self.on_demand_rows.borrow_mut();
        cache.get_or_compute(u, n, &self.red_offsets, &self.red_edges, &self.potentials)[v]
    }

    /// Estimates heap allocation footprint of this `FlexAlgoTable` (bytes) for scale regression gates (`A4`).
    pub fn heap_bytes_estimate(&self) -> usize {
        use std::mem::size_of;
        let parts = self.participants.capacity() * size_of::<NodeId>();
        let nidx = self.node_idx.len() * 32;
        let adj_b: usize = self.adj.capacity() * size_of::<Vec<(usize, f64)>>()
            + self
                .adj
                .iter()
                .map(|v| v.capacity() * size_of::<(usize, f64)>())
                .sum::<usize>();
        let ew_b = self.edge_weights.len() * 40;
        let pot_b = self.potentials.capacity() * size_of::<f64>();
        let dist_b = self.dist.capacity() * size_of::<f64>();
        let csr_b = self.red_offsets.capacity() * size_of::<usize>()
            + self.red_edges.capacity() * size_of::<(usize, f64)>();
        let od_b = self.on_demand_rows.borrow().heap_bytes();
        let nh_b: usize = self
            .next_hops
            .iter()
            .flat_map(|row| row.iter())
            .map(|v| v.capacity() * size_of::<usize>() + size_of::<Vec<usize>>())
            .sum();
        parts + nidx + adj_b + ew_b + pot_b + dist_b + csr_b + od_b + nh_b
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
            ua_alloc: None,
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
            let tbl_me =
                compute_flex_algo_table_for_node(&fad, &input, Some(me)).expect("me table");
            assert_eq!(tbl_me.next_hops.len(), 1);
            assert_eq!(tbl_me.next_hops_owner, Some(0));
            for &dst in &tbl.participants {
                assert_eq!(tbl_me.ecmp_next_hops(me, dst), tbl.ecmp_next_hops(me, dst));
            }
        }
    }

    /// A4 gate: SPT-DAG next-hops and TI-LFA repairs equal APSP across 10,000 random asymmetric seeds.
    #[test]
    fn spt_dag_next_hops_equal_apsp() {
        let fad = FlexAlgoDef {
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
        for seed in 1u64..=10_000u64 {
            let n_nodes = 6 + (seed % 7) as usize;
            let (input, _) =
                crate::verifier::build_random_asymmetric_flex_input(seed, n_nodes, &fad);
            let apsp = compute_flex_algo_table_for_node_with_mode(
                &fad,
                &input,
                Some(NodeId::new(1).unwrap()),
                false,
            )
            .expect("apsp");
            let spt = compute_flex_algo_table_for_node_with_mode(
                &fad,
                &input,
                Some(NodeId::new(1).unwrap()),
                true,
            )
            .expect("spt");
            assert!(spt.used_spt_dag);
            assert!(spt.dist.is_empty());
            assert_eq!(
                spt.used_rtt_fallback, apsp.used_rtt_fallback,
                "seed {seed} fallback mismatch"
            );
            let me = NodeId::new(1).unwrap();
            for &dst in &apsp.participants {
                assert_eq!(
                    spt.ecmp_next_hops(me, dst),
                    apsp.ecmp_next_hops(me, dst),
                    "seed {seed} dst {dst} next-hop mismatch"
                );
            }
            if seed <= 200 {
                let r_apsp = crate::tilfa::compute_tilfa_repairs_for_plr(&apsp, me);
                let r_spt = crate::tilfa::compute_tilfa_repairs_for_plr(&spt, me);
                assert_eq!(r_spt.len(), r_apsp.len());
                for (a, b) in r_apsp.iter().zip(r_spt.iter()) {
                    assert_eq!(a.0, b.0);
                    assert_eq!(a.1, b.1);
                    assert_eq!(
                        a.2.segments, b.2.segments,
                        "seed {seed} repair segments mismatch"
                    );
                    assert_eq!(a.2.status, b.2.status, "seed {seed} repair status mismatch");
                }
            }
        }
    }

    /// A4 gate: synthetic N=1000, d=10 control-plane sim (no daemons): Flex change <= 50 ms,
    /// `FlexAlgoTable` heap <= 4 MiB.
    #[test]
    fn spt_dag_n1000_d10_change_and_heap_budget() {
        let fad = FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: veer_common::FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: Some(1400),
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        };
        let n = 1000usize;
        let digest = fad.digest();
        let mut nodes = Vec::with_capacity(n);
        let mut adverts = BTreeMap::new();
        for i in 1..=n {
            let nid = NodeId::new(i as u16).unwrap();
            nodes.push(nid);
            adverts.insert(
                nid,
                FlexAlgoAdvert {
                    origin: nid,
                    algo: 128,
                    participating: true,
                    priority: 128,
                    fad_digest: digest,
                },
            );
        }
        let mut edges = BTreeMap::new();
        let mut rng = 0x5EED_1000_u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        // Regular d=10 chorded ring + random shortcuts (symmetric neighbor set, asymmetric delays).
        for i in 0..n {
            let u = nodes[i];
            for step in [1usize, 3, 17, 73, 211] {
                let v = nodes[(i + step) % n];
                let d_uv = 2.0 + (next_u64() % 40) as f64;
                let d_vu = 2.0 + (next_u64() % 40) as f64;
                let rtt = d_uv + d_vu;
                edges.insert(
                    EdgeKey::new(u, v),
                    EdgeFlexMeta {
                        owner: u,
                        quantized_delay_ms: d_uv,
                        rtt_ms: rtt,
                        affinity_bits: 0,
                        srlg_ids: Vec::new(),
                        loss_ratio: 0.0,
                        effective_mtu: 1420,
                    },
                );
                edges.insert(
                    EdgeKey::new(v, u),
                    EdgeFlexMeta {
                        owner: v,
                        quantized_delay_ms: d_vu,
                        rtt_ms: rtt,
                        affinity_bits: 0,
                        srlg_ids: Vec::new(),
                        loss_ratio: 0.0,
                        effective_mtu: 1420,
                    },
                );
            }
        }
        let input = FlexGraphInput {
            nodes,
            edges,
            adverts,
        };
        let me = NodeId::new(1).unwrap();
        let t0 = std::time::Instant::now();
        let tbl = compute_flex_algo_table_for_node_with_mode(&fad, &input, Some(me), true)
            .expect("n1000 table");
        let repairs = crate::tilfa::compute_tilfa_repairs_for_plr(&tbl, me);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let heap_b = tbl.heap_bytes_estimate();
        eprintln!(
            "BENCH spt_dag_n1000_d10: {:.2} ms, repairs={}, FlexAlgoTable heap={} B ({:.2} MiB)",
            elapsed_ms,
            repairs.len(),
            heap_b,
            heap_b as f64 / (1024.0 * 1024.0)
        );
        assert!(tbl.used_spt_dag);
        assert!(!tbl.used_rtt_fallback);
        assert_eq!(tbl.participants.len(), 1000);
        assert!(repairs.len() >= 900);
        assert!(
            heap_b <= 4 * 1024 * 1024,
            "FlexAlgoTable heap {} B exceeds 4 MiB budget",
            heap_b
        );
        #[cfg(not(debug_assertions))]
        assert!(
            elapsed_ms <= 50.0,
            "N=1000 d=10 Flex change took {elapsed_ms:.2} ms > 50 ms budget"
        );
    }

    /// W5 #7: 10,000-seed bit-identical check (`f64::to_bits`) for `RefCell<RowLru>` + explicit
    /// cap-256 LRU eviction coverage (`N = 300`, pinned `me` + neighbors never evicted).
    #[test]
    fn spt_dag_rows_refcell_lru_bit_identical() {
        let fad = FlexAlgoDef {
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
        let me = NodeId::new(1).unwrap();
        for seed in 1u64..=10_000u64 {
            let n_nodes = 5 + (seed % 7) as usize;
            let (input, _) =
                crate::verifier::build_random_asymmetric_flex_input(seed, n_nodes, &fad);
            let apsp = compute_flex_algo_table_for_node_with_mode(&fad, &input, Some(me), false)
                .expect("apsp");
            let spt = compute_flex_algo_table_for_node_with_mode(&fad, &input, Some(me), true)
                .expect("spt");
            let n = apsp.participants.len();
            for u in 0..n {
                for v in 0..n {
                    assert_eq!(
                        spt.dist_idx(u, v).to_bits(),
                        apsp.dist_idx(u, v).to_bits(),
                        "seed {seed} ({u},{v}) bit mismatch"
                    );
                }
            }
        }

        // Explicit cap-256 LRU eviction check on N = 300 chorded ring.
        let n = 300usize;
        let digest = fad.digest();
        let nodes: Vec<NodeId> = (1..=n).map(|i| NodeId::new(i as u16).unwrap()).collect();
        let mut adverts = BTreeMap::new();
        for &nid in &nodes {
            adverts.insert(
                nid,
                FlexAlgoAdvert {
                    origin: nid,
                    algo: 128,
                    participating: true,
                    priority: 128,
                    fad_digest: digest,
                },
            );
        }
        let mut edges = BTreeMap::new();
        let mut rng = 0x5EED_0300_u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for i in 0..n {
            let u = nodes[i];
            for step in [1usize, 7, 31] {
                let v = nodes[(i + step) % n];
                let d1 = 2.0 + (next_u64() % 30) as f64;
                let d2 = 2.0 + (next_u64() % 30) as f64;
                let rtt = d1 + d2;
                edges.insert(
                    EdgeKey::new(u, v),
                    EdgeFlexMeta {
                        owner: u,
                        quantized_delay_ms: d1,
                        rtt_ms: rtt,
                        affinity_bits: 0,
                        srlg_ids: Vec::new(),
                        loss_ratio: 0.0,
                        effective_mtu: 1420,
                    },
                );
                edges.insert(
                    EdgeKey::new(v, u),
                    EdgeFlexMeta {
                        owner: v,
                        quantized_delay_ms: d2,
                        rtt_ms: rtt,
                        affinity_bits: 0,
                        srlg_ids: Vec::new(),
                        loss_ratio: 0.0,
                        effective_mtu: 1420,
                    },
                );
            }
        }
        let input = FlexGraphInput {
            nodes,
            edges,
            adverts,
        };
        let apsp =
            compute_flex_algo_table_for_node_with_mode(&fad, &input, Some(me), false).unwrap();
        let spt = compute_flex_algo_table_for_node_with_mode(&fad, &input, Some(me), true).unwrap();
        for u in 0..n {
            for v in (0..n).step_by(17) {
                assert_eq!(
                    spt.dist_idx(u, v).to_bits(),
                    apsp.dist_idx(u, v).to_bits(),
                    "N=300 LRU eviction mismatch at ({u},{v})"
                );
            }
            let cache = spt.on_demand_rows.borrow();
            assert!(
                cache.rows.len() <= RowLru::DEFAULT_CAP,
                "RowLru exceeded cap 256: {}",
                cache.rows.len()
            );
            for &p in &cache.pinned {
                assert!(cache.rows.contains_key(&p), "pinned row {p} was evicted");
            }
        }
    }

    /// W5 #7 release-CI latency gate: adversarial N=1000 ring and 32x32 (N=1024) grid worst-case
    /// per-failure TI-LFA repair computation stays <= 50 ms in release builds.
    #[test]
    fn spt_dag_adversarial_ring_grid_repair_latency() {
        let fad = FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: veer_common::FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: Some(1400),
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        };
        let digest = fad.digest();
        let mk_input = |n: usize, pairs: Vec<(usize, usize)>| -> FlexGraphInput {
            let nodes: Vec<NodeId> = (1..=n).map(|i| NodeId::new(i as u16).unwrap()).collect();
            let mut adverts = BTreeMap::new();
            for &nid in &nodes {
                adverts.insert(
                    nid,
                    FlexAlgoAdvert {
                        origin: nid,
                        algo: 128,
                        participating: true,
                        priority: 128,
                        fad_digest: digest,
                    },
                );
            }
            let mut edges = BTreeMap::new();
            let mut rng = 0xAD7E_5A21_u64 ^ (n as u64);
            let mut next_u64 = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            for (a, b) in pairs {
                let u = nodes[a];
                let v = nodes[b];
                let d1 = 2.0 + (next_u64() % 25) as f64;
                let d2 = 2.0 + (next_u64() % 25) as f64;
                let rtt = d1 + d2;
                edges.insert(
                    EdgeKey::new(u, v),
                    EdgeFlexMeta {
                        owner: u,
                        quantized_delay_ms: d1,
                        rtt_ms: rtt,
                        affinity_bits: 0,
                        srlg_ids: Vec::new(),
                        loss_ratio: 0.0,
                        effective_mtu: 1420,
                    },
                );
                edges.insert(
                    EdgeKey::new(v, u),
                    EdgeFlexMeta {
                        owner: v,
                        quantized_delay_ms: d2,
                        rtt_ms: rtt,
                        affinity_bits: 0,
                        srlg_ids: Vec::new(),
                        loss_ratio: 0.0,
                        effective_mtu: 1420,
                    },
                );
            }
            FlexGraphInput {
                nodes,
                edges,
                adverts,
            }
        };

        // 1) Adversarial N = 1000 ring (diameter 500, worst-case P/Q space walks).
        let ring_pairs: Vec<(usize, usize)> = (0..1000).map(|i| (i, (i + 1) % 1000)).collect();
        let ring_in = mk_input(1000, ring_pairs);
        let me = NodeId::new(1).unwrap();
        let ring_tbl = compute_flex_algo_table_for_node_with_mode(&fad, &ring_in, Some(me), true)
            .expect("ring table");
        let ring_groups = crate::tilfa::compute_tilfa_repairs_for_plr_per_failure(&ring_tbl, me);
        let ring_count: usize = ring_groups.iter().map(|(_, r, _)| r.len()).sum();
        let ring_max_fail_ms = ring_groups
            .iter()
            .map(|(_, _, ms)| *ms)
            .fold(0.0f64, f64::max);
        assert_eq!(ring_count, 999);

        // 2) Adversarial 32x32 grid (N = 1024, high ECMP + multi-hop P/Q intersection).
        let mut grid_pairs = Vec::new();
        for r in 0..32usize {
            for c in 0..32usize {
                let id = r * 32 + c;
                if c + 1 < 32 {
                    grid_pairs.push((id, id + 1));
                }
                if r + 1 < 32 {
                    grid_pairs.push((id, id + 32));
                }
            }
        }
        let grid_in = mk_input(1024, grid_pairs);
        // Center node (16, 16) has degree 4 -> 4 independent link/node failures.
        let center = NodeId::new((16 * 32 + 16 + 1) as u16).unwrap();
        let grid_tbl =
            compute_flex_algo_table_for_node_with_mode(&fad, &grid_in, Some(center), true)
                .expect("grid table");
        let grid_groups =
            crate::tilfa::compute_tilfa_repairs_for_plr_per_failure(&grid_tbl, center);
        let grid_count: usize = grid_groups.iter().map(|(_, r, _)| r.len()).sum();
        let grid_max_fail_ms = grid_groups
            .iter()
            .map(|(_, _, ms)| *ms)
            .fold(0.0f64, f64::max);
        assert_eq!(grid_count, 1023);

        eprintln!(
            "BENCH spt_dag_adversarial_ring_grid: ring max_single_fail={ring_max_fail_ms:.2} ms (heap={} B), grid max_single_fail={grid_max_fail_ms:.2} ms (heap={} B)",
            ring_tbl.heap_bytes_estimate(),
            grid_tbl.heap_bytes_estimate(),
        );
        #[cfg(not(debug_assertions))]
        {
            assert!(
                ring_max_fail_ms <= 50.0,
                "N=1000 ring worst single-failure repair took {ring_max_fail_ms:.2} ms > 50 ms budget"
            );
            assert!(
                grid_max_fail_ms <= 50.0,
                "32x32 grid worst single-failure repair took {grid_max_fail_ms:.2} ms > 50 ms budget"
            );
        }
    }
}
