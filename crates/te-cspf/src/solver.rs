use crate::graph::{GraphEdge, TopologyGraph};
use std::collections::{BTreeMap, BTreeSet};
use te_common::{AbstractPath, EdgeKey, NodeId};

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

/// Color 10 with soft degradation & emergency negative-cycle bypass (Mythos C1):
/// 1) Strict loss cap (`max_loss_ratio`);
/// 2) Relaxed loss cap (1.0) if unreachable;
/// 3) Emergency hop-count routing (`unit_cost=true`) if a negative cycle artifact freezes normal weights.
pub fn solve_color10_with_fallback(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    emergency: bool,
) -> Option<(AbstractPath, bool)> {
    let empty_n = BTreeSet::new();
    let empty_e = BTreeSet::new();
    if !graph.negative_cycle {
        if let Some(p) = bellman_ford_cost(graph, src, dst, max_hops, max_loss_ratio, &empty_n, &empty_e, false) {
            return Some((p, false));
        }
        if let Some(p) = bellman_ford_cost(graph, src, dst, max_hops, 1.0, &empty_n, &empty_e, false) {
            return Some((p, true));
        }
    }
    if emergency {
        if let Some(p) = bellman_ford_cost(graph, src, dst, max_hops, 1.0, &empty_n, &empty_e, true) {
            return Some((p, true));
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
    let active: Vec<(EdgeKey, &GraphEdge)> = graph
        .edges
        .iter()
        .filter(|(&k, e)| {
            !e.link_down
                && e.loss_ratio <= max_loss_ratio
                && !excluded_edges.contains(&k)
                && !excluded_nodes.contains(&k.src)
                && !excluded_nodes.contains(&k.dst)
        })
        .map(|(&k, e)| (k, e))
        .collect();
    if active.is_empty() {
        return None;
    }

    let mut best_dist: BTreeMap<(usize, NodeId), f64> = BTreeMap::new();
    let mut parent: BTreeMap<(usize, NodeId), NodeId> = BTreeMap::new();
    best_dist.insert((0, src), 0.0);

    for k in 1..=max_hops {
        for &(ek, e) in &active {
            let Some(&prev_d) = best_dist.get(&(k - 1, ek.src)) else {
                continue;
            };
            let w = if unit_cost { 1.0 } else { e.color10_cost() };
            let cand = prev_d + w;
            let entry = best_dist.entry((k, ek.dst)).or_insert(f64::INFINITY);
            if cand < *entry - 1e-9 {
                *entry = cand;
                parent.insert((k, ek.dst), ek.src);
            }
        }
    }

    let mut best_k = None;
    let mut best_cost = f64::INFINITY;
    for k in 1..=max_hops {
        if let Some(&c) = best_dist.get(&(k, dst)) {
            if c < best_cost {
                best_cost = c;
                best_k = Some(k);
            }
        }
    }
    let mut cur_k = best_k?;
    let mut hops = vec![dst];
    let mut cur = dst;
    while cur_k > 0 {
        let prev = *parent.get(&(cur_k, cur))?;
        if hops.contains(&prev) {
            return None;
        }
        hops.push(prev);
        cur = prev;
        cur_k -= 1;
    }
    hops.reverse();
    graph.summarize_path(&hops)
}

/// Color 20: Exact two-phase Widest-Path (fixes Mythos M2 optimal-substructure bug):
/// 1) Find maximum achievable bottleneck bandwidth `W` using pruned edges (soft fallback if unreachable);
/// 2) Run hop-bounded Bellman-Ford keeping only edges with bandwidth >= `W` to pick min latency.
pub fn solve_color20_widest_path(
    graph: &TopologyGraph,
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
        if let Some(p) = two_phase_widest(graph, src, dst, max_hops, min_cap, max_loss_ratio, use_residual_bw) {
            return Some(WidestResult { path: p, degraded: false });
        }
    }
    if let Some(p) = two_phase_widest(graph, src, dst, max_hops, 0.0, max_loss_ratio, use_residual_bw) {
        return Some(WidestResult {
            path: p,
            degraded: min_capacity_mbps.is_some(),
        });
    }
    let p = two_phase_widest(graph, src, dst, max_hops, 0.0, 1.0, use_residual_bw)?;
    Some(WidestResult { path: p, degraded: true })
}

fn two_phase_widest(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_cap: f64,
    max_loss: f64,
    use_residual: bool,
) -> Option<AbstractPath> {
    // Phase 1: exact widest bottleneck bandwidth W via hop-bounded DP (width only).
    let bw_of = |e: &GraphEdge| {
        if use_residual { e.residual_mbps } else { e.capacity_mbps }
    };
    let mut best_w: BTreeMap<(usize, NodeId), f64> = BTreeMap::new();
    best_w.insert((0, src), f64::INFINITY);
    for k in 1..=max_hops {
        for (&ek, e) in &graph.edges {
            if e.link_down || e.capacity_mbps < min_cap || e.loss_ratio > max_loss {
                continue;
            }
            let Some(&pw) = best_w.get(&(k - 1, ek.src)) else { continue };
            let w = pw.min(bw_of(e));
            let entry = best_w.entry((k, ek.dst)).or_insert(-1.0);
            if w > *entry {
                *entry = w;
            }
        }
    }
    let max_width = (1..=max_hops)
        .filter_map(|k| best_w.get(&(k, dst)).copied())
        .fold(-1.0f64, f64::max);
    if max_width < 0.0 {
        return None;
    }

    // Phase 2: min-cost shortest path restricted to edges with bandwidth >= max_width.
    let mut excl = BTreeSet::new();
    for (&ek, e) in &graph.edges {
        if e.capacity_mbps < min_cap || bw_of(e) < max_width - 1e-6 || e.loss_ratio > max_loss {
            excl.insert(ek);
        }
    }
    bellman_ford_cost(graph, src, dst, max_hops, max_loss, &BTreeSet::new(), &excl, graph.negative_cycle)
}

/// Color 30: True minimum-total-cost pair via **Bhandari / Suurballe augmenting path**
/// with **node splitting** for node-disjointness (fixes Mythos Stage 2 M1!).
///
/// Guarantees finding a minimum-total-cost pair of node-disjoint paths even on trap graphs
/// (e.g., 1->2->3->4 shortest single path, where greedy fails and Bhandari finds 1->2->4 + 1->3->4).
/// If no node-disjoint pair exists, falls back to undirected edge-disjoint pair, and if still
/// none exists, returns `backup: None` so the primary remains usable (fixes Mythos C1).
pub fn solve_color30_disjoint_pair(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
) -> Option<DisjointPaths> {
    if src == dst || max_hops == 0 {
        return None;
    }

    // 1) Try exact node-disjoint pair via Bhandari (node-splitting + negative residual arcs).
    if let Some((p1, p2)) = bhandari_disjoint(graph, src, dst, max_hops, max_loss_ratio, true) {
        return Some(DisjointPaths {
            primary: p1,
            backup: Some(p2),
            node_disjoint: true,
            edge_disjoint: true,
        });
    }
    // 2) Try undirected edge-disjoint pair via Bhandari (no node splitting, removes reverse link!).
    if let Some((p1, p2)) = bhandari_disjoint(graph, src, dst, max_hops, max_loss_ratio, false) {
        return Some(DisjointPaths {
            primary: p1,
            backup: Some(p2),
            node_disjoint: false,
            edge_disjoint: true,
        });
    }
    // 3) Relax loss cap and retry node-disjoint, then edge-disjoint.
    if max_loss_ratio < 1.0 {
        if let Some((p1, p2)) = bhandari_disjoint(graph, src, dst, max_hops, 1.0, true) {
            return Some(DisjointPaths {
                primary: p1,
                backup: Some(p2),
                node_disjoint: true,
                edge_disjoint: true,
            });
        }
        if let Some((p1, p2)) = bhandari_disjoint(graph, src, dst, max_hops, 1.0, false) {
            return Some(DisjointPaths {
                primary: p1,
                backup: Some(p2),
                node_disjoint: false,
                edge_disjoint: true,
            });
        }
    }
    // 4) Single-path fallback: NEVER return None and freeze on a dead primary (Mythos C1)!
    let (primary, _) = solve_color10_with_fallback(graph, src, dst, max_hops, max_loss_ratio, true)?;
    Some(DisjointPaths {
        primary,
        backup: None,
        node_disjoint: false,
        edge_disjoint: false,
    })
}

/// Bhandari's algorithm on a compact split-vertex network (vertex id `usize`):
/// - For node-disjoint mode: each intermediate node `v` is split into `(v_in, v_out)` with
///   a zero-cost directed edge `v_in -> v_out`.
/// - Find shortest path `P1` via Bellman-Ford; build residual graph reversing every arc `(a,b)`
///   on `P1` into `(b,a)` with cost `-w(a,b)` and removing `(a,b)`.
/// - Find shortest path `P2` via Bellman-Ford in residual graph (handles negative arcs cleanly!).
/// - Take symmetric difference of arc sets (canceling oppositely traversed arcs) and trace 2 paths.
fn bhandari_disjoint(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
    node_disjoint: bool,
) -> Option<(AbstractPath, AbstractPath)> {
    let nodes = graph.nodes();
    if !nodes.contains(&src) || !nodes.contains(&dst) {
        return None;
    }
    // Build vertex mapping
    let mut node_to_in = BTreeMap::new();
    let mut node_to_out = BTreeMap::new();
    let mut vert_to_node = Vec::new();
    let mut arcs: Vec<(usize, usize, f64)> = Vec::new();

    for &n in &nodes {
        let vin = vert_to_node.len();
        vert_to_node.push(n);
        node_to_in.insert(n, vin);
        if node_disjoint && n != src && n != dst {
            let vout = vert_to_node.len();
            vert_to_node.push(n);
            node_to_out.insert(n, vout);
            arcs.push((vin, vout, 0.0));
        } else {
            node_to_out.insert(n, vin);
        }
    }
    let s_v = node_to_out[&src];
    let t_v = node_to_in[&dst];
    let n_verts = vert_to_node.len();

    for (&ek, e) in &graph.edges {
        if e.link_down || e.loss_ratio > max_loss_ratio {
            continue;
        }
        let u_out = node_to_out[&ek.src];
        let v_in = node_to_in[&ek.dst];
        let cost = if graph.negative_cycle { 1.0 } else { e.color10_cost() };
        arcs.push((u_out, v_in, cost));
    }

    // 1st shortest path P1 in split graph
    let p1_arcs = sp_bellman_ford_verts(n_verts, s_v, t_v, &arcs)?;

    // Build residual graph: reverse arcs of P1 with negated cost
    let p1_set: BTreeSet<(usize, usize)> = p1_arcs.iter().map(|&(u, v, _)| (u, v)).collect();
    let mut res_arcs: Vec<(usize, usize, f64)> = Vec::new();
    for &(u, v, w) in &arcs {
        if p1_set.contains(&(u, v)) {
            res_arcs.push((v, u, -w));
        } else {
            res_arcs.push((u, v, w));
        }
    }

    // 2nd shortest path P2 in residual graph
    let p2_arcs = sp_bellman_ford_verts(n_verts, s_v, t_v, &res_arcs)?;

    // Symmetric difference: cancel opposing pairs `(u,v)` and `(v,u)`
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

    // Trace 2 vertex-disjoint/edge-disjoint paths from s_v to t_v in split graph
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
    let mut na = to_nodes(&path_a_v);
    let mut nb = to_nodes(&path_b_v);
    if na.len() - 1 > max_hops || nb.len() - 1 > max_hops {
        return None;
    }

    // Enforce undirected physical-link disjointness in edge-disjoint mode
    if !node_disjoint {
        let undir = |p: &[NodeId]| -> BTreeSet<(NodeId, NodeId)> {
            p.windows(2)
                .map(|w| if w[0] < w[1] { (w[0], w[1]) } else { (w[1], w[0]) })
                .collect()
        };
        if !undir(&na).is_disjoint(&undir(&nb)) {
            return None;
        }
    }

    let pa = graph.summarize_path(&na)?;
    let pb = graph.summarize_path(&nb)?;
    let _ = (&mut na, &mut nb);
    // Order cheaper path as primary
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
    arcs: &[(usize, usize, f64)],
) -> Option<Vec<(usize, usize, f64)>> {
    let mut dist = vec![f64::INFINITY; n];
    let mut parent: Vec<Option<(usize, f64)>> = vec![None; n];
    dist[src] = 0.0;
    for _ in 0..n.saturating_sub(1) {
        let mut changed = false;
        for &(u, v, w) in arcs {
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
        // Exact Stage 2 trap graph where greedy picked [1,2,3,4] + [1,3,2,4]!
        // True Bhandari/Suurballe MUST return [1,2,4] (109 ms) + [1,3,4] (99 ms) = 208 ms!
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
        g.insert_edge(n2, n4, mk(82.0, 480.0, 0.0)); // +30ms injected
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
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mut g = TopologyGraph::new();
        g.insert_edge(n1, n3, mk(90.0, 200.0, 0.0));
        g.insert_edge(n3, n4, mk(5.0, 480.0, 0.0));
        // Only one path exists (2->4 down) -> must NOT return None (fixes Mythos C1)!
        let _ = n2;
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
        // Path A: 1->2 (500M, 100ms) -> 2->3 (500M, 10ms) -> 3->4 (200M, 1ms) => width=200M, cost=111
        // Path B: 1->3 (300M, 10ms) -> 3->4 (200M, 1ms) => width=200M, cost=11 (MUST win!)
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
        g.insert_edge(n1, n2, mk(10.0, 100.0, 0.05)); // 5% loss > 2% cap
        assert!(solve_color10_bellman_ford(&g, n1, n2, 5, 0.02, &BTreeSet::new(), &BTreeSet::new()).is_none());
        let (p, degraded) = solve_color10_with_fallback(&g, n1, n2, 5, 0.02, true).unwrap();
        assert_eq!(p.hops, vec![n1, n2]);
        assert!(degraded);

        g.negative_cycle = true;
        let (p2, deg2) = solve_color10_with_fallback(&g, n1, n2, 5, 0.02, true).unwrap();
        assert_eq!(p2.hops, vec![n1, n2]);
        assert!(deg2);
    }
}
