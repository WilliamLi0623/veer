use crate::graph::{GraphEdge, TopologyGraph};
use std::collections::{BTreeMap, BTreeSet};
use te_common::{AbstractPath, EdgeKey, NodeId};

#[derive(Debug, Clone)]
pub struct DisjointPaths {
    pub primary: AbstractPath,
    pub backup: AbstractPath,
    pub node_disjoint: bool,
}

/// Color 10: hop-bounded Bellman-Ford shortest path on asymmetric directed edge costs.
/// Does NOT clamp negative edge weights (preserves gauge cancellation invariance).
/// Returns `None` if unreachable or negative cycle detected.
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
    let active_edges: Vec<(EdgeKey, &GraphEdge)> = graph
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

    if active_edges.is_empty() {
        return None;
    }

    // Dynamic programming by exact hop count k = 1..=max_hops (inherently immune to cycles!).
    let mut best_dist: BTreeMap<(usize, NodeId), f64> = BTreeMap::new();
    let mut parent: BTreeMap<(usize, NodeId), NodeId> = BTreeMap::new();
    best_dist.insert((0, src), 0.0);

    for k in 1..=max_hops {
        for &(ek, e) in &active_edges {
            let Some(&prev_d) = best_dist.get(&(k - 1, ek.src)) else {
                continue;
            };
            let cand = prev_d + e.color10_cost();
            let entry = best_dist.entry((k, ek.dst)).or_insert(f64::INFINITY);
            if cand < *entry - 1e-9 {
                *entry = cand;
                parent.insert((k, ek.dst), ek.src);
            }
        }
    }

    // Pick shortest total cost across all hop counts 1..=max_hops.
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
            return None; // cycle guard
        }
        hops.push(prev);
        cur = prev;
        cur_k -= 1;
    }
    hops.reverse();
    graph.summarize_path(&hops)
}

/// Color 20: Widest-path routing (maximize minimum bottleneck capacity/residual bandwidth,
/// breaking ties by minimum asymmetric latency). Prunes edges below `min_capacity_mbps`,
/// falling back cleanly if no path satisfies the hard threshold.
pub fn solve_color20_widest_path(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_capacity_mbps: Option<f64>,
    use_residual_bw: bool,
) -> Option<AbstractPath> {
    if src == dst || max_hops == 0 {
        return None;
    }
    if let Some(min_cap) = min_capacity_mbps {
        if let Some(p) = widest_search(graph, src, dst, max_hops, min_cap, use_residual_bw) {
            return Some(p);
        }
    }
    // Soft fallback without capacity pruning
    widest_search(graph, src, dst, max_hops, 0.0, use_residual_bw)
}

fn widest_search(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    min_cap: f64,
    use_residual: bool,
) -> Option<AbstractPath> {
    let nodes = graph.nodes();
    if !nodes.contains(&src) || !nodes.contains(&dst) {
        return None;
    }
    // Modified Bellman-Ford over (width desc, cost asc) bounded by max_hops.
    let mut best: BTreeMap<(usize, NodeId), (f64, f64)> = BTreeMap::new(); // (width, cost)
    let mut parent: BTreeMap<(usize, NodeId), NodeId> = BTreeMap::new();
    best.insert((0, src), (f64::INFINITY, 0.0));

    for k in 1..=max_hops {
        for (&ek, e) in &graph.edges {
            if e.link_down || e.capacity_mbps < min_cap {
                continue;
            }
            let Some(&(pw, pc)) = best.get(&(k - 1, ek.src)) else {
                continue;
            };
            let edge_bw = if use_residual {
                e.residual_mbps
            } else {
                e.capacity_mbps
            };
            let w = pw.min(edge_bw);
            let c = pc + e.color10_cost();
            let replace = match best.get(&(k, ek.dst)) {
                None => true,
                Some(&(bw, bc)) => w > bw + 1e-6 || ((w - bw).abs() <= 1e-6 && c < bc - 1e-9),
            };
            if replace {
                best.insert((k, ek.dst), (w, c));
                parent.insert((k, ek.dst), ek.src);
            }
        }
    }

    let mut chosen: Option<(usize, f64, f64)> = None;
    for k in 1..=max_hops {
        if let Some(&(w, c)) = best.get(&(k, dst)) {
            let better = match chosen {
                None => true,
                Some((_, bw, bc)) => w > bw + 1e-6 || ((w - bw).abs() <= 1e-6 && c < bc - 1e-9),
            };
            if better {
                chosen = Some((k, w, c));
            }
        }
    }
    let (mut k, _, _) = chosen?;
    let mut hops = vec![dst];
    let mut cur = dst;
    while k > 0 {
        let prev = *parent.get(&(k, cur))?;
        if hops.contains(&prev) {
            return None;
        }
        hops.push(prev);
        cur = prev;
        k -= 1;
    }
    hops.reverse();
    graph.summarize_path(&hops)
}

/// Color 30: Disjoint primary/backup pair (attempts node-disjoint first, then falls back
/// to edge-disjoint). Suurballe-style residual cost adjustment is approximated cleanly via
/// shortest-path + excluded-intermediates/edges search on small (<=16 node) meshes; returns
/// exact node-disjointness when feasible.
pub fn solve_color30_disjoint_pair(
    graph: &TopologyGraph,
    src: NodeId,
    dst: NodeId,
    max_hops: usize,
    max_loss_ratio: f64,
) -> Option<DisjointPaths> {
    let empty_n = BTreeSet::new();
    let empty_e = BTreeSet::new();
    let primary = solve_color10_bellman_ford(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        &empty_n,
        &empty_e,
    )?;

    // Attempt strictly node-disjoint backup first.
    let mut excl_nodes = BTreeSet::new();
    for &mid in &primary.hops[1..primary.hops.len() - 1] {
        excl_nodes.insert(mid);
    }
    let mut excl_edges = BTreeSet::new();
    for w in primary.hops.windows(2) {
        excl_edges.insert(EdgeKey::new(w[0], w[1]));
    }

    if let Some(backup) = solve_color10_bellman_ford(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        &excl_nodes,
        &excl_edges,
    ) {
        return Some(DisjointPaths {
            primary,
            backup,
            node_disjoint: true,
        });
    }

    // Fallback to edge-disjoint backup.
    if let Some(backup) = solve_color10_bellman_ford(
        graph,
        src,
        dst,
        max_hops,
        max_loss_ratio,
        &empty_n,
        &excl_edges,
    ) {
        return Some(DisjointPaths {
            primary,
            backup,
            node_disjoint: false,
        });
    }

    // Soft fallback: relax loss constraint for backup if topology is degraded.
    let relaxed = 1.0;
    let backup = solve_color10_bellman_ford(
        graph,
        src,
        dst,
        max_hops,
        relaxed,
        &excl_nodes,
        &excl_edges,
    )
    .or_else(|| {
        solve_color10_bellman_ford(graph, src, dst, max_hops, relaxed, &empty_n, &excl_edges)
    })?;

    let is_node_disjoint = backup.hops[1..backup.hops.len() - 1]
        .iter()
        .all(|n| !excl_nodes.contains(n));
    Some(DisjointPaths {
        primary,
        backup,
        node_disjoint: is_node_disjoint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(delay_ms: f64, cap: f64, loss: f64) -> GraphEdge {
        GraphEdge {
            delay_ms,
            jitter_ms: 0.1,
            loss_ratio: loss,
            rtt_ms: delay_ms.abs() * 2.0,
            capacity_mbps: cap,
            residual_mbps: cap,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        }
    }

    fn four_node_graph() -> TopologyGraph {
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mut g = TopologyGraph::new();
        // Forward WAT->SJC->KIX = 31+52 = 83ms; WAT->TYO->KIX = 89+5 = 94ms
        g.insert_edge(n1, n2, mk(31.0, 300.0, 0.0));
        g.insert_edge(n2, n1, mk(31.0, 600.0, 0.0));
        g.insert_edge(n1, n3, mk(89.0, 200.0, 0.0));
        g.insert_edge(n3, n1, mk(89.0, 300.0, 0.0));
        g.insert_edge(n2, n4, mk(52.0, 480.0, 0.0));
        g.insert_edge(n4, n2, mk(55.0, 480.0, 0.0));
        g.insert_edge(n3, n4, mk(5.0, 480.0, 0.0));
        g.insert_edge(n4, n3, mk(3.0, 480.0, 0.0));
        g
    }

    #[test]
    fn color10_picks_asymmetric_shortest_and_flips_on_30ms() {
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mut g = four_node_graph();
        let p_fwd = solve_color10_bellman_ford(&g, n1, n4, 5, 0.02, &BTreeSet::new(), &BTreeSet::new()).unwrap();
        assert_eq!(p_fwd.hops, vec![n1, n2, n4]);

        // Inject +30ms ONLY on SJC->KIX (n2->n4): forward flips to TYO, return stays unchanged!
        g.insert_edge(n2, n4, mk(82.0, 480.0, 0.0));
        let p_fwd2 = solve_color10_bellman_ford(&g, n1, n4, 5, 0.02, &BTreeSet::new(), &BTreeSet::new()).unwrap();
        assert_eq!(p_fwd2.hops, vec![n1, n3, n4]);
        let p_rev = solve_color10_bellman_ford(&g, n4, n1, 5, 0.02, &BTreeSet::new(), &BTreeSet::new()).unwrap();
        assert_eq!(p_rev.hops, vec![n4, n2, n1]);
    }

    #[test]
    fn color10_handles_negative_edge_weights() {
        let (n1, n2, n3) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
        );
        let mut g = TopologyGraph::new();
        g.insert_edge(n1, n2, mk(-10.0, 100.0, 0.0));
        g.insert_edge(n2, n3, mk(25.0, 100.0, 0.0));
        g.insert_edge(n1, n3, mk(20.0, 100.0, 0.0));
        let p = solve_color10_bellman_ford(&g, n1, n3, 5, 0.02, &BTreeSet::new(), &BTreeSet::new()).unwrap();
        assert_eq!(p.hops, vec![n1, n2, n3]);
    }

    #[test]
    fn color20_prunes_low_capacity_and_color30_is_node_disjoint() {
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let g = four_node_graph();
        let w = solve_color20_widest_path(&g, n1, n4, 5, Some(250.0), false).unwrap();
        assert_eq!(w.hops, vec![n1, n2, n4]);

        let pair = solve_color30_disjoint_pair(&g, n1, n4, 5, 0.02).unwrap();
        assert!(pair.node_disjoint);
        assert_eq!(pair.primary.hops, vec![n1, n2, n4]);
        assert_eq!(pair.backup.hops, vec![n1, n3, n4]);
    }
}
