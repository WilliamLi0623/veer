use std::collections::{BTreeMap, BTreeSet, VecDeque};
use te_common::{EdgeKey, NodeId};

#[derive(Debug, Clone, Copy)]
pub struct DirectedObservation {
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    pub p95_offset_ns: i64,
    pub jitter_ms: f64,
    pub loss_short: f64,
    pub loss_long: f64,
    pub capacity_mbps: f64,
    pub residual_mbps: f64,
    pub effective_mtu: u16,
}

#[derive(Debug, Clone)]
pub struct SolvedEdge {
    pub delay_ms: f64,
    pub baseline_delay_ms: f64,
    pub p95_delay_ms: f64,
    pub raw_offset_ms: f64,
    pub rtt_ms: Option<f64>,
    pub jitter_ms: f64,
    pub loss_short: f64,
    pub loss_long: f64,
    pub capacity_mbps: f64,
    pub residual_mbps: f64,
    pub effective_mtu: u16,
}

#[derive(Debug, Clone)]
pub struct CycleReport {
    pub label: String,
    #[allow(dead_code)]
    pub nodes: Vec<NodeId>,
    pub forward_sum_ms: f64,
    pub reverse_sum_ms: Option<f64>,
    pub rtt_sum_ms: Option<f64>,
    pub closure_error_ms: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct GaugeSolution {
    pub anchor_node: NodeId,
    #[allow(dead_code)]
    pub node_potentials_ns: BTreeMap<NodeId, i128>,
    pub node_potentials_ms: BTreeMap<NodeId, f64>,
    pub edges: BTreeMap<EdgeKey, SolvedEdge>,
    pub cycles: Vec<CycleReport>,
    pub negative_cycle_detected: bool,
    pub negative_cycle_raw_detected: bool,
}

/// Solves Baseline-Anchored Gauge Fixing over the active directed graph.
///
/// Why baseline-anchored:
/// - Node potentials theta_v are estimated solely from rolling minimum baselines `m_min`,
///   using i128 BFS spanning-tree unwrapping followed by small-residual least squares.
/// - Live edge delays are then `d(u->v) = m_now(u->v) - (theta_v - theta_u)`.
/// - When one direction experiences +20 ms congestion or netem delay, theta_v stays fixed,
///   so only the affected directed edge increases by +20 ms (the reverse edge moves < 1 ms).
/// - Because theta_v is a pure vertex potential, same-source/same-dest path differences and
///   every directed cycle sum remain mathematically invariant.
pub fn solve_gauge(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    preferred_anchor: NodeId,
) -> Option<GaugeSolution> {
    if observations.is_empty() {
        return None;
    }

    let mut nodes_set = BTreeSet::new();
    for k in observations.keys() {
        nodes_set.insert(k.src);
        nodes_set.insert(k.dst);
    }
    let nodes: Vec<NodeId> = nodes_set.into_iter().collect();
    let anchor = if nodes.contains(&preferred_anchor) {
        preferred_anchor
    } else {
        nodes[0]
    };

    // Build undirected adjacency for BFS spanning-tree coarse offset unwrapping.
    // Along edge u->v, baseline symmetric assumption gives theta_v - theta_u ~ (m_uv - m_vu)/2.
    let mut tree_adj: BTreeMap<NodeId, Vec<(NodeId, i128)>> = BTreeMap::new();
    let mut pair_edges: BTreeSet<(NodeId, NodeId)> = BTreeSet::new();
    for (&k, &obs) in observations {
        let (a, b) = if k.src < k.dst {
            (k.src, k.dst)
        } else {
            (k.dst, k.src)
        };
        if !pair_edges.insert((a, b)) {
            continue;
        }
        let fwd = observations.get(&EdgeKey::new(a, b));
        let rev = observations.get(&EdgeKey::new(b, a));
        let diff_ab: i128 = match (fwd, rev) {
            (Some(f), Some(r)) => {
                (f.baseline_offset_ns as i128 - r.baseline_offset_ns as i128) / 2
            }
            (Some(f), None) => f.baseline_offset_ns as i128,
            (None, Some(r)) => -(r.baseline_offset_ns as i128),
            (None, None) => {
                let _ = obs;
                continue;
            }
        };
        tree_adj.entry(a).or_default().push((b, diff_ab));
        tree_adj.entry(b).or_default().push((a, -diff_ab));
    }

    // BFS spanning tree from anchor (handles disconnected components cleanly).
    let mut coarse: BTreeMap<NodeId, i128> = BTreeMap::new();
    for &start in std::iter::once(&anchor).chain(nodes.iter()) {
        if coarse.contains_key(&start) {
            continue;
        }
        coarse.insert(start, 0);
        let mut q = VecDeque::new();
        q.push_back(start);
        while let Some(u) = q.pop_front() {
            let tu = coarse[&u];
            if let Some(nbrs) = tree_adj.get(&u) {
                for &(v, d_uv) in nbrs {
                    if let std::collections::btree_map::Entry::Vacant(e) = coarse.entry(v) {
                        e.insert(tu + d_uv);
                        q.push_back(v);
                    }
                }
            }
        }
    }

    // Least-squares refinement on small unwrapped residuals using damped Jacobi/Gauss-Seidel.
    // Target: for every bidirectional pair (a,b), (delta_b - delta_a) ~ diff_ab - (coarse_b - coarse_a).
    let mut delta: BTreeMap<NodeId, f64> = nodes.iter().map(|&n| (n, 0.0)).collect();
    let mut constraints: Vec<(NodeId, NodeId, f64)> = Vec::new();
    for &(a, b) in &pair_edges {
        if let (Some(f), Some(r)) = (
            observations.get(&EdgeKey::new(a, b)),
            observations.get(&EdgeKey::new(b, a)),
        ) {
            let target: i128 = (f.baseline_offset_ns as i128 - r.baseline_offset_ns as i128) / 2;
            let residual = (target - (coarse[&b] - coarse[&a])) as f64;
            constraints.push((a, b, residual));
        }
    }
    if !constraints.is_empty() {
        for _ in 0..80 {
            let mut sum_acc: BTreeMap<NodeId, (f64, usize)> = BTreeMap::new();
            for &(a, b, res) in &constraints {
                let da = delta[&a];
                let db = delta[&b];
                // b should equal a + res; a should equal b - res
                let eb = sum_acc.entry(b).or_insert((0.0, 0));
                eb.0 += da + res;
                eb.1 += 1;
                let ea = sum_acc.entry(a).or_insert((0.0, 0));
                ea.0 += db - res;
                ea.1 += 1;
            }
            for &n in &nodes {
                if n == anchor {
                    delta.insert(n, 0.0);
                    continue;
                }
                if let Some(&(acc, cnt)) = sum_acc.get(&n) {
                    if cnt > 0 {
                        let next = acc / cnt as f64;
                        delta.insert(n, 0.5 * delta[&n] + 0.5 * next);
                    }
                }
            }
            let shift = delta[&anchor];
            for v in delta.values_mut() {
                *v -= shift;
            }
        }
    }

    let mut potentials_ns: BTreeMap<NodeId, i128> = BTreeMap::new();
    let mut potentials_ms: BTreeMap<NodeId, f64> = BTreeMap::new();
    for &n in &nodes {
        let p = coarse[&n] + delta[&n].round() as i128;
        potentials_ns.insert(n, p);
        potentials_ms.insert(n, p as f64 / 1_000_000.0);
    }

    let mut edges = BTreeMap::new();
    for (&k, &obs) in observations {
        let gauge_ns = potentials_ns[&k.dst] - potentials_ns[&k.src];
        let delay_ms = (obs.raw_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let baseline_delay_ms = (obs.baseline_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let p95_delay_ms = (obs.p95_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let rev_key = EdgeKey::new(k.dst, k.src);
        let rtt_ms = observations.get(&rev_key).map(|rev| {
            (obs.raw_offset_ns as i128 + rev.raw_offset_ns as i128) as f64 / 1_000_000.0
        });
        edges.insert(
            k,
            SolvedEdge {
                delay_ms,
                baseline_delay_ms,
                p95_delay_ms,
                raw_offset_ms: obs.raw_offset_ns as f64 / 1_000_000.0,
                rtt_ms,
                jitter_ms: obs.jitter_ms,
                loss_short: obs.loss_short,
                loss_long: obs.loss_long,
                capacity_mbps: obs.capacity_mbps,
                residual_mbps: obs.residual_mbps,
                effective_mtu: obs.effective_mtu,
            },
        );
    }

    // Enumerate unique simple directed cycles of length >= 3 (canonicalized by min NodeId).
    let cycles = evaluate_cycles(&nodes, observations);
    let mut neg_detected = false;
    let mut neg_raw_detected = false;
    for c in &cycles {
        if c.forward_sum_ms < -1.0 {
            neg_detected = true;
        }
        if c.forward_sum_ms < 0.0 {
            neg_raw_detected = true;
        }
    }

    Some(GaugeSolution {
        anchor_node: anchor,
        node_potentials_ns: potentials_ns,
        node_potentials_ms: potentials_ms,
        edges,
        cycles,
        negative_cycle_detected: neg_detected,
        negative_cycle_raw_detected: neg_raw_detected,
    })
}

fn evaluate_cycles(
    nodes: &[NodeId],
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
) -> Vec<CycleReport> {
    let mut adj: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for k in observations.keys() {
        adj.entry(k.src).or_default().push(k.dst);
    }
    let mut found: Vec<Vec<NodeId>> = Vec::new();
    let max_cycles = 32;

    for &start in nodes {
        let mut path = vec![start];
        let mut visited = BTreeSet::new();
        visited.insert(start);
        dfs_cycles(start, start, &adj, &mut path, &mut visited, &mut found, max_cycles);
    }

    let mut reports = Vec::new();
    for cyc in found {
        let mut fwd_ns: i128 = 0;
        let mut rev_ns: i128 = 0;
        let mut has_rev = true;
        let n = cyc.len();
        for i in 0..n {
            let u = cyc[i];
            let v = cyc[(i + 1) % n];
            fwd_ns += observations[&EdgeKey::new(u, v)].raw_offset_ns as i128;
            if let Some(r) = observations.get(&EdgeKey::new(v, u)) {
                rev_ns += r.raw_offset_ns as i128;
            } else {
                has_rev = false;
            }
        }
        let fwd_ms = fwd_ns as f64 / 1_000_000.0;
        let (reverse_sum_ms, rtt_sum_ms, closure_error_ms) = if has_rev {
            let rev_ms = rev_ns as f64 / 1_000_000.0;
            let mut rtt_ns: i128 = 0;
            for i in 0..n {
                let u = cyc[i];
                let v = cyc[(i + 1) % n];
                rtt_ns += observations[&EdgeKey::new(u, v)].raw_offset_ns as i128
                    + observations[&EdgeKey::new(v, u)].raw_offset_ns as i128;
            }
            let rtt_ms = rtt_ns as f64 / 1_000_000.0;
            (Some(rev_ms), Some(rtt_ms), Some(((fwd_ns + rev_ns) - rtt_ns).abs() as f64 / 1_000_000.0))
        } else {
            (None, None, None)
        };
        let label = cyc
            .iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join("-");
        reports.push(CycleReport {
            label,
            nodes: cyc,
            forward_sum_ms: fwd_ms,
            reverse_sum_ms,
            rtt_sum_ms,
            closure_error_ms,
        });
    }
    reports
}

fn dfs_cycles(
    start: NodeId,
    cur: NodeId,
    adj: &BTreeMap<NodeId, Vec<NodeId>>,
    path: &mut Vec<NodeId>,
    visited: &mut BTreeSet<NodeId>,
    out: &mut Vec<Vec<NodeId>>,
    max_cycles: usize,
) {
    if out.len() >= max_cycles || path.len() > 6 {
        return;
    }
    let Some(nbrs) = adj.get(&cur) else {
        return;
    };
    for &nxt in nbrs {
        if nxt == start && path.len() >= 3 {
            out.push(path.clone());
            continue;
        }
        // Canonical order: only visit nodes strictly greater than start.
        if nxt > start && !visited.contains(&nxt) {
            visited.insert(nxt);
            path.push(nxt);
            dfs_cycles(start, nxt, adj, path, visited, out, max_cycles);
            path.pop();
            visited.remove(&nxt);
        }
    }
}

/// Detects a sudden clock offset step on a single node `v`:
/// all incoming edges jump by +delta and all outgoing edges jump by -delta (|delta| > 5 ms).
pub fn detect_clock_step_nodes(
    tick_deltas_ns: &BTreeMap<EdgeKey, i64>,
) -> Vec<NodeId> {
    let mut incoming: BTreeMap<NodeId, Vec<i64>> = BTreeMap::new();
    let mut outgoing: BTreeMap<NodeId, Vec<i64>> = BTreeMap::new();
    let mut nodes = BTreeSet::new();
    for (&k, &d) in tick_deltas_ns {
        incoming.entry(k.dst).or_default().push(d);
        outgoing.entry(k.src).or_default().push(d);
        nodes.insert(k.src);
        nodes.insert(k.dst);
    }

    let threshold: i64 = 5_000_000; // 5 ms
    let spread_max: i64 = 2_000_000; // 2 ms
    let mut flagged = Vec::new();
    for n in nodes {
        let Some(ins) = incoming.get(&n) else { continue };
        let Some(outs) = outgoing.get(&n) else { continue };
        if ins.len() < 2 || outs.len() < 2 {
            continue;
        }
        let med_in = median(ins);
        let med_out = median(outs);
        if med_in.abs() < threshold || med_out.abs() < threshold {
            continue;
        }
        // Incoming +delta and outgoing -delta must cancel within tolerance.
        if (med_in + med_out).abs() > spread_max {
            continue;
        }
        if ins.iter().all(|&x| (x - med_in).abs() <= spread_max)
            && outs.iter().all(|&x| (x - med_out).abs() <= spread_max)
        {
            flagged.push(n);
        }
    }
    flagged
}

fn median(vals: &[i64]) -> i64 {
    let mut v = vals.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_obs(raw_ms: f64, base_ms: f64) -> DirectedObservation {
        DirectedObservation {
            raw_offset_ns: (raw_ms * 1_000_000.0).round() as i64,
            baseline_offset_ns: (base_ms * 1_000_000.0).round() as i64,
            p95_offset_ns: (raw_ms * 1_000_000.0).round() as i64,
            jitter_ms: 0.1,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 990.0,
            effective_mtu: 8976,
        }
    }

    #[test]
    fn asymmetric_20ms_injection_only_moves_target_edge() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        // Huge realistic clock offsets (e.g. TYO 15s behind SJC, KIX +120s)
        let theta = [(n1, 0.0), (n2, 120_000.0), (n3, 105_000.0)];
        let get_t = |n| theta.iter().find(|x| x.0 == n).unwrap().1;
        let true_d = [
            (n1, n2, 31.0),
            (n2, n1, 31.0),
            (n2, n3, 50.0),
            (n3, n2, 50.0),
            (n1, n3, 89.0),
            (n3, n1, 89.0),
        ];

        let mut obs = BTreeMap::new();
        for (u, v, d) in true_d {
            let m_base = d + get_t(v) - get_t(u);
            let m_now = if u == n2 && v == n3 { m_base + 20.0 } else { m_base };
            obs.insert(EdgeKey::new(u, v), mk_obs(m_now, m_base));
        }

        let sol = solve_gauge(&obs, n1).unwrap();
        let d_23 = sol.edges[&EdgeKey::new(n2, n3)].delay_ms;
        let d_32 = sol.edges[&EdgeKey::new(n3, n2)].delay_ms;
        let d_12 = sol.edges[&EdgeKey::new(n1, n2)].delay_ms;
        let d_13 = sol.edges[&EdgeKey::new(n1, n3)].delay_ms;

        assert!((d_23 - 70.0).abs() < 0.01, "d_23={d_23}");
        assert!((d_32 - 50.0).abs() < 0.01, "d_32={d_32}");
        assert!((d_12 - 31.0).abs() < 0.01, "d_12={d_12}");
        assert!((d_13 - 89.0).abs() < 0.01, "d_13={d_13}");
        assert!(!sol.negative_cycle_detected);
        for c in &sol.cycles {
            assert!(c.closure_error_ms.unwrap() < 0.001);
        }
    }

    #[test]
    fn negative_cycle_detected() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let mut obs = BTreeMap::new();
        for (u, v, m) in [
            (n1, n2, -5.0),
            (n2, n3, -5.0),
            (n3, n1, -5.0),
            (n2, n1, 10.0),
            (n3, n2, 10.0),
            (n1, n3, 10.0),
        ] {
            obs.insert(EdgeKey::new(u, v), mk_obs(m, m));
        }
        let sol = solve_gauge(&obs, n1).unwrap();
        assert!(sol.negative_cycle_detected);
    }

    #[test]
    fn clock_step_signature_detected() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let mut deltas = BTreeMap::new();
        deltas.insert(EdgeKey::new(n1, n2), 500_000_000);
        deltas.insert(EdgeKey::new(n3, n2), 499_800_000);
        deltas.insert(EdgeKey::new(n2, n1), -500_100_000);
        deltas.insert(EdgeKey::new(n2, n3), -499_900_000);
        let flagged = detect_clock_step_nodes(&deltas);
        assert_eq!(flagged, vec![n2]);
    }
}
