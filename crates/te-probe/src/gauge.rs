// SPDX-License-Identifier: MIT OR Apache-2.0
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
    pub mtu_verified: bool,
    pub link_down: bool,
}

#[derive(Debug, Clone)]
pub struct SolvedEdge {
    pub delay_ms: f64,
    pub baseline_delay_ms: f64,
    pub p95_delay_ms: f64,
    pub raw_offset_ms: f64,
    pub rtt_ms: Option<f64>,
    pub indep_rtt_ms: Option<f64>,
    pub jitter_ms: f64,
    pub loss_short: f64,
    pub loss_long: f64,
    pub capacity_mbps: f64,
    pub residual_mbps: f64,
    pub effective_mtu: u16,
    pub mtu_verified: bool,
    pub link_down: bool,
}

#[derive(Debug, Clone)]
pub struct CycleReport {
    pub label: String,
    pub forward_sum_ms: f64,
    pub reverse_sum_ms: Option<f64>,
    pub indep_rtt_sum_ms: Option<f64>,
    pub closure_error_ms: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct GaugeSolution {
    pub anchor_node: NodeId,
    pub node_potentials_ms: BTreeMap<NodeId, f64>,
    pub edges: BTreeMap<EdgeKey, SolvedEdge>,
    pub cycles: Vec<CycleReport>,
    pub negative_cycle_detected: bool,
    pub negative_cycle_raw_detected: bool,
}

/// P2-2: Warm-start state retaining last tick's potentials so ppm-level clock drift
/// converges in 1–3 iterations instead of up to 400 cold-start iterations.
#[derive(Debug, Default, Clone)]
pub struct GaugeWarmState {
    pub nodes: Vec<NodeId>,
    pub potentials_ns: Vec<f64>,
    pub last_iterations: usize,
}

/// Cold-start compatibility wrapper.
pub fn solve_gauge(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
) -> Option<GaugeSolution> {
    let mut warm = GaugeWarmState::default();
    solve_gauge_warm(observations, indep_rtts_ns, &mut warm)
}

/// P2-2: Dense warm-started Baseline-Anchored Gauge Fixing with exact O(V·E)
/// virtual-source Bellman-Ford negative-cycle detection across ALL nodes.
pub fn solve_gauge_warm(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
    warm: &mut GaugeWarmState,
) -> Option<GaugeSolution> {
    let mut live_pairs: BTreeSet<(NodeId, NodeId)> = BTreeSet::new();
    let mut bidir_obs: BTreeMap<EdgeKey, DirectedObservation> = BTreeMap::new();
    for (&k, &obs) in observations {
        if k.src == k.dst || obs.link_down {
            continue;
        }
        let rev_key = EdgeKey::new(k.dst, k.src);
        if let Some(rev) = observations.get(&rev_key) {
            if !rev.link_down {
                bidir_obs.insert(k, obs);
                let pair = if k.src < k.dst { (k.src, k.dst) } else { (k.dst, k.src) };
                live_pairs.insert(pair);
            }
        }
    }
    if bidir_obs.is_empty() {
        return None;
    }

    let mut nodes_set = BTreeSet::new();
    for k in bidir_obs.keys() {
        nodes_set.insert(k.src);
        nodes_set.insert(k.dst);
    }
    let nodes: Vec<NodeId> = nodes_set.into_iter().collect();
    let n = nodes.len();
    let anchor = nodes[0];
    let mut node_idx: BTreeMap<NodeId, usize> = BTreeMap::new();
    for (i, &nid) in nodes.iter().enumerate() {
        node_idx.insert(nid, i);
    }

    // Initialize dense potentials from warm state if node set matches, else BFS spanning tree.
    let mut pot_f = if warm.nodes == nodes && warm.potentials_ns.len() == n {
        warm.potentials_ns.clone()
    } else {
        let mut tree_adj: Vec<Vec<(usize, i128)>> = vec![Vec::new(); n];
        for &(a, b) in &live_pairs {
            let f = bidir_obs[&EdgeKey::new(a, b)];
            let r = bidir_obs[&EdgeKey::new(b, a)];
            let diff_ab: i128 = (f.baseline_offset_ns as i128 - r.baseline_offset_ns as i128) / 2;
            let ai = node_idx[&a];
            let bi = node_idx[&b];
            tree_adj[ai].push((bi, diff_ab));
            tree_adj[bi].push((ai, -diff_ab));
        }
        let mut coarse = vec![None; n];
        for start in 0..n {
            if coarse[start].is_some() {
                continue;
            }
            coarse[start] = Some(0i128);
            let mut q = VecDeque::new();
            q.push_back(start);
            while let Some(u) = q.pop_front() {
                let tu = coarse[u].unwrap();
                for &(v, d_uv) in &tree_adj[u] {
                    if coarse[v].is_none() {
                        coarse[v] = Some(tu + d_uv);
                        q.push_back(v);
                    }
                }
            }
        }
        coarse.into_iter().map(|v| v.unwrap_or(0) as f64).collect()
    };

    // Dense WLS constraints `(ai, bi, target_ns, weight)`.
    let mut constraints: Vec<(usize, usize, f64, f64)> = Vec::with_capacity(live_pairs.len());
    for &(a, b) in &live_pairs {
        let f = bidir_obs[&EdgeKey::new(a, b)];
        let r = bidir_obs[&EdgeKey::new(b, a)];
        let target = ((f.baseline_offset_ns as i128 - r.baseline_offset_ns as i128) / 2) as f64;
        let j = (f.jitter_ms + r.jitter_ms).max(0.2);
        let weight = 1.0 / (j * j);
        constraints.push((node_idx[&a], node_idx[&b], target, weight));
    }

    let mut acc = vec![0.0f64; n];
    let mut wsum = vec![0.0f64; n];
    let mut iters = 0usize;
    if !constraints.is_empty() {
        for iter in 1..=400 {
            iters = iter;
            acc.fill(0.0);
            wsum.fill(0.0);
            for &(ai, bi, target, w) in &constraints {
                let pa = pot_f[ai];
                let pb = pot_f[bi];
                acc[bi] += w * (pa + target);
                wsum[bi] += w;
                acc[ai] += w * (pb - target);
                wsum[ai] += w;
            }
            let mut max_step = 0.0f64;
            for i in 1..n {
                if wsum[i] > 0.0 {
                    let next = 0.6 * (acc[i] / wsum[i]) + 0.4 * pot_f[i];
                    let step = (next - pot_f[i]).abs();
                    if step > max_step {
                        max_step = step;
                    }
                    pot_f[i] = next;
                }
            }
            pot_f[0] = 0.0;
            if max_step < 1.0 {
                break;
            }
        }
    }
    warm.nodes = nodes.clone();
    warm.potentials_ns = pot_f.clone();
    warm.last_iterations = iters;

    let mut potentials_ns = vec![0i128; n];
    let mut potentials_ms = BTreeMap::new();
    for (i, &nid) in nodes.iter().enumerate() {
        let p = pot_f[i].round() as i128;
        potentials_ns[i] = p;
        potentials_ms.insert(nid, p as f64 / 1_000_000.0);
    }

    let mut edges = BTreeMap::new();
    let mut bf_edges: Vec<(usize, usize, i128)> = Vec::with_capacity(bidir_obs.len());
    for (&k, &obs) in &bidir_obs {
        let si = node_idx[&k.src];
        let di = node_idx[&k.dst];
        bf_edges.push((si, di, obs.raw_offset_ns as i128));
        let gauge_ns = potentials_ns[di] - potentials_ns[si];
        let delay_ms = (obs.raw_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let baseline_delay_ms = (obs.baseline_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let p95_delay_ms = (obs.p95_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let rev = bidir_obs[&EdgeKey::new(k.dst, k.src)];
        let rtt_ms = Some((obs.raw_offset_ns as i128 + rev.raw_offset_ns as i128) as f64 / 1_000_000.0);
        let indep_rtt_ms = indep_rtts_ns
            .get(&k)
            .or_else(|| indep_rtts_ns.get(&EdgeKey::new(k.dst, k.src)))
            .map(|&v| v as f64 / 1_000_000.0);
        edges.insert(
            k,
            SolvedEdge {
                delay_ms,
                baseline_delay_ms,
                p95_delay_ms,
                raw_offset_ms: obs.raw_offset_ns as f64 / 1_000_000.0,
                rtt_ms,
                indep_rtt_ms,
                jitter_ms: obs.jitter_ms,
                loss_short: obs.loss_short,
                loss_long: obs.loss_long,
                capacity_mbps: obs.capacity_mbps,
                residual_mbps: obs.residual_mbps,
                effective_mtu: obs.effective_mtu,
                mtu_verified: obs.mtu_verified,
                link_down: obs.link_down,
            },
        );
    }

    // P2-2: Exact O(V·E) virtual-source Bellman-Ford negative-cycle detection across ALL nodes!
    let (neg_raw_detected, neg_bf_1ms) = find_negative_cycle_bf(n, &bf_edges);
    // Report short cycles (len <= 4, max 16) for observability display only.
    let cycles = evaluate_cycles_display(&nodes, &bidir_obs, indep_rtts_ns);
    let cycle_neg_1ms = cycles.iter().any(|c| c.forward_sum_ms < -1.0);

    Some(GaugeSolution {
        anchor_node: anchor,
        node_potentials_ms: potentials_ms,
        edges,
        cycles,
        negative_cycle_detected: neg_bf_1ms || cycle_neg_1ms,
        negative_cycle_raw_detected: neg_raw_detected,
    })
}

/// Virtual-source Bellman-Ford: returns `(has_neg_raw, has_neg_below_1ms)`.
/// When pass `n` relaxes vertex `x`, walks back `n` parent hops to guarantee landing on
/// the negative cycle and sums its exact `i128` edge weights.
fn find_negative_cycle_bf(n: usize, edges: &[(usize, usize, i128)]) -> (bool, bool) {
    if n < 2 || edges.is_empty() {
        return (false, false);
    }
    let mut dist = vec![0i128; n];
    let mut parent: Vec<Option<(usize, i128)>> = vec![None; n];
    let mut last_relaxed = None;
    for iter in 0..n {
        let mut changed = false;
        for &(u, v, w) in edges {
            let cand = dist[u].saturating_add(w);
            if cand < dist[v] {
                dist[v] = cand;
                parent[v] = Some((u, w));
                changed = true;
                if iter + 1 == n {
                    last_relaxed = Some(v);
                }
            }
        }
        if !changed {
            return (false, false);
        }
    }
    let Some(mut cur) = last_relaxed else {
        return (false, false);
    };
    for _ in 0..n {
        if let Some((u, _)) = parent[cur] {
            cur = u;
        } else {
            return (true, false);
        }
    }
    let start = cur;
    let mut sum_ns: i128 = 0;
    for _ in 0..=n {
        let Some((u, w)) = parent[cur] else {
            return (true, false);
        };
        sum_ns = sum_ns.saturating_add(w);
        cur = u;
        if cur == start {
            break;
        }
    }
    (true, sum_ns < -1_000_000)
}

fn evaluate_cycles_display(
    nodes: &[NodeId],
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
) -> Vec<CycleReport> {
    let mut adj: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for k in observations.keys() {
        adj.entry(k.src).or_default().push(k.dst);
    }
    let mut found: Vec<Vec<NodeId>> = Vec::new();
    for &start in nodes {
        if found.len() >= 16 {
            break;
        }
        let mut path = vec![start];
        let mut visited = BTreeSet::new();
        visited.insert(start);
        dfs_cycles_short(start, start, &adj, &mut path, &mut visited, &mut found, 16);
    }

    let mut reports = Vec::new();
    for cyc in found {
        let mut fwd_ns: i128 = 0;
        let mut rev_ns: i128 = 0;
        let mut indep_sum_ns: i128 = 0;
        let mut all_indep = true;
        let n = cyc.len();
        for i in 0..n {
            let u = cyc[i];
            let v = cyc[(i + 1) % n];
            fwd_ns += observations[&EdgeKey::new(u, v)].raw_offset_ns as i128;
            rev_ns += observations[&EdgeKey::new(v, u)].raw_offset_ns as i128;
            if let Some(&r) = indep_rtts_ns
                .get(&EdgeKey::new(u, v))
                .or_else(|| indep_rtts_ns.get(&EdgeKey::new(v, u)))
            {
                indep_sum_ns += r as i128;
            } else {
                all_indep = false;
            }
        }
        let fwd_ms = fwd_ns as f64 / 1_000_000.0;
        let rev_ms = Some(rev_ns as f64 / 1_000_000.0);
        let (indep_rtt_sum_ms, closure_error_ms) = if all_indep {
            let err = ((fwd_ns + rev_ns) - indep_sum_ns).abs() as f64 / 1_000_000.0;
            (Some(indep_sum_ns as f64 / 1_000_000.0), Some(err))
        } else {
            (None, None)
        };
        let label = cyc
            .iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join("-");
        reports.push(CycleReport {
            label,
            forward_sum_ms: fwd_ms,
            reverse_sum_ms: rev_ms,
            indep_rtt_sum_ms,
            closure_error_ms,
        });
    }
    reports
}

fn dfs_cycles_short(
    start: NodeId,
    cur: NodeId,
    adj: &BTreeMap<NodeId, Vec<NodeId>>,
    path: &mut Vec<NodeId>,
    visited: &mut BTreeSet<NodeId>,
    out: &mut Vec<Vec<NodeId>>,
    max_cycles: usize,
) {
    if out.len() >= max_cycles || path.len() > 4 {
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
        if nxt > start && !visited.contains(&nxt) {
            visited.insert(nxt);
            path.push(nxt);
            dfs_cycles_short(start, nxt, adj, path, visited, out, max_cycles);
            path.pop();
            visited.remove(&nxt);
        }
    }
}

/// Detects a sudden local clock offset step on `target` by combining local incoming
/// edge deltas (+delta) with peer-advertised outgoing edge deltas (-delta).
pub fn detect_clock_step_on_node(
    target: NodeId,
    tick_deltas_ns: &BTreeMap<EdgeKey, i64>,
) -> bool {
    let ins: Vec<i64> = tick_deltas_ns
        .iter()
        .filter(|(k, _)| k.dst == target)
        .map(|(_, &d)| d)
        .collect();
    let outs: Vec<i64> = tick_deltas_ns
        .iter()
        .filter(|(k, _)| k.src == target)
        .map(|(_, &d)| d)
        .collect();
    if ins.len() < 2 || outs.len() < 2 {
        return false;
    }
    let med_in = median(&ins);
    let med_out = median(&outs);
    let threshold = 5_000_000i64;
    let spread = 2_000_000i64;
    med_in.abs() >= threshold
        && med_out.abs() >= threshold
        && (med_in + med_out).abs() <= spread
        && ins.iter().all(|&x| (x - med_in).abs() <= spread)
        && outs.iter().all(|&x| (x - med_out).abs() <= spread)
}

fn median(vals: &[i64]) -> i64 {
    let mut v = vals.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(raw_ms: f64, base_ms: f64) -> DirectedObservation {
        DirectedObservation {
            raw_offset_ns: (raw_ms * 1_000_000.0).round() as i64,
            baseline_offset_ns: (base_ms * 1_000_000.0).round() as i64,
            p95_offset_ns: (raw_ms * 1_000_000.0).round() as i64,
            jitter_ms: 0.2,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 900.0,
            effective_mtu: 8976,
            mtu_verified: true,
            link_down: false,
        }
    }

    #[test]
    fn excludes_unidirectional_edges_and_uses_independent_rtt() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
        let mut obs = BTreeMap::new();
        for (u, v, d) in [
            (n1, n2, 30.0), (n2, n1, 30.0),
            (n2, n3, 50.0), (n3, n2, 50.0),
            (n1, n3, 85.0), (n3, n1, 85.0),
        ] {
            obs.insert(EdgeKey::new(u, v), mk(d, d));
        }
        obs.insert(EdgeKey::new(n3, n4), mk(10.0, 10.0));
        let mut indep = BTreeMap::new();
        indep.insert(EdgeKey::new(n1, n2), 60_500_000);
        indep.insert(EdgeKey::new(n2, n3), 100_000_000);
        indep.insert(EdgeKey::new(n1, n3), 170_000_000);

        let sol = solve_gauge(&obs, &indep).unwrap();
        assert!(!sol.edges.contains_key(&EdgeKey::new(n3, n4)));
        assert!((sol.cycles[0].closure_error_ms.unwrap() - 0.5).abs() < 0.001);
        assert_eq!(sol.anchor_node, n1);
    }

    #[test]
    fn detects_clock_step_using_both_in_and_out() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let mut deltas = BTreeMap::new();
        deltas.insert(EdgeKey::new(n1, n2), 500_000_000);
        deltas.insert(EdgeKey::new(n3, n2), 499_500_000);
        deltas.insert(EdgeKey::new(n2, n1), -500_200_000);
        deltas.insert(EdgeKey::new(n2, n3), -499_800_000);
        assert!(detect_clock_step_on_node(n2, &deltas));
    }

    #[test]
    fn warm_start_converges_fast_and_bf_catches_high_node_negative_cycle() {
        let mut obs = BTreeMap::new();
        for i in 1u16..=100u16 {
            let u = NodeId::new(i).unwrap();
            let v = NodeId::new((i % 100) + 1).unwrap();
            obs.insert(EdgeKey::new(u, v), mk(10.0, 10.0));
            obs.insert(EdgeKey::new(v, u), mk(10.0, 10.0));
        }
        // Inject a negative cycle strictly at high node IDs 95->96->97->95 (would be missed by 64-cycle DFS!).
        let (n95, n96, n97) = (NodeId::new(95).unwrap(), NodeId::new(96).unwrap(), NodeId::new(97).unwrap());
        obs.insert(EdgeKey::new(n95, n96), mk(-5.0, 10.0));
        obs.insert(EdgeKey::new(n96, n95), mk(15.0, 10.0));
        obs.insert(EdgeKey::new(n96, n97), mk(-5.0, 10.0));
        obs.insert(EdgeKey::new(n97, n96), mk(15.0, 10.0));
        obs.insert(EdgeKey::new(n97, n95), mk(-5.0, 10.0));
        obs.insert(EdgeKey::new(n95, n97), mk(15.0, 10.0));

        let mut warm = GaugeWarmState::default();
        let t1 = std::time::Instant::now();
        let sol1 = solve_gauge_warm(&obs, &BTreeMap::new(), &mut warm).unwrap();
        let cold_elapsed = t1.elapsed();
        let cold_iters = warm.last_iterations;
        assert!(sol1.negative_cycle_raw_detected);
        assert!(sol1.negative_cycle_detected);

        let t2 = std::time::Instant::now();
        let sol2 = solve_gauge_warm(&obs, &BTreeMap::new(), &mut warm).unwrap();
        let warm_elapsed = t2.elapsed();
        eprintln!(
            "BENCH gauge_100_node_neg_cycle: cold={cold_elapsed:?} (iters={cold_iters}) warm={warm_elapsed:?} (iters={})",
            warm.last_iterations
        );
        assert!(warm.last_iterations <= 3, "expected warm-start <=3 iters, got {}", warm.last_iterations);
        assert!(sol2.negative_cycle_raw_detected);
    }
}
