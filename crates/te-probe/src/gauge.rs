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
    /// Independent 4-timestamp RTT sum across edges on the cycle (when available).
    pub indep_rtt_sum_ms: Option<f64>,
    /// Non-tautological closure error: |(fwd_sum + rev_sum) - indep_rtt_sum| (Mythos Stage 1 C2).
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

/// Solves Baseline-Anchored Gauge Fixing with:
/// - Strict two-way check (only bidirectional live edges enter the potential solver — Mythos M4).
/// - Global canonical anchor (smallest NodeId — Mythos M9) so all nodes compute identical gauges.
/// - Inverse-jitter weighting and explicit convergence tolerance (Mythos M9).
/// - Non-tautological independent 4-timestamp RTT closure verification (Mythos C2).
pub fn solve_gauge(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
) -> Option<GaugeSolution> {
    // Filter to strictly bidirectional live edges (two-way check).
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
    // Canonical cluster-wide anchor: smallest NodeId (guarantees identical views across nodes).
    let anchor = nodes[0];

    let mut tree_adj: BTreeMap<NodeId, Vec<(NodeId, i128)>> = BTreeMap::new();
    for &(a, b) in &live_pairs {
        let f = bidir_obs[&EdgeKey::new(a, b)];
        let r = bidir_obs[&EdgeKey::new(b, a)];
        let diff_ab: i128 = (f.baseline_offset_ns as i128 - r.baseline_offset_ns as i128) / 2;
        tree_adj.entry(a).or_default().push((b, diff_ab));
        tree_adj.entry(b).or_default().push((a, -diff_ab));
    }

    let mut coarse: BTreeMap<NodeId, i128> = BTreeMap::new();
    for &start in &nodes {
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

    // Weighted least-squares refinement with explicit convergence criterion (tol = 1 ns).
    let mut delta: BTreeMap<NodeId, f64> = nodes.iter().map(|&n| (n, 0.0)).collect();
    let mut constraints: Vec<(NodeId, NodeId, f64, f64)> = Vec::new();
    for &(a, b) in &live_pairs {
        let f = bidir_obs[&EdgeKey::new(a, b)];
        let r = bidir_obs[&EdgeKey::new(b, a)];
        let target: i128 = (f.baseline_offset_ns as i128 - r.baseline_offset_ns as i128) / 2;
        let residual = (target - (coarse[&b] - coarse[&a])) as f64;
        // Inverse-jitter weighting (stable GRE links carry higher weight than jittery WG links).
        let j = (f.jitter_ms + r.jitter_ms).max(0.2);
        let weight = 1.0 / (j * j);
        constraints.push((a, b, residual, weight));
    }
    if !constraints.is_empty() {
        for _ in 0..400 {
            let mut sum_acc: BTreeMap<NodeId, (f64, f64)> = BTreeMap::new();
            for &(a, b, res, w) in &constraints {
                let da = delta[&a];
                let db = delta[&b];
                let eb = sum_acc.entry(b).or_insert((0.0, 0.0));
                eb.0 += w * (da + res);
                eb.1 += w;
                let ea = sum_acc.entry(a).or_insert((0.0, 0.0));
                ea.0 += w * (db - res);
                ea.1 += w;
            }
            let mut max_step = 0.0f64;
            for &n in &nodes {
                if n == anchor {
                    delta.insert(n, 0.0);
                    continue;
                }
                if let Some(&(acc, wsum)) = sum_acc.get(&n) {
                    if wsum > 0.0 {
                        let next = 0.6 * (acc / wsum) + 0.4 * delta[&n];
                        let step = (next - delta[&n]).abs();
                        if step > max_step {
                            max_step = step;
                        }
                        delta.insert(n, next);
                    }
                }
            }
            let shift = delta[&anchor];
            for v in delta.values_mut() {
                *v -= shift;
            }
            if max_step < 1.0 {
                break;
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
    for (&k, &obs) in &bidir_obs {
        let gauge_ns = potentials_ns[&k.dst] - potentials_ns[&k.src];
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

    let cycles = evaluate_cycles(&nodes, &bidir_obs, indep_rtts_ns);
    let neg_detected = cycles.iter().any(|c| c.forward_sum_ms < -1.0);
    let neg_raw_detected = cycles.iter().any(|c| c.forward_sum_ms < 0.0);

    Some(GaugeSolution {
        anchor_node: anchor,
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
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
) -> Vec<CycleReport> {
    let mut adj: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for k in observations.keys() {
        adj.entry(k.src).or_default().push(k.dst);
    }
    let mut found: Vec<Vec<NodeId>> = Vec::new();
    for &start in nodes {
        let mut path = vec![start];
        let mut visited = BTreeSet::new();
        visited.insert(start);
        dfs_cycles(start, start, &adj, &mut path, &mut visited, &mut found, 64);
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

fn dfs_cycles(
    start: NodeId,
    cur: NodeId,
    adj: &BTreeMap<NodeId, Vec<NodeId>>,
    path: &mut Vec<NodeId>,
    visited: &mut BTreeSet<NodeId>,
    out: &mut Vec<Vec<NodeId>>,
    max_cycles: usize,
) {
    if out.len() >= max_cycles || path.len() > 8 {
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
            dfs_cycles(start, nxt, adj, path, visited, out, max_cycles);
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
        // Unidirectional dangling edge must NOT enter solved graph!
        obs.insert(EdgeKey::new(n3, n4), mk(10.0, 10.0));
        let mut indep = BTreeMap::new();
        indep.insert(EdgeKey::new(n1, n2), 60_500_000); // 0.5 ms diff from 60.0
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
}
