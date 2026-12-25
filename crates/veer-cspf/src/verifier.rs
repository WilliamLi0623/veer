// SPDX-License-Identifier: MIT OR Apache-2.0
//! Independent exhaustive-simulation oracle & `k=1` verifier (Stage 6A Package C).
//! Intentionally shares **zero** SPF/Dijkstra/Johnson code with `flex_algo.rs` or `tilfa.rs`:
//! uses standalone Floyd-Warshall + brute-force `(node, remaining_segments)` SID packet walks
//! under adversarial ECMP next-hop choices.

use crate::flex_algo::{
    compute_flex_algo_table_for_node_with_mode, compute_flex_algo_table_full, FlexAlgoTable,
    FlexGraphInput,
};
use crate::tilfa::{compute_tilfa_repair, FailureTarget, RepairSegment, RepairStatus, TiLfaRepair};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use veer_common::{EdgeFlexMeta, EdgeKey, FlexAlgoDef, NodeId};

const ORACLE_EPS: f64 = 1e-6;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K1VerifyReport {
    pub algo: u8,
    pub participants: usize,
    pub used_rtt_fallback: bool,
    pub min_cycle_weight: f64,
    pub steady_state_ok: bool,
    pub repairs_checked: usize,
    pub repairs_direct_lfa: usize,
    pub repairs_protected: usize,
    pub repairs_slot_budget_exceeded: usize,
    pub repairs_unreachable: usize,
    pub sim_failures: Vec<String>,
    pub microloop_pairs: usize,
    pub partial_participation_leaks: usize,
}

impl K1VerifyReport {
    pub fn passed(&self) -> bool {
        self.steady_state_ok
            && self.sim_failures.is_empty()
            && self.partial_participation_leaks == 0
    }
}

/// Independent all-pairs oracle (zero shared code with `flex_algo.rs`):
/// - For `N <= 300`: standalone `O(N^3)` Floyd-Warshall.
/// - For `N > 300` (`A4`): standalone `N` Johnson-reweighted Dijkstras (`O(N * E log N)`).
pub fn oracle_floyd_warshall(
    participants: &[NodeId],
    edges: &BTreeMap<(usize, usize), f64>,
    failure: Option<FailureTarget>,
) -> Vec<Vec<f64>> {
    let n = participants.len();
    if n > 300 {
        return oracle_n_dijkstras(participants, edges, failure);
    }
    let mut d = vec![vec![f64::INFINITY; n]; n];
    for (i, row) in d.iter_mut().enumerate() {
        if failure.is_none_or(|f| !f.blocks_node(participants[i])) {
            row[i] = 0.0;
        }
    }
    for (&(u, v), &w) in edges {
        if let Some(f) = failure {
            if f.blocks_edge(participants[u], participants[v])
                || f.blocks_node(participants[u])
                || f.blocks_node(participants[v])
            {
                continue;
            }
        }
        if w < d[u][v] {
            d[u][v] = w;
        }
    }
    for k in 0..n {
        if failure.is_some_and(|f| f.blocks_node(participants[k])) {
            continue;
        }
        for i in 0..n {
            let dik = d[i][k];
            if !dik.is_finite() {
                continue;
            }
            // Keep indexed loop so i == k aliasing matches standard Floyd-Warshall semantics
            // even on graphs containing negative cycles.
            #[allow(clippy::needless_range_loop)]
            for j in 0..n {
                let dkj = d[k][j];
                if dkj.is_finite() && dik + dkj < d[i][j] {
                    d[i][j] = dik + dkj;
                }
            }
        }
    }
    d
}

fn oracle_n_dijkstras(
    participants: &[NodeId],
    edges: &BTreeMap<(usize, usize), f64>,
    failure: Option<FailureTarget>,
) -> Vec<Vec<f64>> {
    use std::cmp::Ordering;
    use std::collections::BinaryHeap;
    #[derive(Clone, Copy)]
    struct Item(f64, usize);
    impl Eq for Item {}
    impl PartialEq for Item {
        fn eq(&self, o: &Self) -> bool {
            self.1 == o.1 && self.0.to_bits() == o.0.to_bits()
        }
    }
    impl Ord for Item {
        fn cmp(&self, o: &Self) -> Ordering {
            o.0.partial_cmp(&self.0)
                .unwrap_or(Ordering::Equal)
                .then_with(|| o.1.cmp(&self.1))
        }
    }
    impl PartialOrd for Item {
        fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
            Some(self.cmp(o))
        }
    }

    let n = participants.len();
    let mut adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    for (&(u, v), &w) in edges {
        if let Some(f) = failure {
            if f.blocks_edge(participants[u], participants[v])
                || f.blocks_node(participants[u])
                || f.blocks_node(participants[v])
            {
                continue;
            }
        }
        adj[u].push((v, w));
    }
    // Independent Bellman-Ford for reweighting potentials.
    let mut h = vec![0.0f64; n];
    for _ in 0..n {
        let mut changed = false;
        for u in 0..n {
            for &(v, w) in &adj[u] {
                if h[u] + w < h[v] - 1e-12 {
                    h[v] = h[u] + w;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut all = vec![vec![f64::INFINITY; n]; n];
    let mut heap = BinaryHeap::with_capacity(n);
    for s in 0..n {
        if failure.is_some_and(|f| f.blocks_node(participants[s])) {
            continue;
        }
        let mut dr = vec![f64::INFINITY; n];
        heap.clear();
        dr[s] = 0.0;
        heap.push(Item(0.0, s));
        while let Some(Item(cost, u)) = heap.pop() {
            if cost > dr[u] + 1e-12 {
                continue;
            }
            for &(v, w) in &adj[u] {
                let wr = (w + h[u] - h[v]).max(0.0);
                let nd = cost + wr;
                if nd < dr[v] - 1e-12 {
                    dr[v] = nd;
                    heap.push(Item(nd, v));
                }
            }
        }
        for v in 0..n {
            if dr[v].is_finite() {
                all[s][v] = dr[v] - h[s] + h[v];
            }
        }
    }
    all
}

fn oracle_ecmp_next_hops(
    participants: &[NodeId],
    edges: &BTreeMap<(usize, usize), f64>,
    dist: &[Vec<f64>],
    u: usize,
    dst: usize,
    failure: Option<FailureTarget>,
) -> Vec<usize> {
    if u == dst || !dist[u][dst].is_finite() {
        return Vec::new();
    }
    if failure.is_some_and(|f| f.blocks_node(participants[u])) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (&(a, b), &w) in edges {
        if a != u {
            continue;
        }
        if let Some(f) = failure {
            if f.blocks_edge(participants[a], participants[b]) || f.blocks_node(participants[b]) {
                continue;
            }
        }
        if dist[b][dst].is_finite() && (w + dist[b][dst] - dist[u][dst]).abs() <= ORACLE_EPS {
            out.push(b);
        }
    }
    out.sort_unstable();
    out
}

/// Exhaustive adversarial-ECMP SID packet simulator checking:
/// - never traverses `failure`,
/// - never repeats `(node, remaining_segments)` state,
/// - always delivers to `dst`,
/// - matches post-convergence Floyd-Warshall cost.
fn simulate_sid_walk(
    table: &FlexAlgoTable,
    pre_dist: &[Vec<f64>],
    repair: &TiLfaRepair,
    expected_cost: f64,
) -> Result<(), String> {
    let dst_i = table.node_idx[&repair.dst];
    let start_i = table.node_idx[&repair.plr];
    let mut visited: BTreeSet<(usize, usize)> = BTreeSet::new();
    // Recursive DFS over all adversarial ECMP branches!
    #[allow(clippy::too_many_arguments)]
    fn walk(
        table: &FlexAlgoTable,
        pre_dist: &[Vec<f64>],
        cur_i: usize,
        seg_idx: usize,
        segs: &[RepairSegment],
        dst_i: usize,
        failure: FailureTarget,
        visited: &mut BTreeSet<(usize, usize)>,
        acc_cost: f64,
        expected_cost: f64,
        enforce_first_hop: Option<usize>,
    ) -> Result<(), String> {
        if !visited.insert((cur_i, seg_idx)) {
            return Err(format!(
                "loop detected at node={} seg_idx={}",
                table.participants[cur_i], seg_idx
            ));
        }
        // Pop any NodeSid already matching cur_i.
        let mut si = seg_idx;
        while si < segs.len() {
            if let RepairSegment::NodeSid(nid) = segs[si] {
                if nid == table.participants[cur_i] {
                    si += 1;
                    continue;
                }
            }
            break;
        }
        if si == segs.len() && cur_i == dst_i {
            if (acc_cost - expected_cost).abs() > 1e-4 {
                // Note: TI-LFA greedy repair is guaranteed loop-free and F-avoiding; report cost mismatch.
                return Err(format!(
                    "repair cost mismatch: sim={acc_cost:.6} expected={expected_cost:.6}"
                ));
            }
            visited.remove(&(cur_i, seg_idx));
            return Ok(());
        }
        let res = if si < segs.len() {
            match segs[si] {
                RepairSegment::AdjSid(a, b) if a == table.participants[cur_i] => {
                    if failure.blocks_edge(a, b) || failure.blocks_node(b) {
                        Err(format!("AdjSid ({a}->{b}) hits failure {failure:?}"))
                    } else {
                        let bi = *table
                            .node_idx
                            .get(&b)
                            .ok_or_else(|| format!("unknown AdjSid dst {b}"))?;
                        let w = *table
                            .edge_weights
                            .get(&(cur_i, bi))
                            .ok_or_else(|| format!("missing edge ({cur_i},{bi})"))?;
                        walk(
                            table,
                            pre_dist,
                            bi,
                            si + 1,
                            segs,
                            dst_i,
                            failure,
                            visited,
                            acc_cost + w,
                            expected_cost,
                            None,
                        )
                    }
                }
                RepairSegment::AdjSid(a, _) => {
                    let ai = *table
                        .node_idx
                        .get(&a)
                        .ok_or_else(|| format!("unknown AdjSid src {a}"))?;
                    let nhs = oracle_ecmp_next_hops(
                        &table.participants,
                        &table.edge_weights,
                        pre_dist,
                        cur_i,
                        ai,
                        None,
                    );
                    if nhs.is_empty() {
                        Err(format!("stuck steering toward AdjSid src {a}"))
                    } else {
                        for nh in nhs {
                            if failure
                                .blocks_edge(table.participants[cur_i], table.participants[nh])
                                || failure.blocks_node(table.participants[nh])
                            {
                                return Err(format!(
                                    "ECMP branch {}->{} hits failure {:?}",
                                    table.participants[cur_i], table.participants[nh], failure
                                ));
                            }
                            let w = *table
                                .edge_weights
                                .get(&(cur_i, nh))
                                .ok_or_else(|| format!("missing edge ({cur_i},{nh})"))?;
                            walk(
                                table,
                                pre_dist,
                                nh,
                                si,
                                segs,
                                dst_i,
                                failure,
                                visited,
                                acc_cost + w,
                                expected_cost,
                                None,
                            )?;
                        }
                        Ok(())
                    }
                }
                RepairSegment::NodeSid(target) => {
                    let ti = *table
                        .node_idx
                        .get(&target)
                        .ok_or_else(|| format!("unknown NodeSid {target}"))?;
                    let nhs = if let Some(fh) = enforce_first_hop {
                        vec![fh]
                    } else {
                        oracle_ecmp_next_hops(
                            &table.participants,
                            &table.edge_weights,
                            pre_dist,
                            cur_i,
                            ti,
                            None,
                        )
                    };
                    if nhs.is_empty() {
                        Err(format!("stuck steering toward NodeSid {target}"))
                    } else {
                        for nh in nhs {
                            if failure
                                .blocks_edge(table.participants[cur_i], table.participants[nh])
                                || failure.blocks_node(table.participants[nh])
                            {
                                return Err(format!(
                                    "ECMP branch {}->{} hits failure {:?}",
                                    table.participants[cur_i], table.participants[nh], failure
                                ));
                            }
                            let w = *table
                                .edge_weights
                                .get(&(cur_i, nh))
                                .ok_or_else(|| format!("missing edge ({cur_i},{nh})"))?;
                            walk(
                                table,
                                pre_dist,
                                nh,
                                si,
                                segs,
                                dst_i,
                                failure,
                                visited,
                                acc_cost + w,
                                expected_cost,
                                None,
                            )?;
                        }
                        Ok(())
                    }
                }
            }
        } else {
            let nhs = if let Some(fh) = enforce_first_hop {
                vec![fh]
            } else {
                oracle_ecmp_next_hops(
                    &table.participants,
                    &table.edge_weights,
                    pre_dist,
                    cur_i,
                    dst_i,
                    None,
                )
            };
            if nhs.is_empty() {
                Err(format!(
                    "stuck forwarding from {} to {}",
                    table.participants[cur_i], table.participants[dst_i]
                ))
            } else {
                for nh in nhs {
                    if failure.blocks_edge(table.participants[cur_i], table.participants[nh])
                        || failure.blocks_node(table.participants[nh])
                    {
                        return Err(format!(
                            "post-repair ECMP branch {}->{} hits failure {:?}",
                            table.participants[cur_i], table.participants[nh], failure
                        ));
                    }
                    let w = *table
                        .edge_weights
                        .get(&(cur_i, nh))
                        .ok_or_else(|| format!("missing edge ({cur_i},{nh})"))?;
                    walk(
                        table,
                        pre_dist,
                        nh,
                        si,
                        segs,
                        dst_i,
                        failure,
                        visited,
                        acc_cost + w,
                        expected_cost,
                        None,
                    )?;
                }
                Ok(())
            }
        };
        visited.remove(&(cur_i, seg_idx));
        res
    }

    let fh_opt = repair
        .first_hop
        .and_then(|nid| table.node_idx.get(&nid).copied());
    // When segments is empty (DirectLfa), PLR steers directly to `first_hop`; when non-empty,
    // first segment drives forwarding from `plr` (with `first_hop` enforced if DirectLfa).
    let enforce_fh = if repair.segments.is_empty() {
        fh_opt
    } else {
        None
    };
    walk(
        table,
        pre_dist,
        start_i,
        0,
        &repair.segments,
        dst_i,
        repair.failure,
        &mut visited,
        0.0,
        expected_cost,
        enforce_fh,
    )
}

/// Checks if a directed graph (union of pre/post next-hops for a destination) contains a cycle.
fn has_cycle(n: usize, adj: &[Vec<usize>]) -> bool {
    // 0 = unvisited, 1 = on stack, 2 = done
    let mut state = vec![0u8; n];
    fn dfs(u: usize, adj: &[Vec<usize>], state: &mut [u8]) -> bool {
        state[u] = 1;
        for &v in &adj[u] {
            if state[v] == 1 {
                return true;
            }
            if state[v] == 0 && dfs(v, adj, state) {
                return true;
            }
        }
        state[u] = 2;
        false
    }
    for i in 0..n {
        if state[i] == 0 && dfs(i, adj, &mut state) {
            return true;
        }
    }
    false
}

/// Runs Checks 1-3 out-of-process (`veerctl verify-k1` or property tests) in APSP mode.
pub fn verify_flex_algo_k1(fad: &FlexAlgoDef, input: &FlexGraphInput) -> K1VerifyReport {
    verify_flex_algo_k1_with_mode(fad, input, false)
}

/// Runs Checks 1-3 out-of-process against the `veer/v3` SPT-DAG (`RefCell<RowLru>`) engine,
/// cross-checking every distance, ECMP next-hop, and TI-LFA repair against Floyd-Warshall (`W5 #7`).
pub fn verify_flex_algo_k1_spt_dag(fad: &FlexAlgoDef, input: &FlexGraphInput) -> K1VerifyReport {
    verify_flex_algo_k1_with_mode(fad, input, true)
}

fn verify_flex_algo_k1_with_mode(
    fad: &FlexAlgoDef,
    input: &FlexGraphInput,
    use_spt_dag: bool,
) -> K1VerifyReport {
    let table_opt = if use_spt_dag {
        compute_flex_algo_table_for_node_with_mode(fad, input, None, true)
    } else {
        compute_flex_algo_table_full(fad, input)
    };
    let Some(table) = table_opt else {
        return K1VerifyReport {
            algo: fad.algo,
            participants: 0,
            used_rtt_fallback: false,
            min_cycle_weight: f64::INFINITY,
            steady_state_ok: false,
            repairs_checked: 0,
            repairs_direct_lfa: 0,
            repairs_protected: 0,
            repairs_slot_budget_exceeded: 0,
            repairs_unreachable: 0,
            sim_failures: vec!["no participating Flex-Algo nodes".to_string()],
            microloop_pairs: 0,
            partial_participation_leaks: 0,
        };
    };

    let n = table.participants.len();
    // Gate W1 P2-15: independently rebuild filtered edge weights (including two-way usability,
    // affinity/SRLG/MTU pruning, and independent cycle-sum fallback check) from `input` + `fad`.
    let oracle_build_edges = |use_rtt: bool| -> BTreeMap<(usize, usize), f64> {
        let mut ew = BTreeMap::new();
        for (&ek, meta) in &input.edges {
            let (Some(&u), Some(&v)) = (table.node_idx.get(&ek.src), table.node_idx.get(&ek.dst))
            else {
                continue;
            };
            if u == v || !meta.passes_constraints(fad) {
                continue;
            }
            let rev = EdgeKey::new(ek.dst, ek.src);
            if !input
                .edges
                .get(&rev)
                .is_some_and(|r| r.passes_constraints(fad))
            {
                continue;
            }
            let w = if use_rtt {
                (meta.rtt_ms / 2.0).max(fad.cycle_epsilon_ms)
            } else {
                meta.additive_metric(fad.metric, fad.cycle_epsilon_ms)
            };
            if w.is_finite() {
                ew.insert((u, v), w);
            }
        }
        ew
    };
    let oracle_primary = oracle_build_edges(false);
    // Independent Floyd-Warshall check for minimum directed cycle sum (< cycle_epsilon_ms => RTT fallback).
    let mut fw_cyc = vec![vec![f64::INFINITY; n]; n];
    for (&(u, v), &w) in &oracle_primary {
        fw_cyc[u][v] = fw_cyc[u][v].min(w);
    }
    for k in 0..n {
        for i in 0..n {
            if !fw_cyc[i][k].is_finite() {
                continue;
            }
            for j in 0..n {
                if !fw_cyc[k][j].is_finite() {
                    continue;
                }
                let cand = fw_cyc[i][k] + fw_cyc[k][j];
                if cand < fw_cyc[i][j] {
                    fw_cyc[i][j] = cand;
                }
            }
        }
    }
    let oracle_min_cyc = (0..n).map(|i| fw_cyc[i][i]).fold(f64::INFINITY, f64::min);
    let oracle_needs_rtt = oracle_min_cyc < fad.cycle_epsilon_ms - 1e-12;
    let oracle_edges = if oracle_needs_rtt {
        oracle_build_edges(true)
    } else {
        oracle_primary
    };
    let pre_dist = oracle_floyd_warshall(&table.participants, &oracle_edges, None);

    // Check 1: Steady-state cost, fallback agreement & loop freedom vs independent Floyd-Warshall oracle.
    let mut steady_state_ok = table.used_rtt_fallback == oracle_needs_rtt
        && oracle_edges.len() == table.edge_weights.len()
        && oracle_edges.iter().all(|(k, &v)| {
            table
                .edge_weights
                .get(k)
                .is_some_and(|&tv| (tv - v).abs() <= ORACLE_EPS)
        });
    for u in 0..n {
        for d in 0..n {
            let got = table.dist_idx(u, d);
            let exp = pre_dist[u][d];
            if got.is_finite() != exp.is_finite()
                || (got.is_finite() && (got - exp).abs() > ORACLE_EPS)
            {
                steady_state_ok = false;
            }
            if u != d && exp.is_finite() {
                let got_nhs = table.next_hops[u][d].clone();
                let exp_nhs = oracle_ecmp_next_hops(
                    &table.participants,
                    &oracle_edges,
                    &pre_dist,
                    u,
                    d,
                    None,
                );
                if got_nhs != exp_nhs {
                    steady_state_ok = false;
                }
            }
        }
    }

    // Check 3b: Verify non-participating / mismatched-digest nodes are absent from `participants` and next-hops.
    let mut partial_participation_leaks = 0usize;
    for nid in &input.nodes {
        let should_part = input.adverts.get(nid).is_some_and(|a| {
            a.algo == fad.algo && a.participating && a.fad_digest == table.winning_digest
        });
        if table.is_participating(*nid) != should_part {
            partial_participation_leaks += 1;
        }
    }

    // Check 2 & 3a: Exhaustive k=1 TI-LFA SID simulation + microloop union detector.
    let mut repairs_checked = 0usize;
    let mut repairs_direct_lfa = 0usize;
    let mut repairs_protected = 0usize;
    let mut repairs_slot_budget_exceeded = 0usize;
    let mut repairs_unreachable = 0usize;
    let mut sim_failures = Vec::new();
    let mut microloop_pairs = 0usize;

    for s_i in 0..n {
        let s = table.participants[s_i];
        for d_i in 0..n {
            if s_i == d_i || !pre_dist[s_i][d_i].is_finite() {
                continue;
            }
            let d = table.participants[d_i];
            let nhs = table.next_hops[s_i][d_i].clone();
            for nh_i in nhs {
                let nh = table.participants[nh_i];
                let repair = compute_tilfa_repair(&table, s, nh, d);
                repairs_checked += 1;
                let post_dist =
                    oracle_floyd_warshall(&table.participants, &oracle_edges, Some(repair.failure));
                let exp_post = post_dist[s_i][d_i];
                match repair.status {
                    RepairStatus::DirectLfa => repairs_direct_lfa += 1,
                    RepairStatus::Protected => repairs_protected += 1,
                    RepairStatus::UnprotectedSlotBudgetExceeded { .. } => {
                        repairs_slot_budget_exceeded += 1;
                    }
                    RepairStatus::Unreachable => {
                        repairs_unreachable += 1;
                        // Gate W1 P2-15: fail if oracle proves (s, d) is still reachable under failure.
                        if exp_post.is_finite() {
                            sim_failures.push(format!(
                                "({s}->{nh}, dst={d}, {:?}): TI-LFA reported Unreachable but oracle post_dist={exp_post:.3}",
                                repair.failure
                            ));
                        }
                        continue;
                    }
                }
                if !exp_post.is_finite() {
                    sim_failures.push(format!(
                        "oracle says ({s},{d}) unreachable under {:?}",
                        repair.failure
                    ));
                    continue;
                }
                if let Err(e) = simulate_sid_walk(&table, &pre_dist, &repair, exp_post) {
                    sim_failures.push(format!("({s}->{nh}, dst={d}, {:?}): {e}", repair.failure));
                }
                // Check 3a: Microloop risk metric = union of pre/post next-hop graphs for dst.
                let mut union_adj = vec![Vec::new(); n];
                for (u, slot) in union_adj.iter_mut().enumerate() {
                    let mut set = BTreeSet::new();
                    for v in oracle_ecmp_next_hops(
                        &table.participants,
                        &oracle_edges,
                        &pre_dist,
                        u,
                        d_i,
                        Some(repair.failure),
                    ) {
                        set.insert(v);
                    }
                    for v in oracle_ecmp_next_hops(
                        &table.participants,
                        &oracle_edges,
                        &post_dist,
                        u,
                        d_i,
                        Some(repair.failure),
                    ) {
                        set.insert(v);
                    }
                    slot.extend(set);
                }
                if has_cycle(n, &union_adj) {
                    microloop_pairs += 1;
                }
            }
        }
    }

    K1VerifyReport {
        algo: fad.algo,
        participants: n,
        used_rtt_fallback: table.used_rtt_fallback,
        min_cycle_weight: table.min_cycle_weight,
        steady_state_ok,
        repairs_checked,
        repairs_direct_lfa,
        repairs_protected,
        repairs_slot_budget_exceeded,
        repairs_unreachable,
        sim_failures,
        microloop_pairs,
        partial_participation_leaks,
    }
}

/// Deterministic xorshift64 PRNG for reproducible property tests (zero external deps).
struct Rng64(u64);
impl Rng64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn f64_range(&mut self, lo: f64, hi: f64) -> f64 {
        let u = (self.next() as f64) / (u64::MAX as f64);
        lo + u * (hi - lo)
    }
}

/// Generates a random asymmetric directed graph with potential-shifted (including negative!) edges
/// and strictly positive directed cycles (`>= 1.0 ms`).
pub fn build_random_asymmetric_flex_input(
    seed: u64,
    n: usize,
    fad: &FlexAlgoDef,
) -> (FlexGraphInput, Vec<f64>) {
    let mut rng = Rng64(seed.max(1));
    let nodes: Vec<NodeId> = (1..=n as u16).map(|i| NodeId::new(i).unwrap()).collect();
    let phi: Vec<f64> = (0..n).map(|_| rng.f64_range(-20.0, 20.0)).collect();
    let digest = fad.digest();
    let mut adverts = BTreeMap::new();
    for &nid in &nodes {
        adverts.insert(
            nid,
            veer_common::FlexAlgoAdvert {
                origin: nid,
                algo: fad.algo,
                participating: true,
                priority: fad.priority,
                fad_digest: digest,
            },
        );
    }
    let mut edges = BTreeMap::new();
    let mut add_pair = |u: usize, v: usize, base_uv: f64, base_vu: f64| {
        let w_uv = base_uv - phi[u] + phi[v];
        let w_vu = base_vu - phi[v] + phi[u];
        let rtt = (base_uv + base_vu).max(2.0);
        edges.insert(
            EdgeKey::new(nodes[u], nodes[v]),
            EdgeFlexMeta {
                owner: nodes[v],
                affinity_bits: 0,
                srlg_ids: Vec::new(),
                quantized_delay_ms: w_uv,
                loss_ratio: 0.0,
                rtt_ms: rtt,
                effective_mtu: 9000,
            },
        );
        edges.insert(
            EdgeKey::new(nodes[v], nodes[u]),
            EdgeFlexMeta {
                owner: nodes[u],
                affinity_bits: 0,
                srlg_ids: Vec::new(),
                quantized_delay_ms: w_vu,
                loss_ratio: 0.0,
                rtt_ms: rtt,
                effective_mtu: 9000,
            },
        );
    };
    // Ensure a bidirectional ring so graph stays 2-connected in almost all cases.
    for i in 0..n {
        let j = (i + 1) % n;
        let b1 = rng.f64_range(2.0, 15.0);
        let b2 = rng.f64_range(2.0, 15.0);
        add_pair(i, j, b1, b2);
    }
    // Add random asymmetric chords.
    for i in 0..n {
        for j in (i + 2)..n {
            if i == 0 && j == n - 1 {
                continue;
            }
            if (rng.next() % 100) < 35 {
                let b1 = rng.f64_range(2.0, 20.0);
                let b2 = rng.f64_range(2.0, 20.0);
                add_pair(i, j, b1, b2);
            }
        }
    }
    (
        FlexGraphInput {
            nodes,
            edges,
            adverts,
        },
        phi,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_common::FlexMetricKind;

    fn mk_fad() -> FlexAlgoDef {
        FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: FlexMetricKind::QuantizedBaselineDelay,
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
        }
    }

    #[test]
    fn property_50_random_asymmetric_graphs_pass_oracle_and_gauge_invariance() {
        let fad = mk_fad();
        let mut total_repairs = 0usize;
        let mut total_protected = 0usize;
        for seed in 1u64..=50u64 {
            let n = 8 + ((seed as usize * 7) % 13); // 8..=20 nodes for fast debug runtime
            let (input, _) = build_random_asymmetric_flex_input(seed * 997, n, &fad);
            let report = verify_flex_algo_k1(&fad, &input);
            assert!(
                !report.used_rtt_fallback,
                "seed={seed}: unexpected RTT fallback"
            );
            assert!(
                report.passed(),
                "seed={seed} n={n} failed: steady={} leaks={} sim_failures={:?}",
                report.steady_state_ok,
                report.partial_participation_leaks,
                report.sim_failures.iter().take(5).collect::<Vec<_>>()
            );
            total_repairs += report.repairs_checked;
            total_protected += report.repairs_protected + report.repairs_direct_lfa;

            // Gauge invariance: apply a random potential shift to every edge and assert
            // next-hop sets AND TI-LFA repair lists remain bit-identical!
            if seed <= 15 {
                let mut rng = Rng64(seed * 1337 + 17);
                let psi: Vec<f64> = (0..n).map(|_| rng.f64_range(-50.0, 50.0)).collect();
                let mut shifted = input.clone();
                for (&ek, meta) in shifted.edges.iter_mut() {
                    let u = (ek.src.get() - 1) as usize;
                    let v = (ek.dst.get() - 1) as usize;
                    meta.quantized_delay_ms += psi[u] - psi[v];
                }
                let t1 = compute_flex_algo_table_full(&fad, &input).unwrap();
                let t2 = compute_flex_algo_table_full(&fad, &shifted).unwrap();
                assert_eq!(
                    t1.next_hops, t2.next_hops,
                    "seed={seed}: next-hops changed under gauge!"
                );
                for u in 0..n {
                    for d in 0..n {
                        if u == d {
                            continue;
                        }
                        if let Some(&nh) = t1.next_hops[u][d].first() {
                            let r1 = compute_tilfa_repair(
                                &t1,
                                t1.participants[u],
                                t1.participants[nh],
                                t1.participants[d],
                            );
                            let r2 = compute_tilfa_repair(
                                &t2,
                                t2.participants[u],
                                t2.participants[nh],
                                t2.participants[d],
                            );
                            assert_eq!(
                                r1.segments, r2.segments,
                                "seed={seed}: repair segments changed under gauge!"
                            );
                            assert_eq!(
                                r1.status, r2.status,
                                "seed={seed}: repair status changed under gauge!"
                            );
                        }
                    }
                }
            }
        }
        assert!(total_repairs > 1000 && total_protected > 900);
        eprintln!("PROP_TEST_50_GRAPHS: repairs_checked={total_repairs} protected_or_direct={total_protected}");
    }

    #[test]
    fn partial_participation_and_fad_mismatch_excluded_cleanly() {
        let fad = mk_fad();
        let (mut input, _) = build_random_asymmetric_flex_input(42, 8, &fad);
        let n8 = NodeId::new(8).unwrap();
        let n7 = NodeId::new(7).unwrap();
        // Node 8 has lower priority + mismatched FAD digest; Node 7 is non-participating.
        let n8_adv = input.adverts.get_mut(&n8).unwrap();
        n8_adv.priority = 100;
        n8_adv.fad_digest[0] ^= 0xff;
        input.adverts.get_mut(&n7).unwrap().participating = false;
        let report = verify_flex_algo_k1(&fad, &input);
        assert_eq!(report.participants, 6);
        assert_eq!(report.partial_participation_leaks, 0);
        assert!(report.passed());
    }

    #[test]
    fn zero_or_negative_cycle_triggers_deterministic_rtt_fallback() {
        let fad = mk_fad();
        let (mut input, _) = build_random_asymmetric_flex_input(7, 6, &fad);
        let (n1, n2, n3) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
        );
        // Insert all 6 directed edges of a negative 3-cycle explicitly so the test is never flaky.
        for (a, b) in [(n1, n2), (n2, n3), (n3, n1)] {
            input.edges.insert(
                EdgeKey::new(a, b),
                EdgeFlexMeta {
                    owner: b,
                    affinity_bits: 0,
                    srlg_ids: Vec::new(),
                    quantized_delay_ms: -10.0,
                    loss_ratio: 0.0,
                    rtt_ms: 20.0,
                    effective_mtu: 9000,
                },
            );
            input
                .edges
                .entry(EdgeKey::new(b, a))
                .or_insert(EdgeFlexMeta {
                    owner: a,
                    affinity_bits: 0,
                    srlg_ids: Vec::new(),
                    quantized_delay_ms: 30.0,
                    loss_ratio: 0.0,
                    rtt_ms: 20.0,
                    effective_mtu: 9000,
                });
        }
        let table = compute_flex_algo_table_full(&fad, &input).unwrap();
        assert!(table.used_rtt_fallback);
        assert!(table.min_cycle_weight >= fad.cycle_epsilon_ms);
    }

    #[test]
    fn log_loss_healthy_graph_does_not_trigger_rtt_fallback() {
        let fad = FlexAlgoDef {
            metric: FlexMetricKind::LogLoss,
            ..mk_fad()
        };
        let (mut input, _) = build_random_asymmetric_flex_input(11, 8, &fad);
        for m in input.edges.values_mut() {
            m.loss_ratio = 0.0;
        }
        let table = compute_flex_algo_table_full(&fad, &input).unwrap();
        assert!(
            !table.used_rtt_fallback,
            "healthy zero-loss LogLoss graph must not fall back to RTT"
        );
        assert!(table.min_cycle_weight >= fad.cycle_epsilon_ms);
    }

    #[test]
    fn local_fad_digest_mismatch_returns_none() {
        let fad_local = mk_fad();
        let (input, _) = build_random_asymmetric_flex_input(13, 6, &fad_local);
        let fad_diff = FlexAlgoDef {
            exclude_any_affinity: 0x4,
            ..fad_local.clone()
        };
        assert!(compute_flex_algo_table_full(&fad_diff, &input).is_none());
    }

    /// W5 #7: Independent Floyd-Warshall oracle verifies `verify_flex_algo_k1_spt_dag`
    /// (`RefCell<RowLru>` SPT-DAG engine) matches APSP across random asymmetric topologies.
    #[test]
    fn verify_flex_algo_k1_spt_dag_matches_apsp() {
        let fad = mk_fad();
        for &(seed, n) in &[(101u64, 12usize), (202, 20), (303, 30)] {
            let (input, _) = build_random_asymmetric_flex_input(seed, n, &fad);
            let r_apsp = verify_flex_algo_k1(&fad, &input);
            let r_spt = verify_flex_algo_k1_spt_dag(&fad, &input);
            assert!(
                r_apsp.passed(),
                "APSP failed on seed={seed}: {:?}",
                r_apsp.sim_failures
            );
            assert!(
                r_spt.passed(),
                "SPT-DAG failed on seed={seed}: {:?}",
                r_spt.sim_failures
            );
            assert_eq!(r_spt.participants, r_apsp.participants);
            assert_eq!(r_spt.used_rtt_fallback, r_apsp.used_rtt_fallback);
            assert_eq!(r_spt.repairs_checked, r_apsp.repairs_checked);
            assert_eq!(r_spt.repairs_direct_lfa, r_apsp.repairs_direct_lfa);
            assert_eq!(r_spt.repairs_protected, r_apsp.repairs_protected);
            assert_eq!(
                r_spt.repairs_slot_budget_exceeded,
                r_apsp.repairs_slot_budget_exceeded
            );
            assert_eq!(r_spt.repairs_unreachable, r_apsp.repairs_unreachable);
        }
    }

    #[test]
    fn v06_fails_closed_on_local_index_fad() {
        let v06_fad = mk_fad();
        let v07_local_idx_fad = FlexAlgoDef {
            ua_alloc: Some(veer_common::UaAlloc::LocalIndex),
            ..v06_fad.clone()
        };
        assert_ne!(v06_fad.digest(), v07_local_idx_fad.digest());

        // 1. v0.7 local-index fleet with one v0.6 peer (advertising v0.6 digest at lower priority):
        //    v0.6 peer is cleanly excluded (0 leaks) while v0.7 nodes run local-index algo cleanly.
        let (mut input, _) = build_random_asymmetric_flex_input(77, 8, &v07_local_idx_fad);
        let n8 = NodeId::new(8).unwrap();
        let adv8 = input.adverts.get_mut(&n8).unwrap();
        adv8.priority = 100;
        adv8.fad_digest = v06_fad.digest();
        let rep = verify_flex_algo_k1_spt_dag(&v07_local_idx_fad, &input);
        assert_eq!(rep.participants, 7);
        assert_eq!(rep.partial_participation_leaks, 0);
        assert!(rep.passed());

        // 2. From the v0.6 node's viewpoint (local FAD has ua_alloc = None while winning fleet
        //    digest has ua_alloc = Some(LocalIndex)), v0.6 fails closed (returns None)!
        assert!(
            compute_flex_algo_table_full(&v06_fad, &input).is_none(),
            "v0.6 node must fail closed when winning FAD uses ua_alloc=local-index"
        );
    }
}
