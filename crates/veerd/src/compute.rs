// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::sbfd::SbfdSessionState;
use crate::transport_runtime::EdgeTransportAdjustment;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;
use veer_common::{AbstractPath, EdgeKey, EdgeLsaEntry, NodeId, ObjectiveKind};
use veer_cspf::{
    solve_color10_cached, solve_color20_dense, solve_color30_cached, AntiFlapState, GraphEdge,
    SingleSourceCache, TopologyGraph,
};
use veer_dataplane::{DesiredRoute, RouteKey};
use veer_probe::gauge::{solve_gauge_warm_at, DirectedObservation, GaugeSolution, GaugeWarmState};

pub(crate) struct PolicyRuntime {
    pub(crate) rule: veer_common::PolicyRule,
    pub(crate) route_key: RouteKey,
    pub(crate) sm: AntiFlapState,
    pub(crate) primary_slot_path: Option<AbstractPath>,
    pub(crate) backup: Option<AbstractPath>,
    pub(crate) pri_path_gen: u64,
    pub(crate) bk_path_gen: u64,
    pub(crate) using_backup: bool,
    pub(crate) last_desired: Option<DesiredRoute>,
    pub(crate) last_summary: String,
    pub(crate) last_route_mtu: u32,
    pub(crate) last_inner_mtu: u16,
    pub(crate) runtime_switches: u64,
    pub(crate) frozen: bool,
    pub(crate) degraded: bool,
    pub(crate) in_sync: bool,
}

impl PolicyRuntime {
    /// Recomputes `using_backup` from the currently active path and primary/backup slots.
    /// Prevents sticky `using_backup = true` across `Proposal::NoChange`/`Frozen` or role flips.
    pub(crate) fn refresh_using_backup(&mut self) {
        if self.rule.objective != ObjectiveKind::DisjointPair {
            self.using_backup = false;
            return;
        }
        let active_hops = self.sm.active.as_ref().map(|a| a.hops.as_slice());
        let pri_hops = self.primary_slot_path.as_ref().map(|a| a.hops.as_slice());
        let bk_hops = self.backup.as_ref().map(|a| a.hops.as_slice());
        self.using_backup = match (active_hops, bk_hops) {
            (Some(act), Some(bk)) => act == bk && pri_hops != Some(act),
            _ => false,
        };
    }
}

pub(crate) struct SbfdPolicyBackupPlan {
    pub(crate) pidx: usize,
    pub(crate) active_hops: Vec<NodeId>,
    pub(crate) active_cost_ms: f64,
    pub(crate) backup_path: AbstractPath,
    pub(crate) backup_route: DesiredRoute,
    pub(crate) backup_summary: String,
}

#[derive(Default)]
pub(crate) struct SbfdSessionPlan {
    pub(crate) ready: bool,
    pub(crate) pri_path_gen: u64,
    pub(crate) bk_path_gen: u64,
    pub(crate) nf_frozen: bool,
    pub(crate) failover_targets: Vec<SbfdPolicyBackupPlan>,
}

pub(crate) struct SbfdSessionHandle {
    pub(crate) policy_indices: Vec<usize>,
    pub(crate) state: Arc<std::sync::Mutex<SbfdSessionState>>,
    pub(crate) plan: Arc<std::sync::Mutex<SbfdSessionPlan>>,
}

pub(crate) struct SbfdFailoverNotice {
    pub(crate) mono_s: u64,
    pub(crate) committed: Vec<(usize, Vec<NodeId>, f64, AbstractPath, DesiredRoute, String)>,
    pub(crate) apply_errors: u64,
    pub(crate) verify_errors: u64,
}

pub(crate) type ComputePolicySpec = (
    usize,
    NodeId,
    ObjectiveKind,
    usize,
    f64,
    Option<f64>,
    bool,
    Option<Vec<NodeId>>,
);
pub(crate) type ComputeCandidate = (Option<AbstractPath>, Option<AbstractPath>, Option<AbstractPath>, bool);

pub(crate) struct ComputeReq {
    pub(crate) topology_gen: u64,
    pub(crate) stats_tick_gen: u64,
    pub(crate) now_ns: i64,
    pub(crate) my_id: NodeId,
    pub(crate) reset_nodes: Vec<NodeId>,
    pub(crate) admin_down: BTreeSet<NodeId>,
    pub(crate) silent_down: BTreeSet<NodeId>,
    pub(crate) observations: BTreeMap<EdgeKey, DirectedObservation>,
    pub(crate) indep_rtts: BTreeMap<EdgeKey, i64>,
    pub(crate) transport_adjustments: BTreeMap<EdgeKey, EdgeTransportAdjustment>,
    pub(crate) policy_specs: Vec<ComputePolicySpec>,
    pub(crate) sbfd_pri_failed: Vec<bool>,
}

pub(crate) struct ComputeResp {
    pub(crate) topology_gen: u64,
    pub(crate) stats_tick_gen: u64,
    pub(crate) solution: Option<GaugeSolution>,
    pub(crate) graph: TopologyGraph,
    pub(crate) candidates: Vec<ComputeCandidate>,
    pub(crate) gauge_us: u64,
    pub(crate) cspf_us: u64,
}

/// Shared CSPF graph builder used by both offloaded (`veer-compute`) and inline paths (H5).
/// Applies the symmetric sub-ms negative-RTT guard, multi-transport adjustments with `is_finite`
/// / clamp guards, and local-down peer pruning identically across both paths.
pub(crate) fn build_cspf_graph(
    sol: &GaugeSolution,
    transport_adjustments: &BTreeMap<EdgeKey, EdgeTransportAdjustment>,
    my_id: NodeId,
    local_down_peers: &BTreeSet<NodeId>,
) -> TopologyGraph {
    let mut graph = TopologyGraph::new();
    graph.negative_cycle = sol.negative_cycle_detected;
    for (&k, e) in &sol.edges {
        let local_down = k.src == my_id && local_down_peers.contains(&k.dst);
        let mut base_delay_ms = e.delay_ms;
        if !sol.negative_cycle_detected {
            if let Some(rev) = sol.edges.get(&EdgeKey::new(k.dst, k.src)) {
                let has_pos_indep = e.indep_rtt_ms.is_some_and(|r| r > 0.0)
                    || rev.indep_rtt_ms.is_some_and(|r| r > 0.0);
                if has_pos_indep {
                    let pair_sum = e.delay_ms + rev.delay_ms;
                    if (-1.0..0.05).contains(&pair_sum) {
                        base_delay_ms += (0.05 - pair_sum) * 0.5;
                    }
                }
            }
        }
        let (delay_ms, jitter_ms, loss_ratio) = match transport_adjustments.get(&k) {
            Some(adj) if adj.delta_ms.is_finite() => (
                (base_delay_ms + adj.delta_ms.clamp(-10_000.0, 10_000.0)).max(0.05),
                if adj.jitter_ms.is_finite() { adj.jitter_ms.max(0.0) } else { e.jitter_ms },
                if adj.loss_long.is_finite() { adj.loss_long.clamp(0.0, 1.0) } else { e.loss_long },
            ),
            _ => (base_delay_ms, e.jitter_ms, e.loss_long),
        };
        graph.insert_edge(
            k.src,
            k.dst,
            GraphEdge {
                delay_ms,
                jitter_ms,
                loss_ratio,
                rtt_ms: e.rtt_ms.unwrap_or(0.0),
                capacity_mbps: e.capacity_mbps,
                residual_mbps: e.residual_mbps,
                effective_mtu: e.effective_mtu,
                mtu_verified: e.mtu_verified,
                link_down: e.link_down || local_down,
            },
        );
    }
    graph
}

pub(crate) fn run_compute_job(req: ComputeReq, warm: &mut GaugeWarmState) -> ComputeResp {
    let t_g = Instant::now();
    for nid in &req.reset_nodes {
        warm.reset_node_history(*nid);
    }
    let solution = solve_gauge_warm_at(&req.observations, &req.indep_rtts, warm, req.now_ns);
    let mut local_down_peers = req.admin_down.clone();
    local_down_peers.extend(req.silent_down.iter().copied());
    let graph = match solution.as_ref() {
        Some(sol) => build_cspf_graph(sol, &req.transport_adjustments, req.my_id, &local_down_peers),
        None => TopologyGraph::new(),
    };
    let gauge_us = t_g.elapsed().as_micros() as u64;

    let t_c = Instant::now();
    let dg = graph.to_dense();
    let mut cache = SingleSourceCache::new();
    let mut candidates = Vec::with_capacity(req.policy_specs.len());
    for (idx, (_pidx, endpoint, obj, max_hops, max_loss, min_cap, use_res, active_hops)) in
        req.policy_specs.iter().enumerate()
    {
        let pri_failed = req.sbfd_pri_failed.get(idx).copied().unwrap_or(false);
        let emergency = match active_hops.as_deref() {
            Some(hops) => !hops_valid_in_graph(hops, &graph),
            None => true,
        };
        let res = match obj {
            ObjectiveKind::MinLatency => match solve_color10_cached(
                &graph, &dg, &mut cache, req.my_id, *endpoint, *max_hops, *max_loss, emergency,
            ) {
                Some((path, deg)) => (Some(path), None, None, deg),
                None => (None, None, None, true),
            },
            ObjectiveKind::WidestPath => match solve_color20_dense(
                &graph, &dg, req.my_id, *endpoint, *max_hops, *min_cap, *max_loss, *use_res,
            ) {
                Some(w) => (Some(w.path), None, None, w.degraded),
                None => (None, None, None, true),
            },
            ObjectiveKind::DisjointPair => match solve_color30_cached(
                &graph, &dg, &mut cache, req.my_id, *endpoint, *max_hops, *max_loss,
            ) {
                Some(pair) => {
                    let deg = pair.backup.is_none();
                    let pri_slot = Some(pair.primary.clone());
                    if pri_failed {
                        (
                            pair.backup.clone().or_else(|| Some(pair.primary.clone())),
                            pri_slot,
                            pair.backup,
                            deg,
                        )
                    } else {
                        (Some(pair.primary), pri_slot, pair.backup, deg)
                    }
                }
                None => (None, None, None, true),
            },
            ObjectiveKind::FlexAlgo => (None, None, None, false),
        };
        candidates.push(res);
    }
    let cspf_us = t_c.elapsed().as_micros() as u64;
    ComputeResp {
        topology_gen: req.topology_gen,
        stats_tick_gen: req.stats_tick_gen,
        solution,
        graph,
        candidates,
        gauge_us,
        cspf_us,
    }
}

/// Classification of changes between `last_sent_entries` and `local_entries` (v0.5.0 PR 2 / v0.6.0 H8).
/// Precedence: `UrgentDown > UrgentDelay > Topology > AttrGen > RelayHealth > MtuDecrease > Delta > None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LsaChangeClass {
    None,
    Delta,
    MtuDecrease,
    RelayHealth,
    AttrGen,
    Topology,
    UrgentDelay,
    UrgentDown,
}

impl LsaChangeClass {
    #[inline]
    pub(crate) const fn is_exempt(self) -> bool {
        !matches!(self, Self::None | Self::Delta)
    }
}

/// Classifies whether `cur` differs from `prev` and whether the change bypasses origination damping.
/// Uses dequantized loss thresholds (`LOSS_SHORT_DELTA_PPM = 30_000`, `LOSS_LONG_DELTA_PPM = 5_000`)
/// and relative jitter (`max(500, prev_jitter / 4)`) so single-probe drops never trigger LSA storms.
pub(crate) fn classify_lsa_change(prev: &[EdgeLsaEntry], cur: &[EdgeLsaEntry]) -> LsaChangeClass {
    let mut best = LsaChangeClass::None;
    let upgrade = |cur_best: &mut LsaChangeClass, cand: LsaChangeClass| {
        if (cand as u8) > (*cur_best as u8) {
            *cur_best = cand;
        }
    };
    if prev.len() != cur.len() {
        upgrade(&mut best, LsaChangeClass::Topology);
        // Still inspect cur for newly-down flags if prev was non-empty.
        let down_mask = veer_common::LSA_FLAG_LINK_DOWN | veer_common::LSA_FLAG_IFACE_DOWN;
        if cur.iter().any(|e| {
            let had_down = prev
                .iter()
                .find(|p| p.peer_id == e.peer_id)
                .is_some_and(|p| (p.flags & down_mask) != 0);
            !had_down && (e.flags & down_mask) != 0
        }) {
            return LsaChangeClass::UrgentDown;
        }
        return best;
    }
    let down_mask = veer_common::LSA_FLAG_LINK_DOWN | veer_common::LSA_FLAG_IFACE_DOWN;
    for (a, b) in prev.iter().zip(cur.iter()) {
        if a.peer_id != b.peer_id {
            upgrade(&mut best, LsaChangeClass::Topology);
            continue;
        }
        if (a.flags & down_mask) == 0 && (b.flags & down_mask) != 0 {
            return LsaChangeClass::UrgentDown;
        }
        let prev_exc = a.raw_offset_ns as i128 - a.baseline_offset_ns as i128;
        let cur_exc = b.raw_offset_ns as i128 - b.baseline_offset_ns as i128;
        if cur_exc >= 20_000_000 && (prev_exc < 20_000_000 || (cur_exc - prev_exc) >= 20_000_000) {
            upgrade(&mut best, LsaChangeClass::UrgentDelay);
        }
        if a.attr_gen16 != b.attr_gen16 {
            upgrade(&mut best, LsaChangeClass::AttrGen);
        }
        if b.effective_mtu < a.effective_mtu {
            upgrade(&mut best, LsaChangeClass::MtuDecrease);
        }
        // H8: Upward crossing of RELAY_LOSSY_PPM (10%) bypasses delta damping so remote RelayViews
        // stop pruning relays immediately; downward recovery remains a damped Delta.
        if a.loss_short_ppm < veer_common::limits::RELAY_LOSSY_PPM
            && b.loss_short_ppm >= veer_common::limits::RELAY_LOSSY_PPM
        {
            upgrade(&mut best, LsaChangeClass::RelayHealth);
        }
        let jitter_thr = 500u32.max(a.jitter_us / 4);
        if a.flags != b.flags
            || b.effective_mtu > a.effective_mtu
            || a.capacity_mbps_x10 != b.capacity_mbps_x10
            || (a.baseline_offset_ns as i128 - b.baseline_offset_ns as i128).abs() >= 1_000_000
            || (prev_exc - cur_exc).abs() >= 1_000_000
            || a.jitter_us.abs_diff(b.jitter_us) >= jitter_thr
            || a.residual_mbps_x10.abs_diff(b.residual_mbps_x10) >= 50
            || a.loss_long_ppm.abs_diff(b.loss_long_ppm) >= veer_common::limits::LOSS_LONG_DELTA_PPM
            || a.loss_short_ppm.abs_diff(b.loss_short_ppm) >= veer_common::limits::LOSS_SHORT_DELTA_PPM
        {
            upgrade(&mut best, LsaChangeClass::Delta);
        }
    }
    best
}

/// P2-3: Returns true if any adjacency entry changed enough to warrant an incremental LSA update.
#[allow(dead_code)]
pub(crate) fn lsa_entries_changed(prev: &[EdgeLsaEntry], cur: &[EdgeLsaEntry]) -> bool {
    classify_lsa_change(prev, cur) != LsaChangeClass::None
}

pub(crate) struct UrgentLsaDamp {
    pub(crate) last_sent_ns: u64,
    pub(crate) backoff_s: u64,
}

fn hops_valid_in_graph(hops: &[NodeId], g: &TopologyGraph) -> bool {
    if hops.len() < 2 {
        return false;
    }
    hops.windows(2)
        .all(|w| g.edges.get(&EdgeKey::new(w[0], w[1])).is_some_and(|e| !e.link_down))
}

pub(crate) fn eval_path_in_graph(
    path: &AbstractPath,
    g: &TopologyGraph,
    down_peers: &BTreeSet<NodeId>,
    use_residual_bw: bool,
) -> Option<(f64, f64)> {
    if path.hops.len() < 2 || down_peers.contains(&path.hops[1]) {
        return None;
    }
    let mut cost = 0.0;
    let mut min_bw = f64::INFINITY;
    for w in path.hops.windows(2) {
        let e = g.edges.get(&EdgeKey::new(w[0], w[1]))?;
        if e.link_down {
            return None;
        }
        cost += e.color10_cost();
        let bw = if use_residual_bw {
            e.residual_mbps
        } else {
            e.capacity_mbps
        };
        if bw < min_bw {
            min_bw = bw;
        }
    }
    Some((cost, min_bw))
}

/// Sums clock-free upward latency excursion `(delay_ms - baseline_delay_ms).max(0.0)`
/// across all directed hops of `path`.
pub(crate) fn eval_path_excursion_ms(path: &AbstractPath, sol: Option<&GaugeSolution>) -> Option<f64> {
    let sol = sol?;
    if path.hops.len() < 2 {
        return None;
    }
    let mut total = 0.0;
    for w in path.hops.windows(2) {
        let e = sol.edges.get(&EdgeKey::new(w[0], w[1]))?;
        total += (e.delay_ms - e.baseline_delay_ms).max(0.0);
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use veer_common::{Color, PolicyRule};
    use veer_cspf::AntiFlapConfig;

    fn mk_path(hops: &[u16]) -> AbstractPath {
        AbstractPath {
            hops: hops.iter().map(|&h| NodeId::new(h).unwrap()).collect(),
            cost_ms: 10.0,
            path_rtt_ms: 20.0,
            min_capacity_mbps: 100.0,
            min_residual_mbps: 100.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        }
    }

    fn mk_runtime(objective: ObjectiveKind) -> PolicyRuntime {
        PolicyRuntime {
            rule: PolicyRule {
                name: "test".to_string(),
                endpoint: NodeId::new(4).unwrap(),
                color: Color(30),
                objective,
                dst_prefix: "10.99.4.0/24".to_string(),
                table_id: 1030,
                backend: None,
                min_capacity_mbps: None,
                max_loss_ratio: 0.02,
                fast_probe_dst: None,
                fast_probe_src: None,
                primary_probe_table: None,
                backup_probe_table: None,
                use_residual_bw: false,
                service_func: None,
                service_chain_sids: Vec::new(),
                flex_algo: None,
            },
            route_key: RouteKey {
                table_id: 1030,
                dst: Ipv4Addr::new(10, 99, 4, 0),
                prefix_len: 24,
            },
            sm: AntiFlapState::new(AntiFlapConfig::default()),
            primary_slot_path: None,
            backup: None,
            pri_path_gen: 0,
            bk_path_gen: 0,
            using_backup: true,
            last_desired: None,
            last_summary: String::new(),
            last_route_mtu: 0,
            last_inner_mtu: 0,
            runtime_switches: 0,
            frozen: false,
            degraded: false,
            in_sync: true,
        }
    }

    #[test]
    fn refresh_using_backup_clears_sticky_flag() {
        // Non-DisjointPair always clears using_backup.
        let mut c10 = mk_runtime(ObjectiveKind::MinLatency);
        c10.sm.commit_install(1, mk_path(&[1, 2, 4]), false);
        c10.refresh_using_backup();
        assert!(!c10.using_backup);

        // Active on backup != primary -> true.
        let mut p = mk_runtime(ObjectiveKind::DisjointPair);
        p.primary_slot_path = Some(mk_path(&[1, 2, 4]));
        p.backup = Some(mk_path(&[1, 3, 4]));
        p.sm.commit_install(1, mk_path(&[1, 3, 4]), true);
        p.refresh_using_backup();
        assert!(p.using_backup);

        // Role flip without reinstall: active == primary != backup -> false.
        p.primary_slot_path = Some(mk_path(&[1, 3, 4]));
        p.backup = Some(mk_path(&[1, 2, 4]));
        p.refresh_using_backup();
        assert!(!p.using_backup);

        // Degenerate primary == backup == active -> false.
        p.backup = Some(mk_path(&[1, 3, 4]));
        p.refresh_using_backup();
        assert!(!p.using_backup);

        // Missing backup -> false.
        p.using_backup = true;
        p.backup = None;
        p.refresh_using_backup();
        assert!(!p.using_backup);
    }

    #[test]
    fn lsa_entries_changed_detects_excursion_with_frozen_baseline() {
        let base_entry = EdgeLsaEntry {
            peer_id: NodeId::new(2).unwrap(),
            flags: 0,
            peer_epoch: 1,
            raw_offset_ns: 20_000_000,
            baseline_offset_ns: 20_000_000,
            p95_offset_ns: 20_500_000,
            jitter_us: 200,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 10_000,
            residual_mbps_x10: 9_000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 40_000,
        };
        assert!(!lsa_entries_changed(std::slice::from_ref(&base_entry), std::slice::from_ref(&base_entry)));
        let mut stepped = base_entry;
        // Baseline stays frozen at 20 ms while raw offset jumps +80 ms.
        stepped.raw_offset_ns = 100_000_000;
        assert!(lsa_entries_changed(&[base_entry], &[stepped]));
    }

    #[test]
    fn eval_path_excursion_ms_sums_upward_excursions_only() {
        use veer_probe::gauge::SolvedEdge;
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let path = mk_path(&[1, 2, 3]);
        assert_eq!(eval_path_excursion_ms(&path, None), None);
        assert_eq!(eval_path_excursion_ms(&mk_path(&[1]), None), None);

        let mk_edge = |delay_ms: f64, baseline_delay_ms: f64| SolvedEdge {
            delay_ms,
            baseline_delay_ms,
            p95_delay_ms: delay_ms,
            raw_offset_ms: delay_ms,
            rtt_ms: Some(20.0),
            indep_rtt_ms: Some(20.0),
            jitter_ms: 0.1,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 100.0,
            residual_mbps: 90.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
            attribution_valid: true,
            attribution_age_s: 0,
        };
        let mut edges = BTreeMap::new();
        edges.insert(EdgeKey::new(n1, n2), mk_edge(45.0, 10.0)); // +35 ms
        edges.insert(EdgeKey::new(n2, n3), mk_edge(8.0, 10.0)); // clamped to 0 ms
        let sol = GaugeSolution {
            anchor_node: n1,
            node_potentials_ms: BTreeMap::new(),
            edges,
            cycles: Vec::new(),
            negative_cycle_detected: false,
            negative_cycle_raw_detected: false,
            gauge_inconsistency_ms: 0.0,
            gauge_inconsistent: false,
        };
        assert_eq!(eval_path_excursion_ms(&path, Some(&sol)), Some(35.0));
        assert_eq!(eval_path_excursion_ms(&mk_path(&[1, 2, 4]), Some(&sol)), None);
    }

    #[test]
    fn offloaded_compute_finds_backup_on_active_failure_despite_negative_cycle() {
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mk_o = |raw_ms: i64, down: bool| DirectedObservation {
            raw_offset_ns: raw_ms * 1_000_000,
            baseline_offset_ns: raw_ms * 1_000_000,
            p95_offset_ns: raw_ms * 1_000_000,
            jitter_ms: 0.2,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 100.0,
            residual_mbps: 100.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: down,
        };
        let mut obs = BTreeMap::new();
        // Active path 1 -> 2 -> 4 has link 2 -> 4 down.
        obs.insert(EdgeKey::new(n1, n2), mk_o(10, false));
        obs.insert(EdgeKey::new(n2, n1), mk_o(10, false));
        obs.insert(EdgeKey::new(n2, n4), mk_o(10, true));
        obs.insert(EdgeKey::new(n4, n2), mk_o(10, true));
        // Healthy alternate path 1 -> 3 -> 4 exists, while unrelated cycle 1<->3 has negative sum (-10ms).
        obs.insert(EdgeKey::new(n1, n3), mk_o(-5, false));
        obs.insert(EdgeKey::new(n3, n1), mk_o(-5, false));
        obs.insert(EdgeKey::new(n3, n4), mk_o(15, false));
        obs.insert(EdgeKey::new(n4, n3), mk_o(15, false));

        let req = ComputeReq {
            topology_gen: 1,
            stats_tick_gen: 1,
            now_ns: 1_000_000_000,
            my_id: n1,
            reset_nodes: Vec::new(),
            admin_down: BTreeSet::new(),
            silent_down: BTreeSet::new(),
            observations: obs,
            indep_rtts: BTreeMap::new(),
            transport_adjustments: BTreeMap::new(),
            policy_specs: vec![(
                0,
                n4,
                ObjectiveKind::MinLatency,
                5,
                0.02,
                None,
                false,
                Some(vec![n1, n2, n4]),
            )],
            sbfd_pri_failed: vec![false],
        };
        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(req, &mut warm);
        assert!(resp.graph.negative_cycle);
        let cand = resp.candidates[0].0.as_ref().expect("expected emergency backup path");
        assert_eq!(cand.hops, vec![n1, n3, n4]);
    }

    #[test]
    fn transport_adjustments_shift_cspf_graph_without_polluting_gauge_solution() {
        let (n1, n2, n3) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
        );
        let mk_o = |raw_ms: i64| DirectedObservation {
            raw_offset_ns: raw_ms * 1_000_000,
            baseline_offset_ns: raw_ms * 1_000_000,
            p95_offset_ns: raw_ms * 1_000_000,
            jitter_ms: 0.5,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 100.0,
            residual_mbps: 100.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut obs = BTreeMap::new();
        // Reference (v4): 1->2 = 30ms, 1->3->2 = 10+10 = 20ms (relay faster on v4).
        obs.insert(EdgeKey::new(n1, n2), mk_o(30));
        obs.insert(EdgeKey::new(n2, n1), mk_o(30));
        obs.insert(EdgeKey::new(n1, n3), mk_o(10));
        obs.insert(EdgeKey::new(n3, n1), mk_o(10));
        obs.insert(EdgeKey::new(n3, n2), mk_o(10));
        obs.insert(EdgeKey::new(n2, n3), mk_o(10));

        // Active v6 transport on 1->2 has delta = -18 ms (30 - 18 = 12 ms direct < 20 ms relay).
        let mut adjs = BTreeMap::new();
        adjs.insert(
            EdgeKey::new(n1, n2),
            EdgeTransportAdjustment {
                delta_ms: -18.0,
                jitter_ms: 0.2,
                loss_long: 0.0,
            },
        );
        let req = ComputeReq {
            topology_gen: 1,
            stats_tick_gen: 1,
            now_ns: 1_000_000_000,
            my_id: n1,
            reset_nodes: Vec::new(),
            admin_down: BTreeSet::new(),
            silent_down: BTreeSet::new(),
            observations: obs,
            indep_rtts: BTreeMap::new(),
            transport_adjustments: adjs,
            policy_specs: vec![(0, n2, ObjectiveKind::MinLatency, 5, 0.02, None, false, None)],
            sbfd_pri_failed: vec![false],
        };
        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(req, &mut warm);
        // GaugeSolution stays strictly at reference 30 ms (zero gauge pollution).
        let sol = resp.solution.as_ref().unwrap();
        assert!((sol.edges[&EdgeKey::new(n1, n2)].delay_ms - 30.0).abs() < 0.1);
        // CSPF TopologyGraph sees adjusted 12 ms and picks direct 1 -> 2.
        assert!((resp.graph.edges[&EdgeKey::new(n1, n2)].delay_ms - 12.0).abs() < 0.1);
        let cand = resp.candidates[0].0.as_ref().unwrap();
        assert_eq!(cand.hops, vec![n1, n2]);
    }

    fn mk_lsa_entry(peer_id: u16) -> EdgeLsaEntry {
        EdgeLsaEntry {
            peer_id: NodeId::new(peer_id).unwrap(),
            flags: 0,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 11_000_000,
            jitter_us: 200,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 900,
            effective_mtu: 1420,
            attr_gen16: 1,
            indep_rtt_us: 20_000,
        }
    }

    #[test]
    fn single_loss_and_slide_out_never_trigger() {
        let base = vec![mk_lsa_entry(2)];
        // 1 lost probe in 100-pkt short window = 10_000 ppm; 2 lost = 20_000 ppm (< 30_000).
        let mut one_drop = base.clone();
        one_drop[0].loss_short_ppm = 10_000;
        one_drop[0].loss_long_ppm = 1_000;
        assert_eq!(classify_lsa_change(&base, &one_drop), LsaChangeClass::None);
        // Slide-out back to 0 also does not trigger.
        assert_eq!(classify_lsa_change(&one_drop, &base), LsaChangeClass::None);

        let mut two_drops = base.clone();
        two_drops[0].loss_short_ppm = 20_000;
        assert_eq!(classify_lsa_change(&base, &two_drops), LsaChangeClass::None);

        // 3 lost probes (30_000 ppm) triggers Delta.
        let mut three_drops = base.clone();
        three_drops[0].loss_short_ppm = 30_000;
        assert_eq!(classify_lsa_change(&base, &three_drops), LsaChangeClass::Delta);
    }

    #[test]
    fn silent_tick_always_triggers() {
        let base = vec![mk_lsa_entry(2)];
        // Full silent tick at 10 pps adds 10 losses = 100_000 ppm (crosses RELAY_LOSSY_PPM upward -> RelayHealth exempt).
        let mut silent = base.clone();
        silent[0].loss_short_ppm = 100_000;
        assert_eq!(classify_lsa_change(&base, &silent), LsaChangeClass::RelayHealth);
        assert!(classify_lsa_change(&base, &silent).is_exempt());

        // LINK_DOWN flag triggers UrgentDown (exempt from limiter).
        let mut down = base.clone();
        down[0].flags |= veer_common::LSA_FLAG_LINK_DOWN;
        assert_eq!(classify_lsa_change(&base, &down), LsaChangeClass::UrgentDown);
        assert!(classify_lsa_change(&base, &down).is_exempt());
    }

    #[test]
    fn attr_gen_change_bypasses_limiter() {
        let base = vec![mk_lsa_entry(2)];
        let mut gen_bump = base.clone();
        gen_bump[0].attr_gen16 = 2;
        let cls = classify_lsa_change(&base, &gen_bump);
        assert_eq!(cls, LsaChangeClass::AttrGen);
        assert!(cls.is_exempt());

        // MTU decrease is exempt; MTU increase is routine Delta.
        let mut mtu_drop = base.clone();
        mtu_drop[0].effective_mtu = 1380;
        assert_eq!(classify_lsa_change(&base, &mtu_drop), LsaChangeClass::MtuDecrease);
        assert!(classify_lsa_change(&base, &mtu_drop).is_exempt());
        assert_eq!(classify_lsa_change(&mtu_drop, &base), LsaChangeClass::Delta);
    }

    #[test]
    fn intra_region_sub_ms_negative_rtt_lifted_symmetrically_preserving_asymmetry() {
        let (n1, n2, n6) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(6).unwrap(),
        );
        let mk_o = |raw_ns: i64, base_ns: i64| DirectedObservation {
            raw_offset_ns: raw_ns,
            baseline_offset_ns: base_ns,
            p95_offset_ns: raw_ns,
            jitter_ms: 0.05,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 999.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut obs = BTreeMap::new();
        let mut indep = BTreeMap::new();
        // 1 <-> 2 = 20 ms symmetric; 1 <-> 6 = 21 ms symmetric.
        obs.insert(EdgeKey::new(n1, n2), mk_o(20_000_000, 20_000_000));
        obs.insert(EdgeKey::new(n2, n1), mk_o(20_000_000, 20_000_000));
        obs.insert(EdgeKey::new(n1, n6), mk_o(21_000_000, 21_000_000));
        obs.insert(EdgeKey::new(n6, n1), mk_o(21_000_000, 21_000_000));
        // Intra-VCN 2 <-> 6 has symmetric idle baseline (-0.20 ms) with +0.20 ms dynamic asymmetry
        // (-0.10 ms vs -0.30 ms, sum = -0.40 ms) under VM CPU steal while 4-TS RTT is +0.35 ms.
        obs.insert(EdgeKey::new(n2, n6), mk_o(-100_000, -200_000));
        obs.insert(EdgeKey::new(n6, n2), mk_o(-300_000, -200_000));
        indep.insert(EdgeKey::new(n1, n2), 40_000_000);
        indep.insert(EdgeKey::new(n2, n1), 40_000_000);
        indep.insert(EdgeKey::new(n1, n6), 42_000_000);
        indep.insert(EdgeKey::new(n6, n1), 42_000_000);
        indep.insert(EdgeKey::new(n2, n6), 350_000);
        indep.insert(EdgeKey::new(n6, n2), 350_000);

        let req = ComputeReq {
            topology_gen: 1,
            stats_tick_gen: 1,
            now_ns: 1_000_000_000,
            my_id: n1,
            reset_nodes: Vec::new(),
            admin_down: BTreeSet::new(),
            silent_down: BTreeSet::new(),
            observations: obs,
            indep_rtts: indep,
            transport_adjustments: BTreeMap::new(),
            policy_specs: vec![
                (0, n2, ObjectiveKind::MinLatency, 5, 0.02, None, false, None),
                (1, n6, ObjectiveKind::MinLatency, 5, 0.02, None, false, None),
            ],
            sbfd_pri_failed: vec![false, false],
        };
        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(req, &mut warm);
        assert!(!resp.graph.negative_cycle);
        let e26 = &resp.graph.edges[&EdgeKey::new(n2, n6)];
        let e62 = &resp.graph.edges[&EdgeKey::new(n6, n2)];
        assert!((e26.delay_ms + e62.delay_ms - 0.05).abs() < 1e-6);
        // Directional asymmetry (e26 - e62 == +0.20 ms) preserved!
        assert!(((e26.delay_ms - e62.delay_ms) - 0.20).abs() < 1e-3);
        // Neither policy falsely degrades!
        assert!(!resp.candidates[0].3, "to-n2 must not degrade");
        assert!(!resp.candidates[1].3, "to-n6 must not degrade");
        assert_eq!(resp.candidates[0].0.as_ref().unwrap().hops, vec![n1, n2]);

        // H5: Inline shared `build_cspf_graph` produces identical edges to offloaded `run_compute_job`.
        let inline_g = build_cspf_graph(
            resp.solution.as_ref().unwrap(),
            &BTreeMap::new(),
            n1,
            &BTreeSet::new(),
        );
        assert_eq!(inline_g.negative_cycle, resp.graph.negative_cycle);
        assert_eq!(inline_g.edges.len(), resp.graph.edges.len());
        for (k, e_off) in &resp.graph.edges {
            let e_in = &inline_g.edges[k];
            assert_eq!(e_in.delay_ms.to_bits(), e_off.delay_ms.to_bits());
            assert_eq!(e_in.link_down, e_off.link_down);
        }
    }

    #[test]
    fn relay_lossy_upward_crossing_is_exempt_and_downward_is_delta() {
        let base = vec![EdgeLsaEntry {
            peer_id: NodeId::new(2).unwrap(),
            flags: 0,
            peer_epoch: 1,
            raw_offset_ns: 20_000_000,
            baseline_offset_ns: 20_000_000,
            p95_offset_ns: 20_500_000,
            jitter_us: 200,
            loss_long_ppm: 0,
            loss_short_ppm: 90_000, // just below 100k RELAY_LOSSY_PPM
            capacity_mbps_x10: 10_000,
            residual_mbps_x10: 9_000,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 40_000,
        }];
        let mut crossed_up = base.clone();
        crossed_up[0].loss_short_ppm = 110_000; // +20k ppm (< 30k delta thr) but crosses 100k upward!
        let cls_up = classify_lsa_change(&base, &crossed_up);
        assert_eq!(cls_up, LsaChangeClass::RelayHealth);
        assert!(cls_up.is_exempt());

        // Downward crossing back to 60k ppm is routine Delta (not exempt).
        let mut crossed_down = crossed_up.clone();
        crossed_down[0].loss_short_ppm = 60_000;
        let cls_down = classify_lsa_change(&crossed_up, &crossed_down);
        assert_eq!(cls_down, LsaChangeClass::Delta);
        assert!(!cls_down.is_exempt());

        // Verify RelayHealth bypasses OriginationLimiter immediately after a prior send.
        let mut lim = veer_common::OriginationLimiter::new(2000, 4000);
        assert!(lim.poll(1_000, veer_common::OriginationTrigger::Delta).should_send());
        assert!(!lim.poll(1_200, veer_common::OriginationTrigger::Delta).should_send());
        assert!(lim.poll(1_200, veer_common::OriginationTrigger::Exempt).should_send());
    }
}
