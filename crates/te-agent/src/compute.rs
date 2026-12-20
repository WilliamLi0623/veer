// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::sbfd::SbfdSessionState;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;
use te_common::{AbstractPath, EdgeKey, EdgeLsaEntry, NodeId, ObjectiveKind};
use te_cspf::{
    solve_color10_cached, solve_color20_dense, solve_color30_cached, AntiFlapState, GraphEdge,
    SingleSourceCache, TopologyGraph,
};
use te_dataplane::{DesiredRoute, RouteKey};
use te_probe::gauge::{solve_gauge_warm, DirectedObservation, GaugeSolution, GaugeWarmState};
use tokio::net::UdpSocket;

pub(crate) struct PolicyRuntime {
    pub(crate) rule: te_common::PolicyRule,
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

pub(crate) struct SbfdRuntime {
    pub(crate) policy_indices: Vec<usize>, // P2-4: Deduplicated across policies sharing (endpoint, dst_ip, probe tables).
    pub(crate) dst_id: NodeId,
    pub(crate) dst_ip: std::net::Ipv4Addr,
    pub(crate) tx_pri: Arc<UdpSocket>,
    pub(crate) tx_bk: Arc<UdpSocket>,
    pub(crate) tx_pri_std: Arc<std::net::UdpSocket>,
    pub(crate) tx_bk_std: Arc<std::net::UdpSocket>,
    pub(crate) shared_tx_std: Option<Arc<std::net::UdpSocket>>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) pri_mark: u32,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) bk_mark: u32,
    pub(crate) state: Arc<std::sync::Mutex<SbfdSessionState>>,
    pub(crate) seq: u64,
    pub(crate) last_pri_gen: u64,
    pub(crate) last_bk_gen: u64,
    pub(crate) last_eval_deadline_ns: u64,
    pub(crate) backoff_until_ns: u64,
}

pub(crate) type ComputePolicySpec = (usize, NodeId, ObjectiveKind, usize, f64, Option<f64>, bool, bool);
pub(crate) type ComputeCandidate = (Option<AbstractPath>, Option<AbstractPath>, Option<AbstractPath>, bool);

pub(crate) struct ComputeReq {
    pub(crate) topology_gen: u64,
    pub(crate) my_id: NodeId,
    pub(crate) admin_down: BTreeSet<NodeId>,
    pub(crate) silent_down: BTreeSet<NodeId>,
    pub(crate) observations: BTreeMap<EdgeKey, DirectedObservation>,
    pub(crate) indep_rtts: BTreeMap<EdgeKey, i64>,
    pub(crate) policy_specs: Vec<ComputePolicySpec>,
    pub(crate) sbfd_pri_failed: Vec<bool>,
}

pub(crate) struct ComputeResp {
    pub(crate) topology_gen: u64,
    pub(crate) solution: Option<GaugeSolution>,
    pub(crate) graph: TopologyGraph,
    pub(crate) candidates: Vec<ComputeCandidate>,
    pub(crate) gauge_us: u64,
    pub(crate) cspf_us: u64,
}

pub(crate) fn run_compute_job(req: ComputeReq, warm: &mut GaugeWarmState) -> ComputeResp {
    let t_g = Instant::now();
    let solution = solve_gauge_warm(&req.observations, &req.indep_rtts, warm);
    let mut graph = TopologyGraph::new();
    if let Some(ref sol) = solution {
        graph.negative_cycle = sol.negative_cycle_detected;
        for (&k, e) in &sol.edges {
            let local_down = k.src == req.my_id
                && (req.admin_down.contains(&k.dst) || req.silent_down.contains(&k.dst));
            graph.insert_edge(
                k.src,
                k.dst,
                GraphEdge {
                    delay_ms: e.delay_ms,
                    jitter_ms: e.jitter_ms,
                    loss_ratio: e.loss_long,
                    rtt_ms: e.rtt_ms.unwrap_or(0.0),
                    capacity_mbps: e.capacity_mbps,
                    residual_mbps: e.residual_mbps,
                    effective_mtu: e.effective_mtu,
                    mtu_verified: e.mtu_verified,
                    link_down: e.link_down || local_down,
                },
            );
        }
    }
    let gauge_us = t_g.elapsed().as_micros() as u64;

    let t_c = Instant::now();
    let dg = graph.to_dense();
    let mut cache = SingleSourceCache::new();
    let mut candidates = Vec::with_capacity(req.policy_specs.len());
    for (idx, (_pidx, endpoint, obj, max_hops, max_loss, min_cap, use_res, emergency)) in
        req.policy_specs.iter().enumerate()
    {
        let pri_failed = req.sbfd_pri_failed.get(idx).copied().unwrap_or(false);
        let res = match obj {
            ObjectiveKind::MinLatency => match solve_color10_cached(
                &graph, &dg, &mut cache, req.my_id, *endpoint, *max_hops, *max_loss, *emergency,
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
        solution,
        graph,
        candidates,
        gauge_us,
        cspf_us,
    }
}

/// P2-3: Returns true if any adjacency entry changed enough to warrant an incremental LSA update.
/// Uses gauge-independent `baseline_offset_ns` (not `raw_offset_ns` which includes inter-host clock offset).
pub(crate) fn lsa_entries_changed(prev: &[EdgeLsaEntry], cur: &[EdgeLsaEntry]) -> bool {
    if prev.len() != cur.len() {
        return true;
    }
    for (a, b) in prev.iter().zip(cur.iter()) {
        if a.peer_id != b.peer_id
            || a.flags != b.flags
            || a.effective_mtu != b.effective_mtu
            || a.capacity_mbps_x10 != b.capacity_mbps_x10
        {
            return true;
        }
        if (a.baseline_offset_ns as i128 - b.baseline_offset_ns as i128).abs() >= 1_000_000 {
            return true;
        }
        // T1-1: Detect clock-free excursion shifts (`raw - baseline`) even when baseline is frozen.
        let prev_exc = a.raw_offset_ns as i128 - a.baseline_offset_ns as i128;
        let cur_exc = b.raw_offset_ns as i128 - b.baseline_offset_ns as i128;
        if (prev_exc - cur_exc).abs() >= 1_000_000 {
            return true;
        }
        if a.jitter_us.abs_diff(b.jitter_us) >= 500
            || a.residual_mbps_x10.abs_diff(b.residual_mbps_x10) >= 50
            || a.loss_long_ppm.abs_diff(b.loss_long_ppm) >= 5_000
            || a.loss_short_ppm.abs_diff(b.loss_short_ppm) >= 10_000
        {
            return true;
        }
    }
    false
}

pub(crate) struct UrgentLsaDamp {
    pub(crate) last_sent_ns: u64,
    pub(crate) backoff_s: u64,
}

pub(crate) fn eval_path_in_graph(path: &AbstractPath, g: &TopologyGraph, down_peers: &BTreeSet<NodeId>) -> Option<(f64, f64)> {
    if path.hops.len() < 2 || down_peers.contains(&path.hops[1]) {
        return None;
    }
    let mut cost = 0.0;
    let mut min_cap = f64::INFINITY;
    for w in path.hops.windows(2) {
        let e = g.edges.get(&EdgeKey::new(w[0], w[1]))?;
        if e.link_down {
            return None;
        }
        cost += e.color10_cost();
        if e.capacity_mbps < min_cap {
            min_cap = e.capacity_mbps;
        }
    }
    Some((cost, min_cap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use te_common::{Color, PolicyRule};
    use te_cspf::AntiFlapConfig;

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
}
