// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::sbfd::{PathMemory, SbfdSessionState};
use crate::transport_runtime::EdgeTransportAdjustment;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;
use veer_common::{AbstractPath, EdgeKey, EdgeLsaEntry, NodeId, ObjectiveKind};
use veer_cspf::{
    solve_color10_cached_mtu, solve_color10_cached_mtu_pen, solve_color20_cached_mtu,
    solve_color30_cached_mtu_pen, AntiFlapState, GraphEdge, Proposal, SingleSourceCache,
    SoftCapPenalty, TopologyGraph,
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
    /// Gate W1 P1-2: retry flag when `sync_probe_tables` fails so `path_gen` is only published
    /// after kernel probe tables actually reflect the new slot hops.
    pub(crate) pri_probe_dirty: bool,
    pub(crate) bk_probe_dirty: bool,
    pub(crate) using_backup: bool,
    pub(crate) last_desired: Option<DesiredRoute>,
    pub(crate) last_summary: String,
    pub(crate) last_route_mtu: u32,
    pub(crate) last_inner_mtu: u16,
    pub(crate) runtime_switches: u64,
    pub(crate) frozen: bool,
    pub(crate) degraded: bool,
    pub(crate) in_sync: bool,
    /// The kernel may have dropped the route with its device: the next audit writes it again.
    /// Kept apart from `in_sync`, which the L2 followers need to stay up.
    pub(crate) route_rewrite_due: bool,
    pub(crate) mtu_infeasible: bool,
    pub(crate) route_mtu_below_v6_min: bool,
    /// State of the policy's S-BFD session, once its worker runs.
    pub(crate) sbfd: Option<Arc<std::sync::Mutex<SbfdSessionState>>>,
}

impl PolicyRuntime {
    /// A route install has been read back: the kernel holds what the policy intends.
    pub(crate) fn note_route_verified(&mut self) {
        self.in_sync = true;
        self.route_rewrite_due = false;
    }

    /// `in_sync` as the route audit reads it: a route due for a rewrite counts as out of sync.
    pub(crate) fn audit_in_sync(&self) -> bool {
        self.in_sync && !self.route_rewrite_due
    }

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
        let on_bk = match (active_hops, bk_hops) {
            (Some(act), Some(bk)) => act == bk && pri_hops != Some(act),
            _ => false,
        };
        // Slot 1 may be proving another path while traffic is still on the detour.
        self.using_backup = on_bk || self.on_detour();
    }

    /// Traffic is avoiding the paths S-BFD remembers as failed.
    fn on_detour(&self) -> bool {
        let (Some(sbfd), Some(act)) = (&self.sbfd, &self.sm.active) else {
            return false;
        };
        let st = sbfd.lock().unwrap_or_else(|e| e.into_inner());
        st.primary_failed() && !st.failed.contains(&act.hops)
    }

    /// The failed-path memory of the policy's S-BFD session, read live; `None` while it is empty.
    pub(crate) fn path_memory(&self, now_ns: u64, bk_timeout_ns: u64) -> Option<PathMemory> {
        let mut st = self
            .sbfd
            .as_ref()?
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.path_memory(now_ns, bk_timeout_ns)
    }

    /// The S-BFD worker is installing a failover, or has one this loop has not committed yet.
    pub(crate) fn sbfd_install_pending(&self) -> bool {
        let lock = |s: &Arc<std::sync::Mutex<SbfdSessionState>>| {
            s.lock()
                .unwrap_or_else(|e| e.into_inner())
                .install_pending()
        };
        self.sbfd.as_ref().is_some_and(lock)
    }

    /// The route audit leaves the route to the S-BFD worker: it is installing a failover, has one
    /// this loop has not committed yet, or is to try again one off the active path that failed to
    /// install and may have written the backup's route already.
    pub(crate) fn sbfd_holds_route(&self) -> bool {
        let Some(sbfd) = &self.sbfd else {
            return false;
        };
        let st = sbfd.lock().unwrap_or_else(|e| e.into_inner());
        // A verdict is about the path slot 0 probes, so a policy on another one is not held.
        let judged = || {
            self.sm
                .active
                .as_ref()
                .is_some_and(|a| a.hops == st.pri_hops)
        };
        st.install_pending() || (st.failed_verdict_pending() && judged())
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
    /// Hop lists the probe tables of those generations hold.
    pub(crate) pri_hops: Vec<NodeId>,
    pub(crate) bk_hops: Vec<NodeId>,
    pub(crate) nf_frozen: bool,
    /// A probe table is being repaired, so a failover verdict is held rather than acted on.
    pub(crate) probe_dirty: bool,
    /// No policy of the session has an active path yet.
    pub(crate) nothing_installed: bool,
    pub(crate) failover_targets: Vec<SbfdPolicyBackupPlan>,
}

pub(crate) struct SbfdSessionHandle {
    pub(crate) policy_indices: Vec<usize>,
    pub(crate) state: Arc<std::sync::Mutex<SbfdSessionState>>,
    pub(crate) plan: Arc<std::sync::Mutex<SbfdSessionPlan>>,
}

pub(crate) struct SbfdFailoverNotice {
    /// The session whose worker did the install, to be acknowledged once it is committed.
    pub(crate) session: Arc<std::sync::Mutex<SbfdSessionState>>,
    pub(crate) mono_s: u64,
    /// Event reason of the verdict.
    pub(crate) reason: &'static str,
    pub(crate) committed: Vec<(usize, Vec<NodeId>, f64, AbstractPath, DesiredRoute, String)>,
    pub(crate) apply_errors: u64,
    pub(crate) verify_errors: u64,
    pub(crate) proof_age_ms: Option<f64>,
    pub(crate) evidence_wait_ms: Option<f64>,
    pub(crate) install_ms: Option<f64>,
    pub(crate) detection_ms: Option<f64>,
    pub(crate) primary_replies_during_evidence_wait: Option<u64>,
}

pub(crate) type ComputePolicySpec = (
    usize,
    NodeId,
    ObjectiveKind,
    usize,
    f64,
    Option<f64>,
    Option<f64>, // H21: low_capacity_penalty_ms
    bool,
    u16,
    Option<Vec<NodeId>>,
    Option<Vec<NodeId>>, // previous Color 30 backup slot hops for R3 backup-slot hysteresis
);
pub(crate) type ComputeCandidate = (
    Option<AbstractPath>,
    Option<AbstractPath>,
    Option<AbstractPath>,
    bool,
    bool, // true iff cand is None solely due to hard min_path_mtu (unconstrained path exists)
);

/// Computes the hard required underlay MTU threshold `min_path_mtu + backend.real_overhead(max_hops)`
/// for a policy (`0` when unconstrained, `F3`).
#[inline]
pub(crate) fn required_underlay_mtu_for_policy(
    rule: &veer_common::PolicyRule,
    default_backend: veer_common::DataplaneKind,
) -> u16 {
    let Some(min_inner) = rule.min_path_mtu else {
        return 0;
    };
    let backend = veer_dataplane::create_backend(rule.backend.unwrap_or(default_backend));
    min_inner.saturating_add(backend.real_overhead(backend.max_hops()))
}

pub(crate) struct ComputeReq {
    pub(crate) topology_gen: u64,
    pub(crate) stats_tick_gen: u64,
    pub(crate) now_ns: i64,
    pub(crate) my_id: NodeId,
    pub(crate) reset_nodes: Vec<NodeId>,
    pub(crate) admin_down: BTreeSet<NodeId>,
    pub(crate) silent_down: BTreeSet<NodeId>,
    pub(crate) observations: Arc<BTreeMap<EdgeKey, DirectedObservation>>,
    pub(crate) indep_rtts: Arc<BTreeMap<EdgeKey, i64>>,
    pub(crate) transport_adjustments: BTreeMap<EdgeKey, EdgeTransportAdjustment>,
    /// H13: Per-first-hop outgoing utilization ratio `u = tx_mbps / capacity_mbps`.
    pub(crate) local_out_util: BTreeMap<NodeId, f64>,
    pub(crate) policy_specs: Vec<ComputePolicySpec>,
    pub(crate) hyst_abs_ms: f64,
    pub(crate) hyst_rtt_pct: f64,
}

pub(crate) struct ComputeResp {
    pub(crate) topology_gen: u64,
    pub(crate) stats_tick_gen: u64,
    pub(crate) solution: Option<Arc<GaugeSolution>>,
    pub(crate) graph: TopologyGraph,
    /// H13/H14: Optional scoped re-optimization graph (only allocated when H13 self-load
    /// clamping or H14 scoped neg-cycle pruning actually diverges from `graph`).
    pub(crate) reopt_graph: Option<TopologyGraph>,
    pub(crate) self_load_compensated_edges: usize,
    pub(crate) local_uplink_congested: bool,
    pub(crate) candidates: Vec<ComputeCandidate>,
    pub(crate) gauge_us: u64,
    pub(crate) cspf_us: u64,
}

impl ComputeResp {
    #[inline]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn effective_reopt_graph(&self) -> &TopologyGraph {
        self.reopt_graph.as_ref().unwrap_or(&self.graph)
    }
}

/// Minimum short-window loss ratio on a local outgoing edge that counts toward shared-fate
/// local uplink saturation detection.
const UPLINK_CONGESTION_LOSS_THR: f64 = 0.05;

/// Computes effective CSPF edge loss from short (100-pkt / ~10 s) and long (1000-pkt / ~100 s)
/// loss windows: `min(loss_long, 2 * loss_short + 0.005)`.
///
/// - Steady loss (`>= 3%`) stays pruned even when a 100-pkt short window fluctuates down to 1 drop
///   (`2 * 0.01 + 0.005 = 0.025 > 0.02`), eliminating the 19.5% binomial low-bias flap (Opus W3 P2-5).
/// - Single-packet glitches stay damped by `loss_long`.
/// - Brief uplink saturation bursts clear within ~10 s once `loss_short` drops to `0%`
///   (`min(0.04, 0.005) = 0.005 <= 0.02`) instead of poisoning the 100 s long window.
/// - Non-finite `loss_short` safely falls back to `loss_long` (never hides real loss).
#[inline]
pub(crate) fn effective_cspf_loss(loss_short: f64, loss_long: f64) -> f64 {
    let ll = if loss_long.is_finite() {
        loss_long.clamp(0.0, 1.0)
    } else {
        0.0
    };
    if !loss_short.is_finite() {
        return ll;
    }
    let ls = loss_short.clamp(0.0, 1.0);
    ll.min(ls * 2.0 + 0.005)
}

/// Builds the authoritative hard-down peer set (`local_admin_down ∪ remote_iface_down ∪ long_silent`).
/// Peers in this set are NEVER unmasked by the local uplink congestion guard and NEVER counted
/// toward `total_admin_up` (fixes Opus W3 P1-2 & P1-3).
pub(crate) fn collect_hard_down_peers(
    my_id: NodeId,
    adjs: &[veer_common::AdjConfig],
    lsa_db: &veer_probe::lsa::LsaDb,
    local_admin_down: &BTreeSet<NodeId>,
    silent_since_ns: &BTreeMap<NodeId, i64>,
    now_ns: i64,
    long_silent_thr_ns: i64,
) -> BTreeSet<NodeId> {
    let mut hard = local_admin_down.clone();
    for adj in adjs {
        let pid = adj.peer_id;
        if lsa_db
            .latest_entry(pid, my_id)
            .is_some_and(|e| (e.flags & veer_common::LSA_FLAG_IFACE_DOWN) != 0)
        {
            hard.insert(pid);
        }
    }
    for (&pid, &since) in silent_since_ns {
        if now_ns.saturating_sub(since) >= long_silent_thr_ns {
            hard.insert(pid);
        }
    }
    hard
}

/// How long past the silence threshold (350 ms at the default probe interval) a peer can be held
/// back by [`declare_silent_peers`], so silence is declared after about 1 s at the latest.
const ONSET_DEFER_NS: i64 = 650_000_000;

/// How long arriving data can keep a probe-silent peer from being declared down. Equal to the
/// long-silence limit at the default probe interval, after which the peer is hard-down anyway.
const DATA_ALIVE_DEFER_NS: i64 = 2_000_000_000;

/// Decides which probe-silent peers count as down. `loss_short` averages 100 probes, so the
/// congestion detectors miss the first seconds of a saturating transfer. A newly silent peer is
/// therefore held back for up to `ONSET_DEFER_NS` while at least 2 peers still being heard have also
/// just started losing probes on their reference transport and, with the silent ones, make up a
/// third of the live peers.
/// A peer in `data_alive` still delivers data although its probes are lost, which the far end of a
/// saturated access link sees on one peer only; it is held back for up to `DATA_ALIVE_DEFER_NS`.
/// Peers in `declared` (the previous result) are never held back again.
#[allow(clippy::too_many_arguments)]
pub(crate) fn declare_silent_peers(
    adjs: &[veer_common::AdjConfig],
    incoming: &BTreeMap<(NodeId, veer_common::TransportId), veer_probe::stats::IncomingEdgeStats>,
    ref_tx_of: impl Fn(NodeId) -> veer_common::TransportId,
    probe_silent: &BTreeSet<NodeId>,
    data_alive: &BTreeSet<NodeId>,
    silent_since_ns: &BTreeMap<NodeId, i64>,
    declared: &BTreeSet<NodeId>,
    admin_down: &BTreeSet<NodeId>,
    now_ns: i64,
) -> BTreeSet<NodeId> {
    if probe_silent.is_subset(declared) {
        return probe_silent.clone();
    }
    let mut live = 0usize;
    let mut silent = 0usize;
    let mut lossy = 0usize;
    for adj in adjs {
        let pid = adj.peer_id;
        // Neither do long-dead peers say anything about congestion now.
        let long_dead = silent_since_ns
            .get(&pid)
            .is_some_and(|&t| now_ns.saturating_sub(t) >= DATA_ALIVE_DEFER_NS);
        if admin_down.contains(&pid) || long_dead {
            continue;
        }
        live += 1;
        if probe_silent.contains(&pid) {
            silent += 1;
        } else if incoming
            .get(&(pid, ref_tx_of(pid)))
            .is_some_and(|st| st.has_fresh_loss(now_ns))
        {
            lossy += 1;
        }
    }
    let shared_onset = lossy >= 2 && (lossy + silent) * 3 >= live;
    probe_silent
        .iter()
        .copied()
        .filter(|pid| {
            let since = silent_since_ns.get(pid).copied().unwrap_or(now_ns);
            let silent_for = now_ns.saturating_sub(since);
            declared.contains(pid)
                || !(shared_onset && silent_for < ONSET_DEFER_NS
                    || data_alive.contains(pid) && silent_for < DATA_ALIVE_DEFER_NS)
        })
        .collect()
}

/// When to re-run the silence check for peers it has seen but not yet acted on (held back by
/// [`declare_silent_peers`] or by the congestion guard, or first seen by the 1 s tick). They are
/// already `link_down`, so they have no silence deadline of their own.
pub(crate) fn silent_recheck_deadline(
    silent_since_ns: &BTreeMap<NodeId, i64>,
    acted_on: &BTreeSet<NodeId>,
    now_ns: i64,
) -> Option<i64> {
    silent_since_ns
        .keys()
        .any(|pid| !acted_on.contains(pid))
        .then(|| now_ns.saturating_add(100_000_000))
}

/// Updates the silent peers this node originates as `LSA_FLAG_LINK_DOWN`. Under shared-fate local
/// congestion a probe-silent peer is not originated until it is `hard_down`: remote nodes cannot see
/// this node's congestion and would move their traffic to a detour at once. That takes loss on at
/// least 2 peers still being heard: with 3 or 4 peers a single lossy link is enough for the local
/// guard, but must not hide a one-way failure that only this node can see. A peer stays in the set
/// until it is heard again, so a flickering congestion verdict cannot make the flag flap.
pub(crate) fn update_advertised_silent(
    advertised: &mut BTreeSet<NodeId>,
    silent_down: &BTreeSet<NodeId>,
    hard_down: &BTreeSet<NodeId>,
    evidence: UplinkEvidence,
) {
    let congested = evidence.congested() && evidence.alive_lossy >= 2;
    advertised.retain(|pid| silent_down.contains(pid));
    advertised.extend(
        silent_down
            .iter()
            .filter(|pid| !congested || hard_down.contains(pid)),
    );
}

const LSA_DOWN_FLAGS: u16 = veer_common::LSA_FLAG_LINK_DOWN | veer_common::LSA_FLAG_IFACE_DOWN;

/// Rewrites the down flags of an origination from the current down sets, so an urgent re-send
/// keeps every peer that is still down and drops any that has recovered. Carrier or admin down
/// (`iface_down`) sets both flags and prunes both directions; probe silence (`link_down`) must only
/// ever set `LINK_DOWN`.
pub(crate) fn stamp_down_flags(
    entries: &mut [EdgeLsaEntry],
    iface_down: &BTreeSet<NodeId>,
    link_down: &BTreeSet<NodeId>,
) {
    for e in entries {
        e.flags &= !LSA_DOWN_FLAGS;
        if iface_down.contains(&e.peer_id) {
            e.flags |= LSA_DOWN_FLAGS;
        } else if link_down.contains(&e.peer_id) {
            e.flags |= veer_common::LSA_FLAG_LINK_DOWN;
        }
    }
}

/// Peers that `entries` advertises as down.
pub(crate) fn down_flagged_peers(entries: &[EdgeLsaEntry]) -> impl Iterator<Item = NodeId> + '_ {
    entries
        .iter()
        .filter(|e| (e.flags & LSA_DOWN_FLAGS) != 0)
        .map(|e| e.peer_id)
}

/// True when a peer flagged down by an urgent frame is no longer down in `entries`. A flap shorter
/// than one tick never reaches the last periodic origination, so comparing against that cannot see
/// the recovery and only this check gets the flag withdrawn promptly.
pub(crate) fn urgent_flag_retracted(
    urgent_flagged: &BTreeSet<NodeId>,
    entries: &[EdgeLsaEntry],
) -> bool {
    let still_down: BTreeSet<NodeId> = down_flagged_peers(entries).collect();
    !urgent_flagged.is_subset(&still_down)
}

/// Detects shared-fate local uplink congestion directly from raw `DirectedObservation`s
/// (BEFORE `solve_gauge_warm_at` filters out `link_down` pairs):
/// returns `true` when at least 3 non-hard-down local peers exist, at least 2 of them
/// (covering `>= 50%`) simultaneously show `silent_down`, `link_down`, or `loss_short >= 5%`,
/// AND at least 1 of those peers is alive-and-lossy (`!silent_down && !link_down && loss_short >= 5%`).
///
/// Single-link failures, small 2-peer topologies, local/remote carrier `IFACE_DOWN` (`hard_down`),
/// long-dead peers (`hard_down`), and simultaneous dark crashes (`alive_lossy == 0`) never trigger.
pub(crate) fn detect_local_uplink_congestion_obs(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    my_id: NodeId,
    hard_down: &BTreeSet<NodeId>,
    silent_down: &BTreeSet<NodeId>,
) -> bool {
    let mut local_peers: BTreeSet<NodeId> = BTreeSet::new();
    for &k in observations.keys() {
        if k.src == my_id && k.dst != my_id && !hard_down.contains(&k.dst) {
            local_peers.insert(k.dst);
        } else if k.dst == my_id && k.src != my_id && !hard_down.contains(&k.src) {
            local_peers.insert(k.src);
        }
    }
    for &pid in silent_down {
        if pid != my_id && !hard_down.contains(&pid) {
            local_peers.insert(pid);
        }
    }
    let total_admin_up = local_peers.len();
    if total_admin_up < 3 {
        return false;
    }
    let mut congested = 0usize;
    let mut alive_lossy = 0usize;
    for pid in local_peers {
        let out_obs = observations.get(&EdgeKey::new(my_id, pid));
        let in_obs = observations.get(&EdgeKey::new(pid, my_id));
        let is_silent = silent_down.contains(&pid);
        let any_down = is_silent
            || out_obs.is_some_and(|o| o.link_down)
            || in_obs.is_some_and(|o| o.link_down);
        let any_lossy = out_obs.is_some_and(|o| o.loss_short >= UPLINK_CONGESTION_LOSS_THR)
            || in_obs.is_some_and(|o| o.loss_short >= UPLINK_CONGESTION_LOSS_THR);
        if any_down || any_lossy {
            congested += 1;
            if !any_down && any_lossy {
                alive_lossy += 1;
            }
        }
    }
    congested >= 2 && alive_lossy >= 1 && congested.saturating_mul(2) >= total_admin_up
}

/// Clears transient probe-timeout `link_down` flags on non-`hard_down` local edges when
/// shared-fate local uplink congestion is active so `solve_gauge_warm_at` does not drop
/// otherwise live local pairs before CSPF graph construction.
pub(crate) fn mask_local_congestion_down_obs(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    my_id: NodeId,
    hard_down: &BTreeSet<NodeId>,
) -> BTreeMap<EdgeKey, DirectedObservation> {
    let mut masked = observations.clone();
    for (&k, obs) in &mut masked {
        if (k.src == my_id && !hard_down.contains(&k.dst))
            || (k.dst == my_id && !hard_down.contains(&k.src))
        {
            obs.link_down = false;
        }
    }
    masked
}

/// Peer counts behind the live shared-fate congestion verdict.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct UplinkEvidence {
    total: usize,
    affected: usize,
    alive_lossy: usize,
}

impl UplinkEvidence {
    pub(crate) fn congested(self) -> bool {
        self.total >= 3
            && self.affected >= 2
            && self.alive_lossy >= 1
            && self.affected.saturating_mul(2) >= self.total
    }
}

/// Live zero-lag shared-fate local uplink congestion detector used on `probe_tick` and urgent
/// `EdgeLsa` RX (`rx.rs`), inspecting live `LsaDb` short-window loss / `LINK_DOWN` reports for
/// `(my_id -> peer)` and ONLY the reference transport `ref_tx_of(peer)` in `IncomingEdgeStats`
/// (Opus W3 P1-2, P1-3, P2-9).
#[allow(clippy::too_many_arguments)]
pub(crate) fn detect_local_uplink_congestion_live(
    my_id: NodeId,
    adjs: &[veer_common::AdjConfig],
    lsa_db: &veer_probe::lsa::LsaDb,
    incoming: &BTreeMap<(NodeId, veer_common::TransportId), veer_probe::stats::IncomingEdgeStats>,
    ref_tx_of: impl Fn(NodeId) -> veer_common::TransportId,
    hard_down: &BTreeSet<NodeId>,
    silent_down: &BTreeSet<NodeId>,
    extra_congested_peer: Option<NodeId>,
) -> bool {
    local_uplink_evidence(
        my_id,
        adjs,
        lsa_db,
        incoming,
        ref_tx_of,
        hard_down,
        silent_down,
        extra_congested_peer,
    )
    .congested()
}

/// The counts behind [`detect_local_uplink_congestion_live`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn local_uplink_evidence(
    my_id: NodeId,
    adjs: &[veer_common::AdjConfig],
    lsa_db: &veer_probe::lsa::LsaDb,
    incoming: &BTreeMap<(NodeId, veer_common::TransportId), veer_probe::stats::IncomingEdgeStats>,
    ref_tx_of: impl Fn(NodeId) -> veer_common::TransportId,
    hard_down: &BTreeSet<NodeId>,
    silent_down: &BTreeSet<NodeId>,
    extra_congested_peer: Option<NodeId>,
) -> UplinkEvidence {
    const LOSS_SHORT_PPM_THR: u32 = 50_000; // 5%
    let mut total_admin_up = 0usize;
    let mut congested = 0usize;
    let mut alive_lossy = 0usize;
    for adj in adjs {
        let pid = adj.peer_id;
        if hard_down.contains(&pid) {
            continue;
        }
        total_admin_up += 1;
        let remote_entry = lsa_db.latest_entry(pid, my_id);
        let remote_down =
            remote_entry.is_some_and(|e| (e.flags & veer_common::LSA_FLAG_LINK_DOWN) != 0);
        let remote_lossy = remote_entry.is_some_and(|e| e.loss_short_ppm >= LOSS_SHORT_PPM_THR);
        let ref_st = incoming.get(&(pid, ref_tx_of(pid)));
        let local_down = ref_st.is_some_and(|st| st.link_down);
        let local_lossy = ref_st.is_some_and(|st| st.loss_short() >= UPLINK_CONGESTION_LOSS_THR);
        let any_down = silent_down.contains(&pid)
            || extra_congested_peer == Some(pid)
            || remote_down
            || local_down;
        let any_lossy = remote_lossy || local_lossy;
        if any_down || any_lossy {
            congested += 1;
            if !any_down && any_lossy {
                alive_lossy += 1;
            }
        }
    }
    UplinkEvidence {
        total: total_admin_up,
        affected: congested,
        alive_lossy,
    }
}

/// Shared CSPF graph builder used by both offloaded (`veer-compute`) and inline paths (H5).
/// Applies the symmetric sub-ms negative-RTT guard, multi-transport adjustments with `is_finite`
/// / clamp guards, fast post-burst loss recovery (`effective_cspf_loss`), and local-down peer
/// pruning (keeping non-`admin_down` local outgoing links alive under shared-fate local uplink
/// congestion so saturated uplinks do not trigger instant failover onto low-capacity backups).
pub(crate) fn build_cspf_graph(
    sol: &GaugeSolution,
    transport_adjustments: &BTreeMap<EdgeKey, EdgeTransportAdjustment>,
    my_id: NodeId,
    admin_down: &BTreeSet<NodeId>,
    silent_down: &BTreeSet<NodeId>,
    local_uplink_congested: bool,
) -> TopologyGraph {
    let mut graph = TopologyGraph::new();
    graph.negative_cycle = sol.negative_cycle_detected;
    for (&k, e) in &sol.edges {
        let is_local_out = k.src == my_id;
        let is_admin_down = is_local_out && admin_down.contains(&k.dst);
        let is_silent_down = is_local_out && silent_down.contains(&k.dst);
        let link_down = if is_admin_down {
            true
        } else if is_local_out && local_uplink_congested {
            false
        } else {
            e.link_down || is_silent_down
        };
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
                if adj.jitter_ms.is_finite() {
                    adj.jitter_ms.max(0.0)
                } else {
                    e.jitter_ms
                },
                effective_cspf_loss(
                    if adj.loss_short.is_finite() {
                        adj.loss_short
                    } else {
                        e.loss_short
                    },
                    if adj.loss_long.is_finite() {
                        adj.loss_long
                    } else {
                        e.loss_long
                    },
                ),
            ),
            _ => (
                base_delay_ms,
                e.jitter_ms,
                effective_cspf_loss(e.loss_short, e.loss_long),
            ),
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
                link_down,
            },
        );
    }
    graph
}

/// Maximum self-load queueing compensation (ms) under H13 (`u >= 0.7`), capped so genuine severe
/// degradations under load (such as S3 `+80 ms`) are never masked.
pub(crate) const SELF_LOAD_UTIL_CLAMP_THR: f64 = 0.7;
pub(crate) const SELF_LOAD_UTIL_JITTER_THR: f64 = 0.5;
pub(crate) const SELF_LOAD_MAX_COMP_MS: f64 = 20.0;

/// H14: `base` without any edge touching the negative-cycle nodes `c`.
fn prune_nodes(base: &TopologyGraph, c: &BTreeSet<NodeId>) -> TopologyGraph {
    let mut g = base.clone();
    g.edges
        .retain(|k, _| !c.contains(&k.src) && !c.contains(&k.dst));
    g.negative_cycle = false;
    g
}

/// H13 + H14: Builds a scoped copy of `base_graph` for non-failover re-optimization:
/// - **H14**: when `sol.scoped_negative_cycle_nodes == Some(C)`, prunes all edges incident to `C`
///   and clears `negative_cycle = false` so unaffected policies optimize on real directed delays
///   (never unit cost!).
/// - **H13**: for local outgoing edges `(my_id -> peer)` with utilization `u >= 0.7`, clamps
///   `delay_ms` down toward `(baseline_delay_ms + adj_delta_ms).max(0.05) + jitter_ms` (Gate W3
///   P2-8: accounts for active non-reference transport delta and floors baseline at 0.05 ms,
///   capped by `SELF_LOAD_MAX_COMP_MS` so genuine severe degradations under load are never hidden).
///
/// NEVER used for failover (`emergency == true`) or current-path validity checks.
/// O(d) fast-path variant of [`build_reopt_cspf_graph`] that avoids cloning `base_graph`
/// whenever neither H14 scoped negative-cycle pruning nor H13 self-load clamping applies
/// (or when `build_graph == false`, e.g., when no policies are configured).
pub(crate) fn build_reopt_cspf_graph_opt(
    base_graph: &TopologyGraph,
    sol: Option<&GaugeSolution>,
    transport_adjustments: &BTreeMap<EdgeKey, EdgeTransportAdjustment>,
    my_id: NodeId,
    local_out_util: &BTreeMap<NodeId, f64>,
    build_graph: bool,
) -> (Option<TopologyGraph>, usize) {
    let c_nodes = sol.and_then(|s| s.scoped_negative_cycle_nodes.as_ref());
    let mut clamped: Vec<(EdgeKey, f64)> = Vec::new();
    if let Some(s) = sol {
        for (&dst, &u) in local_out_util {
            if !(u.is_finite() && u >= SELF_LOAD_UTIL_CLAMP_THR) {
                continue;
            }
            if c_nodes.is_some_and(|c| c.contains(&my_id) || c.contains(&dst)) {
                continue;
            }
            let k = EdgeKey::new(my_id, dst);
            let (Some(e), Some(se)) = (base_graph.edges.get(&k), s.edges.get(&k)) else {
                continue;
            };
            let adj_delta = transport_adjustments
                .get(&k)
                .filter(|a| a.delta_ms.is_finite())
                .map(|a| a.delta_ms.clamp(-10_000.0, 10_000.0))
                .unwrap_or(0.0);
            let target = (se.baseline_delay_ms + adj_delta).max(0.05) + e.jitter_ms.max(0.0);
            let capped_target = target.max(e.delay_ms - SELF_LOAD_MAX_COMP_MS);
            if capped_target < e.delay_ms - 1e-6 {
                clamped.push((k, capped_target));
            }
        }
    }
    let compensated = clamped.len();
    if !build_graph || (c_nodes.is_none() && compensated == 0) {
        return (None, compensated);
    }
    let mut g = match c_nodes {
        Some(c) => prune_nodes(base_graph, c),
        None => base_graph.clone(),
    };
    for (k, new_delay) in clamped {
        if let Some(e) = g.edges.get_mut(&k) {
            e.delay_ms = new_delay;
        }
    }
    (Some(g), compensated)
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn build_reopt_cspf_graph(
    base_graph: &TopologyGraph,
    sol: Option<&GaugeSolution>,
    transport_adjustments: &BTreeMap<EdgeKey, EdgeTransportAdjustment>,
    my_id: NodeId,
    local_out_util: &BTreeMap<NodeId, f64>,
) -> (TopologyGraph, usize) {
    let (opt, compensated) = build_reopt_cspf_graph_opt(
        base_graph,
        sol,
        transport_adjustments,
        my_id,
        local_out_util,
        true,
    );
    (opt.unwrap_or_else(|| base_graph.clone()), compensated)
}

/// Gate W3 P1-2: Returns `true` if a non-failover solve must use the unmodified `base_graph`
/// rather than the H14-pruned `reopt_graph` (frozen on `C`, or initial install when
/// headend/endpoint is in `C`), keeping initial installs working and keeping Color 30 S-BFD slots
/// armed! Failover goes through [`solve_failover`].
#[inline]
fn should_use_base_graph_for_policy(
    neg_frozen: bool,
    active_hops: Option<&[NodeId]>,
    my_id: NodeId,
    endpoint: NodeId,
    sol: Option<&GaugeSolution>,
) -> bool {
    if neg_frozen {
        return true;
    }
    active_hops.is_none()
        && sol
            .and_then(|s| s.scoped_negative_cycle_nodes.as_ref())
            .is_some_and(|c| c.contains(&my_id) || c.contains(&endpoint))
}

/// Gate W3 P2-12: Constructs an active `SoftCapPenalty` ONLY for `MinLatency` and `DisjointPair`
/// so `WidestPath` active-path costs always match Color 20 candidate costs.
#[inline]
pub(crate) fn soft_cap_penalty_for_objective(
    objective: ObjectiveKind,
    min_capacity_mbps: Option<f64>,
    low_capacity_penalty_ms: Option<f64>,
) -> SoftCapPenalty {
    if matches!(
        objective,
        ObjectiveKind::MinLatency | ObjectiveKind::DisjointPair
    ) {
        SoftCapPenalty::from_options(min_capacity_mbps, low_capacity_penalty_ms)
    } else {
        SoftCapPenalty::NONE
    }
}

/// H14: Returns whether a policy with active path `active_hops` is frozen by a negative cycle.
#[inline]
pub(crate) fn is_policy_neg_frozen(
    sol: Option<&GaugeSolution>,
    graph_neg_cycle: bool,
    active_hops: Option<&[NodeId]>,
) -> bool {
    match sol {
        Some(s) => s.is_path_frozen_by_negative_cycle(active_hops),
        None => graph_neg_cycle,
    }
}

/// PR 3b (R3) + Gate W1 (P1-4, P2-2, P2-3): Stabilizes the Color 30 S-BFD backup slot against
/// minor WAN jitter. Keeps `prev_bk_hops` while it remains valid in `graph` (within `max_hops`,
/// meeting `req_mtu` and `max_loss`), is disjoint from `pri_hops` (node-disjoint when
/// `node_disjoint` is true, always link-disjoint in both directions), and is not beaten by `fresh_bk` by
/// more than `max(hyst_abs_ms, prev_rtt_ms * hyst_rtt_pct)` using matching `color10_cost()` units.
/// A `fresh_bk` filled from the unpruned graph (`backup_from_base`) never displaces it on cost.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn stabilize_backup_slot_path(
    graph: &TopologyGraph,
    pri_hops: &[NodeId],
    prev_bk_hops: Option<&[NodeId]>,
    fresh_bk: Option<AbstractPath>,
    max_hops: usize,
    node_disjoint: bool,
    req_mtu: u16,
    max_loss: f64,
    hyst_abs_ms: f64,
    hyst_rtt_pct: f64,
) -> Option<AbstractPath> {
    stabilize_backup_slot_path_pen(
        graph,
        graph,
        pri_hops,
        prev_bk_hops,
        fresh_bk,
        max_hops,
        node_disjoint,
        req_mtu,
        max_loss,
        hyst_abs_ms,
        hyst_rtt_pct,
        SoftCapPenalty::NONE,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stabilize_backup_slot_path_pen(
    liveness_graph: &TopologyGraph,
    cost_graph: &TopologyGraph,
    pri_hops: &[NodeId],
    prev_bk_hops: Option<&[NodeId]>,
    fresh_bk: Option<AbstractPath>,
    max_hops: usize,
    node_disjoint: bool,
    req_mtu: u16,
    max_loss: f64,
    hyst_abs_ms: f64,
    hyst_rtt_pct: f64,
    cap_pen: SoftCapPenalty,
    backup_from_base: bool,
) -> Option<AbstractPath> {
    let Some(prev_hops) = prev_bk_hops else {
        return fresh_bk;
    };
    if prev_hops.len() < 2
        || pri_hops.len() < 2
        || prev_hops.len().saturating_sub(1) > max_hops
        || prev_hops.first() != pri_hops.first()
        || prev_hops.last() != pri_hops.last()
    {
        return fresh_bk;
    }
    // Disjointness check: skip intermediate-node test when fresh pair is only edge-disjoint (P2-3).
    if node_disjoint {
        let pri_inner = &pri_hops[1..pri_hops.len() - 1];
        if prev_hops[1..prev_hops.len() - 1]
            .iter()
            .any(|h| pri_inner.contains(h))
        {
            return fresh_bk;
        }
    }
    for bw in prev_hops.windows(2) {
        if pri_hops
            .windows(2)
            .any(|pw| (pw[0] == bw[0] && pw[1] == bw[1]) || (pw[0] == bw[1] && pw[1] == bw[0]))
        {
            return fresh_bk;
        }
    }
    // Gate W3 P1-2: Validate per-edge liveness, loss ratio, and hard MTU constraints against the
    // unmodified `liveness_graph` so an unaffected policy's existing backup crossing `C` is not
    // falsely disarmed by H14 pruning, then summarize cost on `cost_graph` (falling back to
    // `liveness_graph` if `prev_hops` crosses `C`).
    for w in prev_hops.windows(2) {
        let Some(e) = liveness_graph.edges.get(&EdgeKey::new(w[0], w[1])) else {
            return fresh_bk;
        };
        if e.link_down || e.loss_ratio > max_loss {
            return fresh_bk;
        }
        let eff_mtu = if e.mtu_verified {
            e.effective_mtu
        } else {
            1280
        };
        if req_mtu > 0 && eff_mtu < req_mtu {
            return fresh_bk;
        }
    }
    let prev_path = match cost_graph.summarize_path_with_penalty(prev_hops, cap_pen) {
        Some(p) => p,
        // A previous backup crossing `C` does not outlast a fresh one that needed no fill.
        None if fresh_bk.is_some() && !backup_from_base => return fresh_bk,
        None => match liveness_graph.summarize_path_with_penalty(prev_hops, cap_pen) {
            Some(p) => p,
            None => return fresh_bk,
        },
    };
    match fresh_bk {
        None => Some(prev_path),
        Some(fb) => {
            if fb.hops == prev_path.hops {
                return Some(fb);
            }
            // A filled backup was picked by hop count, so it never wins on cost.
            if backup_from_base {
                return Some(prev_path);
            }
            let margin = hyst_abs_ms.max(prev_path.path_rtt_ms * hyst_rtt_pct);
            if fb.cost_ms + margin < prev_path.cost_ms {
                Some(fb)
            } else {
                Some(prev_path)
            }
        }
    }
}

/// Gate W1 P1-3: Aligns Color 30 S-BFD `(pri_slot, bk_slot)` with the currently active traffic path.
/// When active traffic sits on `bk_slot` (because hysteresis kept the old primary while CSPF flipped
/// the pair by a small margin), swaps `(pri_slot, bk_slot)` so slot 0 monitors the live active path
/// and slot 1 holds the hot failover target, leaving CSPF `cand` unchanged. [`apply_path_memory`]
/// overrides the slots while a failed path is remembered.
pub(crate) fn align_color30_sbfd_slots(
    active: Option<AbstractPath>,
    pri_slot: Option<AbstractPath>,
    bk_slot: Option<AbstractPath>,
) -> (Option<AbstractPath>, Option<AbstractPath>) {
    if let Some(active) = active {
        if let (Some(pri), Some(bk)) = (&pri_slot, &bk_slot) {
            if active.hops == bk.hops && active.hops != pri.hops {
                return (Some(active), pri_slot);
            }
            if active.hops != pri.hops && active.hops != bk.hops {
                // Hysteresis can hold a path outside the fresh pair. Keep probing the actual
                // traffic path and use the fresh backup as the failover target.
                return (Some(active), bk_slot);
            }
        } else if bk_slot
            .as_ref()
            .or(pri_slot.as_ref())
            .is_some_and(|other| other.hops != active.hops)
        {
            // One fresh path only. It can vouch for the active path only if it is another one:
            // two slots on one path would give a verdict with nowhere to go.
            return (Some(active), bk_slot.or(pri_slot));
        }
    }
    (pri_slot, bk_slot)
}

/// Whether the two hop lists use a common link, in either direction.
fn shares_link(a: &[NodeId], b: &[NodeId]) -> bool {
    a.windows(2).any(|x| {
        b.windows(2)
            .any(|y| (x[0] == y[0] && x[1] == y[1]) || (x[0] == y[1] && x[1] == y[0]))
    })
}

fn is_remembered(mem: &PathMemory, hops: &[NodeId]) -> bool {
    mem.failed.iter().any(|f| f == hops)
}

fn touches_remembered(mem: &PathMemory, hops: &[NodeId]) -> bool {
    mem.failed.iter().any(|f| shares_link(f, hops))
}

/// The nodes inside the failed paths, any of which may be what failed.
fn failed_transit(mem: &PathMemory) -> BTreeSet<NodeId> {
    mem.failed
        .iter()
        .flat_map(|f| f.get(1..f.len().saturating_sub(1)).unwrap_or_default())
        .copied()
        .collect()
}

/// What [`apply_path_memory`] reads beyond the memory and the solve result.
pub(crate) struct PathView<'a> {
    pub(crate) graph: &'a TopologyGraph,
    /// Paths are costed here, falling back to `graph`.
    pub(crate) reopt_graph: &'a TopologyGraph,
    pub(crate) c_nodes: Option<&'a BTreeSet<NodeId>>,
    /// Emergency solve parameters of the policy.
    pub(crate) params: &'a SolveParams,
    pub(crate) down: &'a BTreeSet<NodeId>,
    pub(crate) active: Option<&'a AbstractPath>,
    pub(crate) cur_valid: bool,
    pub(crate) cur_cost: Option<f64>,
    pub(crate) hyst_abs_ms: f64,
    pub(crate) hyst_rtt_pct: f64,
    /// The local uplink is congested, so a probe's silence proves nothing about its path.
    pub(crate) congested: bool,
}

impl PathView<'_> {
    fn summarize(&self, hops: &[NodeId]) -> Option<AbstractPath> {
        let pen = self.params.cap_pen;
        self.reopt_graph
            .summarize_path_with_penalty(hops, pen)
            .or_else(|| self.graph.summarize_path_with_penalty(hops, pen))
    }

    /// `hops` as a path traffic may take now.
    fn usable(&self, hops: &[NodeId]) -> Option<AbstractPath> {
        let p = self.params;
        if hops.len() < 2 || hops.len() - 1 > p.max_hops {
            return None;
        }
        let path = self.summarize(hops)?;
        eval_path_in_graph_pen(
            &path,
            self.graph,
            self.down,
            p.use_residual_bw,
            p.req_mtu,
            p.cap_pen,
        )?;
        Some(path)
    }

    /// `hops` as a path slot 0 may probe: every link up. The MTU does not matter to a probe.
    fn probeable(&self, hops: &[NodeId]) -> Option<AbstractPath> {
        if hops.len() < 2
            || hops.len() - 1 > self.params.max_hops
            || self.down.contains(&hops[1])
            || self.graph.summarize_path(hops).is_none()
        {
            return None;
        }
        self.summarize(hops)
    }

    /// The graph without down first hops and without the links `drop` selects.
    fn pruned(&self, drop: impl Fn(&EdgeKey) -> bool) -> TopologyGraph {
        let mut g = self.graph.clone();
        g.edges
            .retain(|k, _| !(k.src == self.params.src && self.down.contains(&k.dst)) && !drop(k));
        g
    }

    fn solve_without(&self, drop: impl Fn(&EdgeKey) -> bool) -> Option<Vec<NodeId>> {
        let g = self.pruned(drop);
        let mut caches = SolveCaches::default();
        let solved = solve_failover(&g, self.c_nodes, &mut caches, self.params).1;
        solved.map(|s| s.primary.hops)
    }

    /// The cheapest path that follows `root` and then leaves every path of `skip` that starts with it.
    fn deviate(&self, root: &[NodeId], skip: &[&[NodeId]]) -> Option<Vec<NodeId>> {
        let (&node, before) = root.split_last()?;
        let taken = |k: &EdgeKey| {
            k.src == node
                && skip
                    .iter()
                    .any(|s| s.starts_with(root) && s.get(root.len()) == Some(&k.dst))
        };
        let g = self.pruned(|k| before.contains(&k.src) || before.contains(&k.dst) || taken(k));
        let max_hops = self
            .params
            .max_hops
            .checked_sub(before.len())
            .filter(|&h| h > 0)?;
        let spur = SolveParams {
            src: node,
            max_hops,
            objective: ObjectiveKind::MinLatency,
            ..*self.params
        };
        let mut caches = SolveCaches::default();
        let solved = solve_failover(&g, self.c_nodes, &mut caches, &spur).1?;
        Some(before.iter().copied().chain(solved.primary.hops).collect())
    }
}

/// The paths slot 1 has had nothing from, now or lately.
fn silent_paths(mem: &PathMemory) -> impl Iterator<Item = &[NodeId]> {
    let now =
        (mem.bk_silent && !mem.unanswered.contains(&mem.bk_hops)).then_some(mem.bk_hops.as_slice());
    mem.unanswered.iter().map(Vec::as_slice).chain(now)
}

/// How far down a path ranks: 0 clean, 1 shares a link or a transit node with a failed path, 2 a
/// failed path a probe hears again, 3 unanswered by slot 1 now or lately, 4 a failed path. A failed
/// path ranks low but is never removed.
fn path_rank(mem: &PathMemory, view: &PathView<'_>, hops: &[NodeId]) -> u8 {
    // The held, valid active path is not moved for silence alone.
    let held = || view.cur_valid && view.active.is_some_and(|a| a.hops == hops);
    if is_remembered(mem, hops) {
        let heard = (mem.probing == hops && (mem.pri_healthy || mem.pri_answering))
            || (mem.bk_hops == hops && mem.bk_alive);
        if heard {
            2
        } else {
            4
        }
    } else if silent_paths(mem).any(|s| s == hops) && !held() {
        3
    } else {
        let crosses =
            touches_remembered(mem, hops) || failed_transit(mem).iter().any(|n| hops.contains(n));
        u8::from(crosses)
    }
}

/// Whether a precomputed backup may take over on link down while paths are remembered.
pub(crate) fn backup_is_clean(mem: &PathMemory, view: &PathView<'_>, hops: &[NodeId]) -> bool {
    view.usable(hops).is_some() && path_rank(mem, view, hops) == 0
}

/// Every usable path the memory may steer to; on equal rank and cost the earlier one wins.
fn path_options(
    mem: &PathMemory,
    view: &PathView<'_>,
    known: [Option<&AbstractPath>; 3],
) -> Vec<AbstractPath> {
    let mut options: Vec<AbstractPath> = Vec::new();
    let offer = |options: &mut Vec<AbstractPath>, hops: &[NodeId]| {
        if !options.iter().any(|o| o.hops == hops) {
            options.extend(view.usable(hops));
        }
    };
    for p in view.active.into_iter().chain(known.into_iter().flatten()) {
        offer(&mut options, &p.hops);
    }
    offer(&mut options, &mem.bk_hops);
    let interior = failed_transit(mem);
    let failed_link = |k: &EdgeKey| touches_remembered(mem, &[k.src, k.dst]);
    let mut solves = vec![
        view.solve_without(|k| interior.contains(&k.src) || interior.contains(&k.dst)),
        view.solve_without(failed_link),
    ];
    let silent: Vec<&[NodeId]> = silent_paths(mem).collect();
    if !silent.is_empty() {
        let unheard = |k: &EdgeKey| silent.iter().any(|s| shares_link(s, &[k.src, k.dst]));
        solves.push(view.solve_without(|k| failed_link(k) || unheard(k)));
    }
    for hops in solves.into_iter().flatten() {
        offer(&mut options, &hops);
    }
    // Nothing clear of the failed paths: find the cheapest path that is none of them. It leaves
    // each of them at some node, so solve every such deviation (Yen).
    if !options.iter().any(|o| path_rank(mem, view, &o.hops) <= 1) {
        let skip: Vec<&[NodeId]> = mem.failed.iter().map(Vec::as_slice).chain(silent).collect();
        for path in &skip {
            for spur in 1..path.len() {
                if let Some(hops) = view.deviate(&path[..spur], &skip) {
                    offer(&mut options, &hops);
                }
            }
        }
    }
    for hops in &mem.failed {
        offer(&mut options, hops);
    }
    options
}

/// The path optimisation would move to: one `admit` accepts, clear of every failed link and cheaper
/// than `held` by the hysteresis margin. A silent one waits for every other, so that it cannot keep
/// slot 1 from them. The one slot 1 is already proving is kept unless another beats it by that
/// margin, so two near-equal paths cannot keep taking the slot from each other.
fn pick_challenger(
    mem: &PathMemory,
    view: &PathView<'_>,
    held: &AbstractPath,
    options: &[AbstractPath],
    admit: impl Fn(&AbstractPath) -> bool,
) -> Option<AbstractPath> {
    let margin = view
        .hyst_abs_ms
        .max(view.hyst_rtt_pct * held.path_rtt_ms.max(0.0));
    let cur_cost = view.cur_cost.unwrap_or(held.cost_ms);
    let better = || {
        options.iter().filter(|c| {
            c.hops != held.hops
                && !touches_remembered(mem, &c.hops)
                && c.cost_ms + margin < cur_cost
                && admit(c)
        })
    };
    let silent = |c: &AbstractPath| path_rank(mem, view, &c.hops) == 3;
    let cheapest = better().min_by(|a, b| {
        silent(a)
            .cmp(&silent(b))
            .then(a.cost_ms.total_cmp(&b.cost_ms))
    })?;
    let proving = better()
        .find(|c| !mem.bk_silent && c.hops == mem.bk_hops)
        .filter(|c| silent(c) == silent(cheapest) && c.cost_ms <= cheapest.cost_ms + margin);
    Some(proving.unwrap_or(cheapest).clone())
}

/// The backup of a traffic path that S-BFD protects again, clear of the failed paths' transit nodes
/// and links if it can.
/// Slot 1's current path is kept against jitter as the computed backup is (PR 3b R3).
fn follow_backup(
    mem: &PathMemory,
    view: &PathView<'_>,
    traffic: &[NodeId],
    computed: Option<AbstractPath>,
) -> Option<AbstractPath> {
    let p = view.params;
    let kept = |bk: &AbstractPath| bk.hops != traffic && !is_remembered(mem, &bk.hops);
    let solve = |g: TopologyGraph| {
        let (fresh, node_disjoint) = disjoint_backup(&g, traffic, p).unzip();
        stabilize_backup_slot_path_pen(
            &g,
            &g,
            traffic,
            Some(&mem.bk_hops),
            fresh,
            p.max_hops,
            node_disjoint.unwrap_or(false),
            p.req_mtu,
            p.max_loss,
            view.hyst_abs_ms,
            view.hyst_rtt_pct,
            p.cap_pen,
            false,
        )
        .filter(kept)
    };
    let transit = failed_transit(mem);
    let failed_link = |k: &EdgeKey| touches_remembered(mem, &[k.src, k.dst]);
    solve(view.pruned(|k| failed_link(k) || transit.contains(&k.src) || transit.contains(&k.dst)))
        .or_else(|| solve(view.pruned(failed_link)))
        .or_else(|| solve(view.pruned(|_| false)))
        .or_else(|| computed.filter(|bk| kept(bk) && view.usable(&bk.hops).is_some()))
}

/// The traffic candidate and the paths the two S-BFD slots should probe.
#[derive(Debug, Default)]
pub(crate) struct PathChoice {
    pub(crate) cand: Option<AbstractPath>,
    pub(crate) pri_slot: Option<AbstractPath>,
    pub(crate) bk_slot: Option<AbstractPath>,
    /// The active path must be left at once, as if it were down.
    pub(crate) leave: bool,
}

/// Steers a Color 30 solve result by the paths S-BFD remembers as failed; the identity while there
/// are none.
///
/// A move made for the memory's sake goes to a strictly better rank, so it cannot ping-pong, and is
/// forced only off a path whose probes have all been silent for the whole bound. While S-BFD is
/// suspended (slot 0 on a remembered path), optimisation installs only a path slot 1 has seen alive.
pub(crate) fn apply_path_memory(
    memory: Option<&PathMemory>,
    view: &PathView<'_>,
    cand: Option<AbstractPath>,
    pri_slot: Option<AbstractPath>,
    bk_slot: Option<AbstractPath>,
) -> PathChoice {
    let Some(mem) = memory else {
        return PathChoice {
            cand,
            pri_slot,
            bk_slot,
            leave: false,
        };
    };
    let options = path_options(
        mem,
        view,
        [cand.as_ref(), pri_slot.as_ref(), bk_slot.as_ref()],
    );
    let rank = |p: &AbstractPath| path_rank(mem, view, &p.hops);
    let order = |a: &&AbstractPath, b: &&AbstractPath| {
        rank(a).cmp(&rank(b)).then(a.cost_ms.total_cmp(&b.cost_ms))
    };
    let best = options.iter().min_by(order).cloned();
    // Slot 0 watches the newest remembered path that can be probed: only it can show recovery.
    let pinned = mem.failed.iter().rev().find_map(|f| view.probeable(f));
    let held = view
        .active
        .map(|a| view.summarize(&a.hops).unwrap_or_else(|| a.clone()));

    let mut leave = false;
    let mut challenger = None;
    let cand = match held.as_ref().filter(|_| view.cur_valid) {
        // Nothing valid to hold: the best of what there is.
        None => best,
        Some(held) => {
            let remembered = is_remembered(mem, &held.hops);
            let on_pri = mem.probing == held.hops;
            let on_bk = mem.bk_hops == held.hops;
            let watched = mem.pri_healthy && on_pri;
            // A probe is bound to it and every probe that is has been silent for the whole bound.
            let dead = !view.congested
                && (on_pri || on_bk)
                && (!on_pri || mem.pri_silent)
                && (!on_bk || mem.bk_silent);
            let forced = if !dead {
                None
            } else if remembered {
                // Left only for a path that is none of the failed ones, never one slot 1 is still
                // waiting on. One it gave up on earlier ranks last among them.
                options
                    .iter()
                    .filter(|o| {
                        !is_remembered(mem, &o.hops) && (o.hops != mem.bk_hops || mem.bk_alive)
                    })
                    .min_by(order)
                    .cloned()
            } else if on_bk && rank(held) == 1 {
                best.filter(|b| rank(b) == 0)
            } else {
                None
            };
            leave = forced.is_some();
            forced.or_else(|| {
                // Slot 1 stays on a failed path until slot 0 vouches for it: taking the probe
                // away would leave it with no evidence.
                let free = !remembered || watched;
                // Drops the proof, as the red half of test case S16.
                #[cfg(feature = "fault-inject")]
                let unproven = std::env::var("VEER_FI_SBFD_SWITCH_NO_PROOF")
                    .ok()
                    .as_deref()
                    == Some("1");
                #[cfg(not(feature = "fault-inject"))]
                let unproven = false;
                if pinned.is_some() {
                    challenger = free
                        .then(|| pick_challenger(mem, view, held, &options, |_| true))
                        .flatten();
                    let proven =
                        |c: &&AbstractPath| unproven || (mem.bk_alive && mem.bk_hops == c.hops);
                    return Some(challenger.as_ref().filter(proven).unwrap_or(held).clone());
                }
                // S-BFD protects the traffic again, so a move needs no proof: not to a failed or a
                // silent path, and crossing a failed one only to get back within the loss bound.
                let lossless =
                    |p: &AbstractPath| path_within_loss(view.graph, p, view.params.max_loss);
                let allowed = |c: &AbstractPath| {
                    rank(c) == 0 || (rank(c) == 1 && !lossless(held) && lossless(c))
                };
                let computed = cand.filter(|c| allowed(c));
                let other = || {
                    free.then(|| pick_challenger(mem, view, held, &options, allowed))
                        .flatten()
                };
                Some(computed.or_else(other).unwrap_or_else(|| held.clone()))
            })
        }
    };
    let traffic = match held {
        Some(held) if view.cur_valid && !leave => Some(held),
        _ => cand.clone(),
    };
    let (pri_slot, bk_slot) = match pinned {
        Some(pinned) => {
            // With one path only, both slots probe it and the session stays ready.
            let bk = challenger.or(traffic).unwrap_or_else(|| pinned.clone());
            (Some(pinned), Some(bk))
        }
        None => {
            let bk = traffic
                .as_ref()
                .and_then(|t| follow_backup(mem, view, &t.hops, bk_slot));
            (traffic, bk)
        }
    };
    PathChoice {
        cand,
        pri_slot,
        bk_slot,
        leave,
    }
}

/// [`apply_path_memory`] for one policy, as both apply sites call it. While a failover of the S-BFD
/// worker is still to be committed, the memory is ahead of the active path, so nothing is changed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn steer_color30(
    p: &PolicyRuntime,
    view: &PathView<'_>,
    now_ns: u64,
    bk_timeout_ns: u64,
    cand: Option<AbstractPath>,
    pri_slot: Option<AbstractPath>,
    bk_slot: Option<AbstractPath>,
) -> PathChoice {
    if view.cur_valid && view.active.is_some() && p.sbfd_install_pending() {
        return PathChoice {
            cand: view.active.cloned(),
            pri_slot: p.primary_slot_path.clone(),
            bk_slot: p.backup.clone(),
            leave: false,
        };
    }
    apply_path_memory(
        p.path_memory(now_ns, bk_timeout_ns).as_ref(),
        view,
        cand,
        pri_slot,
        bk_slot,
    )
}

/// Event reason of a move off a path S-BFD remembers as failed, without hold-down.
pub(crate) const SBFD_AVOID_REASON: &str = "sbfd_avoid_failed_path";

/// The anti-flap proposal for a steered candidate, as both apply sites make it. The restart hold
/// vetoes it; a forced departure counts the active path as invalid, so that hold-down, hysteresis
/// and the freezes do not delay it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn propose_steered(
    sm: &mut AntiFlapState,
    restart_hold: bool,
    leave: bool,
    now_s: u64,
    objective: ObjectiveKind,
    cand: Option<AbstractPath>,
    cur_valid: bool,
    cur_cost: Option<f64>,
    cur_bw: Option<f64>,
    frozen: bool,
    cur_excursion_ms: Option<f64>,
    confirm_gen: Option<u64>,
    jitter: u32,
) -> Proposal {
    if restart_hold {
        return Proposal::Frozen("sbfd_restart_hold".to_string());
    }
    let valid = cur_valid && !leave;
    let mut proposal = sm.propose_with_options(
        now_s,
        objective,
        cand,
        valid,
        cur_cost,
        cur_bw,
        frozen,
        cur_excursion_ms,
        confirm_gen,
        jitter,
    );
    if let Proposal::Install { reason, .. } = &mut proposal {
        if leave {
            *reason = SBFD_AVOID_REASON.to_string();
        }
    }
    proposal
}

#[cfg(test)]
thread_local! {
    static BASE_DENSE_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn new_base_dense(graph: &TopologyGraph) -> (veer_cspf::DenseGraph, SingleSourceCache) {
    #[cfg(test)]
    BASE_DENSE_BUILDS.with(|n| n.set(n.get() + 1));
    (graph.to_dense(), SingleSourceCache::new())
}

/// Hands a tick's map to the compute job: shared if the tick reads it again, otherwise
/// moved so it is freed when the job ends rather than at the end of the tick.
pub(crate) fn hand_off<T: Default>(map: &mut Arc<T>, tick_reads_again: bool) -> Arc<T> {
    if tick_reads_again {
        Arc::clone(map)
    } else {
        std::mem::take(map)
    }
}

/// One policy's solve inputs, shared by every CSPF call site.
pub(crate) struct SolveParams {
    pub(crate) src: NodeId,
    pub(crate) dst: NodeId,
    pub(crate) objective: ObjectiveKind,
    pub(crate) max_hops: usize,
    pub(crate) max_loss: f64,
    pub(crate) min_cap: Option<f64>,
    pub(crate) use_residual_bw: bool,
    pub(crate) req_mtu: u16,
    pub(crate) cap_pen: SoftCapPenalty,
    pub(crate) emergency: bool,
}

impl SolveParams {
    pub(crate) fn for_rule(
        src: NodeId,
        rule: &veer_common::PolicyRule,
        max_hops: usize,
        req_mtu: u16,
        emergency: bool,
    ) -> Self {
        Self {
            src,
            dst: rule.endpoint,
            objective: rule.objective,
            max_hops,
            max_loss: rule.max_loss_ratio,
            min_cap: rule.min_capacity_mbps,
            use_residual_bw: rule.use_residual_bw,
            req_mtu,
            cap_pen: soft_cap_penalty_for_objective(
                rule.objective,
                rule.min_capacity_mbps,
                rule.low_capacity_penalty_ms,
            ),
            emergency,
        }
    }
}

pub(crate) struct Solved {
    pub(crate) primary: AbstractPath,
    /// Color 30 only.
    pub(crate) backup: Option<AbstractPath>,
    pub(crate) node_disjoint: bool,
    pub(crate) degraded: bool,
    /// Color 30: `backup` was filled from the unpruned graph.
    pub(crate) backup_from_base: bool,
}

/// Dense forms of the graphs one tick or event solves on, each built on first use.
#[derive(Default)]
pub(crate) struct SolveCaches {
    base: Option<(veer_cspf::DenseGraph, SingleSourceCache)>,
    reopt: Option<(veer_cspf::DenseGraph, SingleSourceCache)>,
    /// H14-pruned copy of the base graph, without the H13 self-load clamp.
    scoped: Option<(TopologyGraph, veer_cspf::DenseGraph, SingleSourceCache)>,
}

impl SolveCaches {
    pub(crate) fn base(
        &mut self,
        graph: &TopologyGraph,
    ) -> (&veer_cspf::DenseGraph, &mut SingleSourceCache) {
        let (dg, cc) = self.base.get_or_insert_with(|| new_base_dense(graph));
        (dg, cc)
    }
}

fn solve_objective(
    graph: &TopologyGraph,
    dg: &veer_cspf::DenseGraph,
    cc: &mut SingleSourceCache,
    p: &SolveParams,
) -> Option<Solved> {
    let single = |primary, degraded| Solved {
        primary,
        backup: None,
        node_disjoint: false,
        degraded,
        backup_from_base: false,
    };
    match p.objective {
        ObjectiveKind::MinLatency => solve_color10_cached_mtu_pen(
            graph,
            dg,
            cc,
            p.src,
            p.dst,
            p.max_hops,
            p.max_loss,
            p.emergency,
            p.req_mtu,
            p.cap_pen,
        )
        .map(|(path, degraded)| single(path, degraded)),
        ObjectiveKind::WidestPath => solve_color20_cached_mtu(
            graph,
            dg,
            cc,
            p.src,
            p.dst,
            p.max_hops,
            p.min_cap,
            p.max_loss,
            p.use_residual_bw,
            p.req_mtu,
        )
        .map(|w| single(w.path, w.degraded)),
        ObjectiveKind::DisjointPair => solve_color30_cached_mtu_pen(
            graph, dg, cc, p.src, p.dst, p.max_hops, p.max_loss, p.req_mtu, p.cap_pen,
        )
        .map(|pair| Solved {
            degraded: pair.backup.is_none() || !path_within_loss(graph, &pair.primary, p.max_loss),
            primary: pair.primary,
            backup: pair.backup,
            node_disjoint: pair.node_disjoint,
            backup_from_base: false,
        }),
        ObjectiveKind::FlexAlgo => None,
    }
}

pub(crate) fn path_within_loss(graph: &TopologyGraph, path: &AbstractPath, max_loss: f64) -> bool {
    path.hops.windows(2).all(|w| {
        graph
            .edges
            .get(&EdgeKey::new(w[0], w[1]))
            .is_some_and(|e| e.loss_ratio <= max_loss)
    })
}

/// Whether the active path is so far over `max_loss` that the policy should move to `cand`
/// without waiting for the hold-down. The margin (twice the bound, and at least two points over
/// it) keeps a noisy loss estimate near the bound from moving traffic, and `cand` must be within
/// the bound so that two lossy paths are never swapped. `graph` is the one the path is validated on.
pub(crate) fn loss_escape_due(
    graph: &TopologyGraph,
    active: Option<&AbstractPath>,
    cur_valid: bool,
    cand: Option<&AbstractPath>,
    max_loss: f64,
) -> bool {
    let (Some(active), Some(cand)) = (active, cand) else {
        return false;
    };
    if !cur_valid || max_loss >= 1.0 {
        return false;
    }
    let limit = (2.0 * max_loss).max(max_loss + 0.02);
    active.hops.windows(2).any(|w| {
        graph
            .edges
            .get(&EdgeKey::new(w[0], w[1]))
            .is_some_and(|e| e.loss_ratio > limit)
    }) && path_within_loss(graph, cand, max_loss)
}

/// Rank of a Color 30 backup leg alone, in the solver's ladder order:
/// `(protected, within max_loss, node-disjoint)`.
fn backup_rank(
    graph: &TopologyGraph,
    max_loss: f64,
    backup: Option<&AbstractPath>,
    node_disjoint: bool,
) -> (bool, bool, bool) {
    match backup {
        Some(bk) => (true, path_within_loss(graph, bk, max_loss), node_disjoint),
        None => (false, false, false),
    }
}

/// Best backup for a fixed `primary` on the unpruned `base` graph, with its node-disjointness.
/// Links of the primary are excluded in both directions.
fn disjoint_backup(
    base: &TopologyGraph,
    primary: &[NodeId],
    p: &SolveParams,
) -> Option<(AbstractPath, bool)> {
    let mut edge_g = base.clone();
    for w in primary.windows(2) {
        edge_g.edges.remove(&EdgeKey::new(w[0], w[1]));
        edge_g.edges.remove(&EdgeKey::new(w[1], w[0]));
    }
    let inner = primary.get(1..primary.len().saturating_sub(1))?;
    let mut node_g = edge_g.clone();
    node_g
        .edges
        .retain(|k, _| !inner.contains(&k.src) && !inner.contains(&k.dst));

    // A cache is only valid for the graph it was built on.
    let mut node = (node_g.to_dense(), SingleSourceCache::new());
    let mut edge = None;
    let losses = [Some(p.max_loss), (p.max_loss < 1.0).then_some(1.0)];
    for loss in losses.into_iter().flatten() {
        for node_disjoint in [true, false] {
            let (dg, cc) = if node_disjoint {
                &mut node
            } else {
                edge.get_or_insert_with(|| (edge_g.to_dense(), SingleSourceCache::new()))
            };
            let hops = cc.get_color10_hops_mtu_pen(
                dg,
                p.src,
                p.dst,
                p.max_hops,
                loss,
                base.negative_cycle,
                p.req_mtu,
                SoftCapPenalty::NONE,
            );
            if let Some(bk) = hops.and_then(|h| base.summarize_path_with_penalty(&h, p.cap_pen)) {
                return Some((bk, node_disjoint));
            }
        }
    }
    None
}

/// What a solve result guarantees; a scoped result must not give up any of it.
struct Tier {
    protected: bool,
    node_disjoint: bool,
    within_loss: bool,
    meets_min_cap: bool,
    /// Color 20 bottleneck; zero for the other objectives.
    width: f64,
}

impl Tier {
    fn of(graph: &TopologyGraph, p: &SolveParams, s: &Solved) -> Self {
        let within = |path: &AbstractPath| path_within_loss(graph, path, p.max_loss);
        let widest = p.objective == ObjectiveKind::WidestPath;
        Self {
            protected: s.backup.is_some(),
            node_disjoint: s.backup.is_some() && s.node_disjoint,
            within_loss: within(&s.primary) && s.backup.as_ref().is_none_or(within),
            meets_min_cap: !widest || p.min_cap.is_none_or(|c| s.primary.min_capacity_mbps >= c),
            width: match (widest, p.use_residual_bw) {
                (false, _) => 0.0,
                (true, true) => s.primary.min_residual_mbps,
                (true, false) => s.primary.min_capacity_mbps,
            },
        }
    }

    /// No other result can rank higher, so the base graph need not be solved.
    /// Color 20 bottlenecks have no such bound.
    fn is_top(&self, objective: ObjectiveKind) -> bool {
        match objective {
            ObjectiveKind::MinLatency => self.within_loss,
            ObjectiveKind::DisjointPair => self.within_loss && self.node_disjoint,
            ObjectiveKind::WidestPath | ObjectiveKind::FlexAlgo => false,
        }
    }

    fn covers(&self, other: &Tier) -> bool {
        self.protected >= other.protected
            && self.node_disjoint >= other.node_disjoint
            && self.within_loss >= other.within_loss
            && self.meets_min_cap >= other.meets_min_cap
            && self.width >= other.width - 1e-6
    }
}

/// Failover solve. With a scoped negative cycle (`c_nodes`) the base graph costs every hop 1, so
/// the H14-pruned real-latency graph is used unless its result is weaker than the base one or
/// absent. Returns the graph that produced the result.
pub(crate) fn solve_failover<'a>(
    graph: &'a TopologyGraph,
    c_nodes: Option<&BTreeSet<NodeId>>,
    caches: &'a mut SolveCaches,
    p: &SolveParams,
) -> (&'a TopologyGraph, Option<Solved>) {
    if let Some(c) = c_nodes.filter(|_| graph.negative_cycle) {
        let (sg, sdg, scc) = caches.scoped.get_or_insert_with(|| {
            let g = prune_nodes(graph, c);
            let dg = g.to_dense();
            (g, dg, SingleSourceCache::new())
        });
        if let Some(scoped) = solve_objective(sg, sdg, scc, p) {
            let tier = Tier::of(sg, p, &scoped);
            if tier.is_top(p.objective) {
                return (sg, Some(scoped));
            }
            let (dg, cc) = caches.base.get_or_insert_with(|| new_base_dense(graph));
            return match solve_objective(graph, dg, cc, p) {
                Some(base) if !tier.covers(&Tier::of(graph, p, &base)) => (graph, Some(base)),
                _ => (sg, Some(scoped)),
            };
        }
    }
    let (dg, cc) = caches.base.get_or_insert_with(|| new_base_dense(graph));
    (graph, solve_objective(graph, dg, cc, p))
}

/// Per-tick candidate solve. Failover goes through [`solve_failover`]; otherwise H13/H14 and
/// Gate W3 P1-2 pick `reopt_graph` or `graph`, and an initial install that finds nothing on
/// `reopt_graph` retries on `graph`. Under a scoped negative cycle a Color 30 result from
/// `reopt_graph` keeps its primary and fills a missing or lossy backup from `graph`. The returned graph
/// is the one the primary was costed on.
#[allow(clippy::too_many_arguments)]
pub(crate) fn solve_policy<'a>(
    graph: &'a TopologyGraph,
    reopt_graph: Option<&'a TopologyGraph>,
    sol: Option<&GaugeSolution>,
    active_hops: Option<&[NodeId]>,
    failover_emergency: bool,
    caches: &'a mut SolveCaches,
    p: &SolveParams,
) -> (&'a TopologyGraph, Option<Solved>) {
    if failover_emergency {
        let c_nodes = sol.and_then(|s| s.scoped_negative_cycle_nodes.as_ref());
        return solve_failover(graph, c_nodes, caches, p);
    }
    let neg_frozen = is_policy_neg_frozen(sol, graph.negative_cycle, active_hops);
    let use_base = should_use_base_graph_for_policy(neg_frozen, active_hops, p.src, p.dst, sol);
    if let Some(rg) = reopt_graph.filter(|_| !use_base) {
        let (dg, cc) = caches
            .reopt
            .get_or_insert_with(|| (rg.to_dense(), SingleSourceCache::new()));
        let mut solved = solve_objective(rg, dg, cc, p);
        let scoped_cycle =
            graph.negative_cycle && sol.is_some_and(|s| s.scoped_negative_cycle_nodes.is_some());
        if let Some(s) = solved
            .as_mut()
            .filter(|_| scoped_cycle && p.objective == ObjectiveKind::DisjointPair)
        {
            // Node-disjointness alone does not justify a path through `C`: after an S-BFD
            // failover onto it the policy stays frozen until the cycle clears.
            let have = backup_rank(rg, p.max_loss, s.backup.as_ref(), s.node_disjoint);
            if (have.0, have.1) != (true, true) {
                if let Some((bk, nd)) = disjoint_backup(graph, &s.primary.hops, p) {
                    let got = backup_rank(graph, p.max_loss, Some(&bk), nd);
                    if (got.0, got.1) > (have.0, have.1) {
                        s.backup = Some(bk);
                        s.node_disjoint = nd;
                        s.degraded = !path_within_loss(rg, &s.primary, p.max_loss);
                        s.backup_from_base = true;
                    }
                }
            }
        }
        if solved.is_some() || active_hops.is_some() {
            return (rg, solved);
        }
    }
    let (dg, cc) = caches.base.get_or_insert_with(|| new_base_dense(graph));
    (graph, solve_objective(graph, dg, cc, p))
}

pub(crate) fn run_compute_job(req: ComputeReq, warm: &mut GaugeWarmState) -> ComputeResp {
    let t_g = Instant::now();
    for nid in &req.reset_nodes {
        warm.reset_node_history(*nid);
    }
    let local_uplink_congested = detect_local_uplink_congestion_obs(
        &req.observations,
        req.my_id,
        &req.admin_down,
        &req.silent_down,
    );
    let solution = if local_uplink_congested {
        let masked_obs =
            mask_local_congestion_down_obs(&req.observations, req.my_id, &req.admin_down);
        solve_gauge_warm_at(&masked_obs, &req.indep_rtts, warm, req.now_ns)
    } else {
        solve_gauge_warm_at(&req.observations, &req.indep_rtts, warm, req.now_ns)
    };
    let solution_arc = solution.map(Arc::new);
    let graph = match solution_arc.as_deref() {
        Some(sol) => build_cspf_graph(
            sol,
            &req.transport_adjustments,
            req.my_id,
            &req.admin_down,
            &req.silent_down,
            local_uplink_congested,
        ),
        None => TopologyGraph::new(),
    };
    let (reopt_graph, self_load_compensated_edges) = build_reopt_cspf_graph_opt(
        &graph,
        solution_arc.as_deref(),
        &req.transport_adjustments,
        req.my_id,
        &req.local_out_util,
        req.policy_specs
            .iter()
            .any(|s| s.2 != ObjectiveKind::FlexAlgo),
    );
    let gauge_us = t_g.elapsed().as_micros() as u64;

    let t_c = Instant::now();
    let mut candidates = Vec::with_capacity(req.policy_specs.len());
    if !req.policy_specs.is_empty() {
        // Dense forms are built on first use; the base one may never be needed.
        let mut caches = SolveCaches::default();
        for (
            _pidx,
            endpoint,
            obj,
            max_hops,
            max_loss,
            min_cap,
            low_cap_pen,
            use_res,
            req_mtu,
            active_hops,
            prev_bk_hops,
        ) in &req.policy_specs
        {
            // FlexAlgo is solved elsewhere; keep one inert entry so indices match `policy_specs`.
            if *obj == ObjectiveKind::FlexAlgo {
                candidates.push((None, None, None, false, false));
                continue;
            }
            let failover_emergency = active_hops
                .as_deref()
                .is_some_and(|hops| !hops_valid_in_graph(hops, &graph, *req_mtu));
            let cap_pen = soft_cap_penalty_for_objective(*obj, *min_cap, *low_cap_pen);
            let params = SolveParams {
                src: req.my_id,
                dst: *endpoint,
                objective: *obj,
                max_hops: *max_hops,
                max_loss: *max_loss,
                min_cap: *min_cap,
                use_residual_bw: *use_res,
                req_mtu: *req_mtu,
                cap_pen,
                emergency: failover_emergency || active_hops.is_none(),
            };
            let (sg, solved) = solve_policy(
                &graph,
                reopt_graph.as_ref(),
                solution_arc.as_deref(),
                active_hops.as_deref(),
                failover_emergency,
                &mut caches,
                &params,
            );
            let (cand, pri_slot, bk, deg) = match solved {
                Some(pair) if *obj == ObjectiveKind::DisjointPair => {
                    let stable_bk = stabilize_backup_slot_path_pen(
                        &graph,
                        sg,
                        &pair.primary.hops,
                        prev_bk_hops.as_deref(),
                        pair.backup,
                        *max_hops,
                        pair.node_disjoint,
                        *req_mtu,
                        *max_loss,
                        req.hyst_abs_ms,
                        req.hyst_rtt_pct,
                        cap_pen,
                        pair.backup_from_base,
                    );
                    let deg =
                        stable_bk.is_none() || !path_within_loss(sg, &pair.primary, *max_loss);
                    // A path being left is not one for slot 0 to watch.
                    let active_path = active_hops
                        .as_deref()
                        .filter(|_| !failover_emergency)
                        .and_then(|h| graph.summarize_path(h));
                    let (pri_slot, bk_slot) = align_color30_sbfd_slots(
                        active_path,
                        Some(pair.primary.clone()),
                        stable_bk,
                    );
                    (Some(pair.primary), pri_slot, bk_slot, deg)
                }
                Some(s) => (Some(s.primary), None, None, s.degraded),
                None => (None, None, None, true),
            };
            let mtu_infeasible_only = *req_mtu > 0 && cand.is_none() && {
                let (dg_b, cc_b) = caches.base(&graph);
                solve_color10_cached_mtu(
                    &graph, dg_b, cc_b, req.my_id, *endpoint, *max_hops, 1.0, true, 0,
                )
                .is_some()
            };
            candidates.push((cand, pri_slot, bk, deg, mtu_infeasible_only));
        }
    }
    let cspf_us = t_c.elapsed().as_micros() as u64;
    ComputeResp {
        topology_gen: req.topology_gen,
        stats_tick_gen: req.stats_tick_gen,
        solution: solution_arc,
        graph,
        reopt_graph,
        self_load_compensated_edges,
        local_uplink_congested,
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
            || a.loss_short_ppm.abs_diff(b.loss_short_ppm)
                >= veer_common::limits::LOSS_SHORT_DELTA_PPM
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

fn hops_valid_in_graph(hops: &[NodeId], g: &TopologyGraph, required_underlay_mtu: u16) -> bool {
    if hops.len() < 2 {
        return false;
    }
    hops.windows(2).all(|w| {
        g.edges.get(&EdgeKey::new(w[0], w[1])).is_some_and(|e| {
            if e.link_down {
                return false;
            }
            if required_underlay_mtu > 0 {
                let eff_mtu = if e.mtu_verified {
                    e.effective_mtu
                } else {
                    1280
                };
                if eff_mtu < required_underlay_mtu {
                    return false;
                }
            }
            true
        })
    })
}

/// A precomputed backup may replace a downed active path only if every hop is usable in `g`.
/// `all_down` is checked separately because not every down peer has its edge marked in `g`.
pub(crate) fn backup_usable_on_link_down(
    bk: &AbstractPath,
    g: &TopologyGraph,
    required_underlay_mtu: u16,
    all_down: &BTreeSet<NodeId>,
) -> bool {
    hops_valid_in_graph(&bk.hops, g, required_underlay_mtu)
        && (required_underlay_mtu == 0 || bk.min_verified_mtu >= required_underlay_mtu)
        && !all_down.contains(&bk.hops[1])
}

#[cfg(test)]
pub(crate) fn eval_path_in_graph(
    path: &AbstractPath,
    g: &TopologyGraph,
    down_peers: &BTreeSet<NodeId>,
    use_residual_bw: bool,
    required_underlay_mtu: u16,
) -> Option<(f64, f64)> {
    eval_path_in_graph_pen(
        path,
        g,
        down_peers,
        use_residual_bw,
        required_underlay_mtu,
        SoftCapPenalty::NONE,
    )
}

pub(crate) fn eval_path_in_graph_pen(
    path: &AbstractPath,
    g: &TopologyGraph,
    down_peers: &BTreeSet<NodeId>,
    use_residual_bw: bool,
    required_underlay_mtu: u16,
    cap_pen: SoftCapPenalty,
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
        if required_underlay_mtu > 0 {
            let eff_mtu = if e.mtu_verified {
                e.effective_mtu
            } else {
                1280
            };
            if eff_mtu < required_underlay_mtu {
                return None;
            }
        }
        cost += e.color10_cost() + cap_pen.edge_penalty(e.capacity_mbps);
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
pub(crate) fn eval_path_excursion_ms(
    path: &AbstractPath,
    sol: Option<&GaugeSolution>,
) -> Option<f64> {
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
    use crate::sbfd::{SbfdPacket, SBFD_LEG_LEGACY};
    use std::net::Ipv4Addr;
    use veer_common::{Color, PolicyRule};
    use veer_cspf::AntiFlapConfig;
    use veer_probe::netlink_stats::{LinkBytesMap, LinkCounters};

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
                low_capacity_penalty_ms: None,
                max_loss_ratio: 0.02,
                fast_probe_dst: None,
                fast_probe_src: None,
                primary_probe_table: None,
                backup_probe_table: None,
                use_residual_bw: false,
                service_func: None,
                service_chain_sids: Vec::new(),
                min_path_mtu: None,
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
            pri_probe_dirty: false,
            bk_probe_dirty: false,
            using_backup: true,
            last_desired: None,
            last_summary: String::new(),
            last_route_mtu: 0,
            last_inner_mtu: 0,
            runtime_switches: 0,
            frozen: false,
            degraded: false,
            in_sync: true,
            route_rewrite_due: false,
            mtu_infeasible: false,
            route_mtu_below_v6_min: false,
            sbfd: None,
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
        assert!(!lsa_entries_changed(
            std::slice::from_ref(&base_entry),
            std::slice::from_ref(&base_entry)
        ));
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
            negative_cycles: Vec::new(),
            scoped_negative_cycle_nodes: None,
            robust_downweighted_pairs: 0,
            gauge_inconsistency_ms: 0.0,
            gauge_inconsistent: false,
        };
        assert_eq!(eval_path_excursion_ms(&path, Some(&sol)), Some(35.0));
        assert_eq!(
            eval_path_excursion_ms(&mk_path(&[1, 2, 4]), Some(&sol)),
            None
        );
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
            observations: obs.into(),
            indep_rtts: Default::default(),
            transport_adjustments: BTreeMap::new(),
            local_out_util: BTreeMap::new(),
            policy_specs: vec![(
                0,
                n4,
                ObjectiveKind::MinLatency,
                5,
                0.02,
                None,
                None,
                false,
                0,
                Some(vec![n1, n2, n4]),
                None,
            )],
            hyst_abs_ms: 3.0,
            hyst_rtt_pct: 0.10,
        };
        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(req, &mut warm);
        assert!(resp.graph.negative_cycle);
        let cand = resp.candidates[0]
            .0
            .as_ref()
            .expect("expected emergency backup path");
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
                loss_short: 0.0,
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
            observations: obs.into(),
            indep_rtts: Default::default(),
            transport_adjustments: adjs,
            local_out_util: BTreeMap::new(),
            policy_specs: vec![(
                0,
                n2,
                ObjectiveKind::MinLatency,
                5,
                0.02,
                None,
                None,
                false,
                0,
                None,
                None,
            )],
            hyst_abs_ms: 3.0,
            hyst_rtt_pct: 0.10,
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
        assert_eq!(
            classify_lsa_change(&base, &three_drops),
            LsaChangeClass::Delta
        );
    }

    #[test]
    fn silent_tick_always_triggers() {
        let base = vec![mk_lsa_entry(2)];
        // Full silent tick at 10 pps adds 10 losses = 100_000 ppm (crosses RELAY_LOSSY_PPM upward -> RelayHealth exempt).
        let mut silent = base.clone();
        silent[0].loss_short_ppm = 100_000;
        assert_eq!(
            classify_lsa_change(&base, &silent),
            LsaChangeClass::RelayHealth
        );
        assert!(classify_lsa_change(&base, &silent).is_exempt());

        // LINK_DOWN flag triggers UrgentDown (exempt from limiter).
        let mut down = base.clone();
        down[0].flags |= veer_common::LSA_FLAG_LINK_DOWN;
        assert_eq!(
            classify_lsa_change(&base, &down),
            LsaChangeClass::UrgentDown
        );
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
        assert_eq!(
            classify_lsa_change(&base, &mtu_drop),
            LsaChangeClass::MtuDecrease
        );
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
            observations: obs.into(),
            indep_rtts: indep.into(),
            transport_adjustments: BTreeMap::new(),
            local_out_util: BTreeMap::new(),
            policy_specs: vec![
                (
                    0,
                    n2,
                    ObjectiveKind::MinLatency,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    None,
                    None,
                ),
                (
                    1,
                    n6,
                    ObjectiveKind::MinLatency,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    None,
                    None,
                ),
            ],
            hyst_abs_ms: 3.0,
            hyst_rtt_pct: 0.10,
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
            &BTreeSet::new(),
            false,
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
        assert!(lim
            .poll(1_000, veer_common::OriginationTrigger::Delta)
            .should_send());
        assert!(!lim
            .poll(1_200, veer_common::OriginationTrigger::Delta)
            .should_send());
        assert!(lim
            .poll(1_200, veer_common::OriginationTrigger::Exempt)
            .should_send());
    }

    #[test]
    fn burst_loss_recovers_fast_while_steady_loss_stays_pruned() {
        // Steady 3% loss stays > 2% threshold, including when 100-pkt short window fluctuates to 1% (Opus W3 P2-5).
        assert!((effective_cspf_loss(0.03, 0.03) - 0.03).abs() < 1e-9);
        assert!((effective_cspf_loss(0.01, 0.03) - 0.025).abs() < 1e-9);
        // Single-packet glitch (1% short, 0.1% long) remains damped by long window.
        assert!((effective_cspf_loss(0.01, 0.001) - 0.001).abs() < 1e-9);
        // Post-burst recovery: long window still poisoned at 3.4% (100 s), but short window cleared
        // to 0.5% / 0.0% (~10 s) -> effective loss drops to 1.5% / 0.5% (<= 2.0%), restoring optimal path.
        assert!((effective_cspf_loss(0.005, 0.034) - 0.015).abs() < 1e-9);
        assert!((effective_cspf_loss(0.0, 0.040) - 0.005).abs() < 1e-9);
        // Non-finite loss_short must never hide real loss_long.
        assert!((effective_cspf_loss(f64::NAN, 0.05) - 0.05).abs() < 1e-9);
    }

    #[test]
    fn shared_fate_local_uplink_congestion_suppresses_spurious_failover_but_single_link_still_fails_over(
    ) {
        let n1 = NodeId::new(1).unwrap(); // local node
        let n2 = NodeId::new(2).unwrap(); // 1000 Mbps
        let n3 = NodeId::new(3).unwrap(); // 1000 Mbps
        let n5 = NodeId::new(5).unwrap(); // 50 Mbps
        let n10 = NodeId::new(10).unwrap(); // 1000 Mbps
        let n11 = NodeId::new(11).unwrap(); // 1000 Mbps

        let mk_o =
            |ms: i64, cap: f64, loss_short: f64, loss_long: f64, down: bool| DirectedObservation {
                raw_offset_ns: ms * 1_000_000,
                baseline_offset_ns: ms * 1_000_000,
                p95_offset_ns: ms * 1_000_000,
                jitter_ms: 0.5,
                loss_short,
                loss_long,
                capacity_mbps: cap,
                residual_mbps: cap,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: down,
            };

        // 1) Shared-fate local uplink congestion: 4 of 5 local outgoing edges degraded/silent
        // while 50 Mbps Micro (1->5) escaped loss. Guard MUST detect congestion and keep 1->2 alive.
        let mut obs = BTreeMap::new();
        obs.insert(EdgeKey::new(n1, n2), mk_o(30, 1000.0, 0.34, 0.05, true));
        obs.insert(EdgeKey::new(n2, n1), mk_o(30, 1000.0, 0.0, 0.0, false));
        obs.insert(EdgeKey::new(n1, n3), mk_o(80, 1000.0, 0.25, 0.04, false));
        obs.insert(EdgeKey::new(n3, n1), mk_o(80, 1000.0, 0.0, 0.0, false));
        obs.insert(EdgeKey::new(n1, n10), mk_o(120, 1000.0, 0.28, 0.04, false));
        obs.insert(EdgeKey::new(n10, n1), mk_o(120, 1000.0, 0.0, 0.0, false));
        obs.insert(EdgeKey::new(n1, n11), mk_o(15, 1000.0, 0.20, 0.03, false));
        obs.insert(EdgeKey::new(n11, n1), mk_o(15, 1000.0, 0.0, 0.0, false));
        obs.insert(EdgeKey::new(n1, n5), mk_o(90, 50.0, 0.01, 0.01, false));
        obs.insert(EdgeKey::new(n5, n1), mk_o(90, 50.0, 0.0, 0.0, false));
        obs.insert(EdgeKey::new(n5, n2), mk_o(60, 50.0, 0.0, 0.0, false));
        obs.insert(EdgeKey::new(n2, n5), mk_o(60, 50.0, 0.0, 0.0, false));

        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(
            ComputeReq {
                topology_gen: 1,
                stats_tick_gen: 1,
                now_ns: 1_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::from([n2]),
                observations: obs.clone().into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: BTreeMap::new(),
                policy_specs: vec![(
                    0,
                    n2,
                    ObjectiveKind::WidestPath,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    Some(vec![n1, n2]),
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert!(resp.local_uplink_congested);
        assert!(
            resp.graph.edges.contains_key(&EdgeKey::new(n1, n2)),
            "non-admin-down 1->2 must stay alive under shared-fate uplink congestion"
        );
        let cur_path = mk_path(&[1, 2]);
        assert!(
            eval_path_in_graph(&cur_path, &resp.graph, &BTreeSet::new(), false, 0).is_some(),
            "active [1, 2] stays valid so 0-tick failover onto 50 Mbps Micro does not fire"
        );
        // Opus W4 P1-1: incumbent path failing required_underlay_mtu must return None (cur_valid = false).
        assert!(
            eval_path_in_graph(&cur_path, &resp.graph, &BTreeSet::new(), false, 1500).is_none(),
            "incumbent path below required_underlay_mtu must fail eval_path_in_graph"
        );
        assert!(!hops_valid_in_graph(&cur_path.hops, &resp.graph, 1500));
        // Verify zero-lag live detector (used on rx.rs & probe_tick) agrees with LSA short loss.
        let mk_adj = |pid: u16| veer_common::AdjConfig {
            peer_id: NodeId::new(pid).unwrap(),
            peer_name: format!("n{pid}"),
            iface: format!("wg{pid}"),
            local_addr: Ipv4Addr::new(10, 98, pid as u8, 1),
            remote_addr: Ipv4Addr::new(10, 98, pid as u8, 2),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 1000.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: None,
            peer_nat_role: veer_common::NatRole::Disabled,
            transport_mode: veer_common::TransportMode::PrimaryOnly,
            underlay: veer_common::UnderlayFamily::Ipv4,
            bias_ms: 0.0,
            transports: Vec::new(),
        };
        let adjs = vec![mk_adj(2), mk_adj(3), mk_adj(5), mk_adj(10), mk_adj(11)];
        let mut lsa_db = veer_probe::lsa::LsaDb::new(10);
        for (origin_u16, short_ppm) in [(3, 250_000), (10, 280_000), (11, 200_000)] {
            let mut e = mk_lsa_entry(1);
            e.loss_short_ppm = short_ppm;
            lsa_db.accept(
                veer_common::EdgeLsaPacket {
                    origin: NodeId::new(origin_u16).unwrap(),
                    ttl: 4,
                    boot_epoch: 1,
                    lsa_seq: 1,
                    caps: 0,
                    frag_idx: 0,
                    frag_cnt: 1,
                    entries: vec![e],
                },
                1_000_000_000,
            );
        }
        assert!(
            detect_local_uplink_congestion_live(
                n1,
                &adjs,
                &lsa_db,
                &BTreeMap::new(),
                |_| veer_common::TransportId::PRIMARY,
                &BTreeSet::new(),
                &BTreeSet::new(),
                Some(n2),
            ),
            "live urgent-LSA guard detects shared-fate congestion from real-time loss_short_ppm"
        );
        // Clean LsaDb + single silent/timeout peer n2 must NOT suppress failover.
        let clean_db = veer_probe::lsa::LsaDb::new(10);
        assert!(
            !detect_local_uplink_congestion_live(
                n1,
                &adjs,
                &clean_db,
                &BTreeMap::new(),
                |_| veer_common::TransportId::PRIMARY,
                &BTreeSet::new(),
                &BTreeSet::from([n2]),
                Some(n2),
            ),
            "live guard must not suppress single-link failure"
        );
        // Opus W3 P1-2 + P1-3: 3 peers (n2, n3, n5). Peer n2 reports remote LSA_FLAG_IFACE_DOWN
        // and stops probes; peer n3 has 6% loss. Remote IFACE_DOWN MUST land in hard_down, so
        // congestion guard MUST NOT fire and n2 MUST remain pruned.
        let mut lsa_ifdown = veer_probe::lsa::LsaDb::new(10);
        let mut e2 = mk_lsa_entry(1);
        e2.flags = veer_common::LSA_FLAG_LINK_DOWN | veer_common::LSA_FLAG_IFACE_DOWN;
        lsa_ifdown.accept(
            veer_common::EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                caps: 0,
                frag_idx: 0,
                frag_cnt: 1,
                entries: vec![e2],
            },
            1_000_000_000,
        );
        let adjs3 = vec![mk_adj(2), mk_adj(3), mk_adj(5)];
        let hard_down = collect_hard_down_peers(
            n1,
            &adjs3,
            &lsa_ifdown,
            &BTreeSet::new(),
            &BTreeMap::new(),
            1_000_000_000,
            2_000_000_000,
        );
        assert!(
            hard_down.contains(&n2),
            "remote LSA_FLAG_IFACE_DOWN must be in hard_down"
        );
        let mut obs3 = BTreeMap::new();
        obs3.insert(EdgeKey::new(n1, n2), mk_o(30, 1000.0, 0.0, 0.0, true));
        obs3.insert(EdgeKey::new(n2, n1), mk_o(30, 1000.0, 0.0, 0.0, true));
        obs3.insert(EdgeKey::new(n1, n3), mk_o(30, 1000.0, 0.06, 0.06, false));
        obs3.insert(EdgeKey::new(n3, n1), mk_o(30, 1000.0, 0.0, 0.0, false));
        obs3.insert(EdgeKey::new(n1, n5), mk_o(30, 1000.0, 0.0, 0.0, false));
        obs3.insert(EdgeKey::new(n5, n1), mk_o(30, 1000.0, 0.0, 0.0, false));
        assert!(
            !detect_local_uplink_congestion_obs(&obs3, n1, &hard_down, &BTreeSet::from([n2])),
            "1 remote IFACE_DOWN + 1 lossy peer must NOT trigger uplink congestion"
        );
        let masked_check = mask_local_congestion_down_obs(&obs3, n1, &hard_down);
        assert!(
            masked_check[&EdgeKey::new(n1, n2)].link_down,
            "remote IFACE_DOWN edge must stay link_down"
        );

        // Opus W3 P1-3: Two simultaneous completely dark peer crashes (alive_lossy == 0) must NOT suppress failover.
        let mut obs_dark = BTreeMap::new();
        obs_dark.insert(EdgeKey::new(n1, n2), mk_o(30, 1000.0, 0.0, 0.0, true));
        obs_dark.insert(EdgeKey::new(n2, n1), mk_o(30, 1000.0, 0.0, 0.0, true));
        obs_dark.insert(EdgeKey::new(n1, n3), mk_o(30, 1000.0, 0.0, 0.0, true));
        obs_dark.insert(EdgeKey::new(n3, n1), mk_o(30, 1000.0, 0.0, 0.0, true));
        obs_dark.insert(EdgeKey::new(n1, n5), mk_o(30, 1000.0, 0.0, 0.0, false));
        obs_dark.insert(EdgeKey::new(n5, n1), mk_o(30, 1000.0, 0.0, 0.0, false));
        assert!(
            !detect_local_uplink_congestion_obs(
                &obs_dark,
                n1,
                &BTreeSet::new(),
                &BTreeSet::from([n2, n3]),
            ),
            "simultaneous dark crashes with 0 alive-lossy peers must NOT suppress failover"
        );

        // Opus W3 P1-3: Long-silent dead peer (>= 2s) lands in hard_down and is excluded from total_admin_up.
        let mut silent_since = BTreeMap::new();
        silent_since.insert(n2, 1_000_000_000i64);
        let hard_long = collect_hard_down_peers(
            n1,
            &adjs3,
            &clean_db,
            &BTreeSet::new(),
            &silent_since,
            4_000_000_000,
            2_000_000_000,
        );
        assert!(
            hard_long.contains(&n2),
            "peer silent >= 2s must be promoted to hard_down"
        );

        // 2) Admin/carrier down on 1->2 MUST still prune 1->2 even if other links are congested.
        let resp_admin = run_compute_job(
            ComputeReq {
                topology_gen: 2,
                stats_tick_gen: 2,
                now_ns: 2_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::from([n2]),
                silent_down: BTreeSet::new(),
                observations: obs.clone().into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: BTreeMap::new(),
                policy_specs: vec![(
                    0,
                    n2,
                    ObjectiveKind::WidestPath,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    Some(vec![n1, n2]),
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert!(
            !resp_admin.graph.edges.contains_key(&EdgeKey::new(n1, n2)),
            "admin_down MUST always prune 1->2"
        );

        // 3) Single-link silent failure (only 1->2 down, 1->3/5/10/11 clean) MUST fail over immediately.
        obs.insert(EdgeKey::new(n1, n3), mk_o(80, 1000.0, 0.0, 0.0, false));
        obs.insert(EdgeKey::new(n1, n10), mk_o(120, 1000.0, 0.0, 0.0, false));
        obs.insert(EdgeKey::new(n1, n11), mk_o(15, 1000.0, 0.0, 0.0, false));
        let resp_single = run_compute_job(
            ComputeReq {
                topology_gen: 3,
                stats_tick_gen: 3,
                now_ns: 3_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::from([n2]),
                observations: obs.into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: BTreeMap::new(),
                policy_specs: vec![(
                    0,
                    n2,
                    ObjectiveKind::WidestPath,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    Some(vec![n1, n2]),
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert!(!resp_single.local_uplink_congested);
        assert!(
            !resp_single.graph.edges.contains_key(&EdgeKey::new(n1, n2)),
            "single-link silent failure MUST still prune 1->2"
        );
        assert_eq!(
            resp_single.candidates[0].0.as_ref().unwrap().hops,
            vec![n1, n5, n2]
        );
    }

    /// PR 3b R3: `stabilize_backup_slot_path` keeps previous disjoint backup hops within
    /// hysteresis thresholds (preventing S-BFD backup re-arm churn) and switches once the new
    /// backup beats it by more than `max(hyst_abs_ms, prev_rtt * hyst_rtt_pct)` or when invalid.
    #[test]
    fn backup_slot_hysteresis_keeps_hops() {
        let (n1, n2, n3, n4) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
        );
        let mk_e = |d: f64, down: bool| veer_cspf::GraphEdge {
            delay_ms: d,
            jitter_ms: 0.2,
            loss_ratio: 0.0,
            rtt_ms: d * 2.0,
            capacity_mbps: 1000.0,
            residual_mbps: 1000.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: down,
        };
        let mut g = TopologyGraph::new();
        g.insert_edge(n1, n2, mk_e(20.0, false));
        // Previous backup [1, 3, 2]: cost = 31.0 ms (RTT = 62 ms; 10% = 6.2 ms > 3.0 ms).
        g.insert_edge(n1, n3, mk_e(15.5, false));
        g.insert_edge(n3, n2, mk_e(15.5, false));
        // Fresh candidate [1, 4, 2]: cost = 29.0 ms (only 2.0 ms faster -> inside 6.2 ms margin).
        g.insert_edge(n1, n4, mk_e(14.5, false));
        g.insert_edge(n4, n2, mk_e(14.5, false));

        let pri = vec![n1, n2];
        let prev_bk = vec![n1, n3, n2];
        let fresh_small = AbstractPath {
            hops: vec![n1, n4, n2],
            cost_ms: 29.0,
            path_rtt_ms: 58.0,
            min_capacity_mbps: 1000.0,
            min_residual_mbps: 1000.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        };
        let kept = stabilize_backup_slot_path(
            &g,
            &pri,
            Some(&prev_bk),
            Some(fresh_small),
            5,
            true,
            0,
            0.02,
            3.0,
            0.10,
        )
        .unwrap();
        assert_eq!(
            kept.hops, prev_bk,
            "backup within hysteresis must NOT churn"
        );

        // Fresh candidate beats prev by 10 ms (> 6.2 ms margin) -> switches!
        let fresh_big = AbstractPath {
            hops: vec![n1, n4, n2],
            cost_ms: 20.5,
            path_rtt_ms: 41.0,
            min_capacity_mbps: 1000.0,
            min_residual_mbps: 1000.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        };
        let switched = stabilize_backup_slot_path(
            &g,
            &pri,
            Some(&prev_bk),
            Some(fresh_big),
            5,
            true,
            0,
            0.02,
            3.0,
            0.10,
        )
        .unwrap();
        assert_eq!(switched.hops, vec![n1, n4, n2]);

        // If prev backup becomes non-disjoint from pri (pri switched to [1, 3, 2]), MUST replace!
        let replaced = stabilize_backup_slot_path(
            &g,
            &[n1, n3, n2],
            Some(&prev_bk),
            Some(AbstractPath {
                hops: vec![n1, n4, n2],
                cost_ms: 29.0,
                path_rtt_ms: 58.0,
                min_capacity_mbps: 1000.0,
                min_residual_mbps: 1000.0,
                min_verified_mtu: 1420,
                all_mtu_verified: true,
            }),
            5,
            true,
            0,
            0.02,
            3.0,
            0.10,
        )
        .unwrap();
        assert_eq!(replaced.hops, vec![n1, n4, n2]);

        // Gate W1 P2-2: if max_hops drops below prev_bk hop count (2 > 1), MUST replace with fresh.
        let replaced_hops = stabilize_backup_slot_path(
            &g,
            &pri,
            Some(&prev_bk),
            Some(AbstractPath {
                hops: vec![n1, n2],
                cost_ms: 50.0,
                path_rtt_ms: 100.0,
                min_capacity_mbps: 1000.0,
                min_residual_mbps: 1000.0,
                min_verified_mtu: 1420,
                all_mtu_verified: true,
            }),
            1,
            true,
            0,
            0.02,
            3.0,
            0.10,
        )
        .unwrap();
        assert_eq!(replaced_hops.hops, vec![n1, n2]);
    }

    /// Gate W1 P1-4: lossy previous backup must be scored with `color10_cost()` (matching fresh),
    /// so a 31 ms + 1.5% loss backup (cost 46 ms) switches to a clean 36 ms fresh backup.
    #[test]
    fn backup_slot_hysteresis_switches_away_from_lossy_previous() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
        let mut g = TopologyGraph::default();
        let add = |g: &mut TopologyGraph, a: NodeId, b: NodeId, d: f64, loss: f64| {
            g.edges.insert(
                EdgeKey::new(a, b),
                veer_cspf::GraphEdge {
                    delay_ms: d,
                    rtt_ms: d * 2.0,
                    jitter_ms: 0.0,
                    loss_ratio: loss,
                    capacity_mbps: 1000.0,
                    residual_mbps: 1000.0,
                    link_down: false,
                    effective_mtu: 1420,
                    mtu_verified: true,
                },
            );
        };
        add(&mut g, n1, n2, 10.0, 0.0);
        add(&mut g, n1, n3, 15.5, 0.015);
        add(&mut g, n3, n2, 15.5, 0.0);
        add(&mut g, n1, n4, 18.0, 0.0);
        add(&mut g, n4, n2, 18.0, 0.0);

        let fresh = g.summarize_path(&[n1, n4, n2]).unwrap();
        let out = stabilize_backup_slot_path(
            &g,
            &[n1, n2],
            Some(&[n1, n3, n2]),
            Some(fresh.clone()),
            5,
            true,
            0,
            0.02,
            3.0,
            0.10,
        )
        .unwrap();
        assert_eq!(
            out.hops, fresh.hops,
            "clean 36 ms path must beat lossy 46 ms path"
        );
    }

    /// Gate W1 P1-3: when active path sits on the backup slot (hysteresis held active while CSPF
    /// swapped primary/backup by 1 ms), align_color30_sbfd_slots keeps slot 0 tracking active.
    #[test]
    fn color30_swaps_sbfd_slots_when_active_matches_backup() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let p1 = AbstractPath {
            hops: vec![n1, n2],
            cost_ms: 21.0,
            path_rtt_ms: 42.0,
            min_capacity_mbps: 1000.0,
            min_residual_mbps: 1000.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        };
        let p2 = AbstractPath {
            hops: vec![n1, n3, n2],
            cost_ms: 20.0,
            path_rtt_ms: 40.0,
            min_capacity_mbps: 1000.0,
            min_residual_mbps: 1000.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        };
        let (pri, bk) =
            align_color30_sbfd_slots(Some(p1.clone()), Some(p2.clone()), Some(p1.clone()));
        assert_eq!(pri.unwrap().hops, p1.hops);
        assert_eq!(bk.unwrap().hops, p2.hops);
    }

    #[test]
    fn color30_slot0_follows_held_active_path_outside_fresh_pair() {
        let held = mk_path(&[1, 4, 2]);
        let fresh_primary = mk_path(&[1, 3, 2]);
        let fresh_backup = mk_path(&[1, 5, 2]);
        let (pri, bk) = align_color30_sbfd_slots(
            Some(held.clone()),
            Some(fresh_primary),
            Some(fresh_backup.clone()),
        );
        assert_eq!(pri.unwrap().hops, held.hops);
        assert_eq!(bk.unwrap().hops, fresh_backup.hops);
    }

    /// One fresh path: it serves as slot 1 only for another active path. Two slots on the active
    /// path would arm a session whose verdict has no target.
    #[test]
    fn color30_slots_never_put_the_active_path_on_both() {
        let (active, other) = (mk_path(&[1, 3, 2]), mk_path(&[1, 4, 2]));
        let hops = |p: Option<AbstractPath>| p.map(|p| p.hops);
        let (pri, bk) = align_color30_sbfd_slots(Some(active.clone()), Some(active.clone()), None);
        assert_eq!((hops(pri), hops(bk)), (Some(active.hops.clone()), None));
        let (pri, bk) = align_color30_sbfd_slots(Some(active.clone()), None, Some(active.clone()));
        assert_eq!((hops(pri), hops(bk)), (None, Some(active.hops.clone())));
        let (pri, bk) = align_color30_sbfd_slots(Some(active.clone()), Some(other.clone()), None);
        assert_eq!(
            (hops(pri), hops(bk)),
            (Some(active.hops.clone()), Some(other.hops.clone()))
        );
    }

    #[test]
    fn self_load_clamp_never_affects_failover() {
        let (n1, n2, n3) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
        );
        let mk_o = |raw_ms: i64, base_ms: i64, down: bool| DirectedObservation {
            raw_offset_ns: raw_ms * 1_000_000,
            baseline_offset_ns: base_ms * 1_000_000,
            p95_offset_ns: raw_ms * 1_000_000,
            jitter_ms: 1.0,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 100.0,
            residual_mbps: 100.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: down,
        };
        let mut obs = BTreeMap::new();
        // Direct 1->2 baseline 20 ms, currently bloated to 35 ms (+15 ms self-load bloat).
        // Alternate 1->3->2 is 14 + 14 = 28 ms.
        obs.insert(EdgeKey::new(n1, n2), mk_o(35, 20, false));
        obs.insert(EdgeKey::new(n2, n1), mk_o(20, 20, false));
        obs.insert(EdgeKey::new(n1, n3), mk_o(14, 14, false));
        obs.insert(EdgeKey::new(n3, n1), mk_o(14, 14, false));
        obs.insert(EdgeKey::new(n3, n2), mk_o(14, 14, false));
        obs.insert(EdgeKey::new(n2, n3), mk_o(14, 14, false));

        let mut util = BTreeMap::new();
        util.insert(n2, 0.85); // u >= 0.7 on 1->2

        let mut warm = GaugeWarmState::default();
        // 1) Normal re-optimization (active [1, 2] valid): H13 clamps 1->2 from 35 ms down to ~21 ms,
        //    so re-opt stays on [1, 2] instead of mis-steering onto [1, 3, 2] (28 ms)!
        let resp_reopt = run_compute_job(
            ComputeReq {
                topology_gen: 1,
                stats_tick_gen: 1,
                now_ns: 1_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::new(),
                observations: obs.clone().into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: util.clone(),
                policy_specs: vec![(
                    0,
                    n2,
                    ObjectiveKind::MinLatency,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    Some(vec![n1, n2]),
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert_eq!(resp_reopt.self_load_compensated_edges, 1);
        assert_eq!(
            resp_reopt.candidates[0].0.as_ref().unwrap().hops,
            vec![n1, n2]
        );
        assert!(resp_reopt.reopt_graph.is_some());
        assert!(
            resp_reopt.effective_reopt_graph().edges[&EdgeKey::new(n1, n2)].delay_ms
                < resp_reopt.graph.edges[&EdgeKey::new(n1, n2)].delay_ms - 5.0
        );

        // 2) Failover when active [1, 2] goes down (admin_down = {n2}): MUST still fail over to
        //    [1, 3, 2] immediately using unmodified `graph` (clamping never affects failover!).
        let resp_fail = run_compute_job(
            ComputeReq {
                topology_gen: 2,
                stats_tick_gen: 2,
                now_ns: 2_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::from([n2]),
                silent_down: BTreeSet::new(),
                observations: obs.clone().into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: util.clone(),
                policy_specs: vec![(
                    0,
                    n2,
                    ObjectiveKind::MinLatency,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    Some(vec![n1, n2]),
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert_eq!(
            resp_fail.candidates[0].0.as_ref().unwrap().hops,
            vec![n1, n3, n2]
        );

        // 3) Genuine severe degradation (+80 ms, raw=100 ms) under u=0.85 MUST NOT be hidden:
        //    max compensation is capped at 20 ms -> effective ~80 ms >> 28 ms alternate -> detours!
        obs.insert(EdgeKey::new(n1, n2), mk_o(100, 20, false));
        let resp_sev = run_compute_job(
            ComputeReq {
                topology_gen: 3,
                stats_tick_gen: 3,
                now_ns: 3_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::new(),
                observations: obs.into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: util,
                policy_specs: vec![(
                    0,
                    n2,
                    ObjectiveKind::MinLatency,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    Some(vec![n1, n2]),
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert_eq!(
            resp_sev.candidates[0].0.as_ref().unwrap().hops,
            vec![n1, n3, n2]
        );
    }

    #[test]
    fn scoped_freeze_only_touching_policies() {
        // 5-node mesh: clean triangle 1-2-3 + negative pair 4<->5 (-10 ms sum).
        let (n1, n2, n3, n4, n5) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
            NodeId::new(5).unwrap(),
        );
        let mk_o = |ms: i64| DirectedObservation {
            raw_offset_ns: ms * 1_000_000,
            baseline_offset_ns: ms * 1_000_000,
            p95_offset_ns: ms * 1_000_000,
            jitter_ms: 0.5,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 1000.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut obs = BTreeMap::new();
        for &(a, b, d) in &[
            (n1, n2, 20),
            (n1, n3, 10),
            (n3, n2, 10),
            (n2, n4, 15),
            (n4, n5, -5),
        ] {
            obs.insert(EdgeKey::new(a, b), mk_o(d));
            obs.insert(EdgeKey::new(b, a), mk_o(d));
        }
        let mut warm = GaugeWarmState::default();
        let sol = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm, 1_000_000_000).unwrap();
        assert!(sol.negative_cycle_detected);
        let c_nodes = sol
            .scoped_negative_cycle_nodes
            .as_ref()
            .expect("expected complete C={4,5}");
        assert_eq!(c_nodes, &BTreeSet::from([n4, n5]));

        // (a) Per-edge attribution_valid vetoed ONLY on edges incident to {4, 5}.
        assert!(sol.edges[&EdgeKey::new(n1, n2)].attribution_valid);
        assert!(sol.edges[&EdgeKey::new(n1, n3)].attribution_valid);
        assert!(!sol.edges[&EdgeKey::new(n2, n4)].attribution_valid);
        assert!(!sol.edges[&EdgeKey::new(n4, n5)].attribution_valid);

        // (c) Policy on [1, 2] is NOT frozen; policy on [1, 2, 4] IS frozen!
        assert!(!is_policy_neg_frozen(Some(&sol), true, Some(&[n1, n2])));
        assert!(is_policy_neg_frozen(Some(&sol), true, Some(&[n1, n2, n4])));
    }

    #[test]
    fn scoped_freeze_global_when_truncated() {
        // 4 disjoint negative pairs (>= MAX_REPORTED_NEG_CYCLES = 4) -> C is truncated -> global freeze!
        let n = |id: u16| NodeId::new(id).unwrap();
        let mk_o = |ms: i64| DirectedObservation {
            raw_offset_ns: ms * 1_000_000,
            baseline_offset_ns: ms * 1_000_000,
            p95_offset_ns: ms * 1_000_000,
            jitter_ms: 0.5,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 1000.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut obs = BTreeMap::new();
        // Clean pair 1<->2
        obs.insert(EdgeKey::new(n(1), n(2)), mk_o(20));
        obs.insert(EdgeKey::new(n(2), n(1)), mk_o(20));
        // 4 negative pairs: 3<->4, 5<->6, 7<->8, 9<->10
        for &(a, b) in &[(3, 4), (5, 6), (7, 8), (9, 10)] {
            obs.insert(EdgeKey::new(n(a), n(b)), mk_o(-5));
            obs.insert(EdgeKey::new(n(b), n(a)), mk_o(-5));
        }
        let mut warm = GaugeWarmState::default();
        let sol = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm, 1_000_000_000).unwrap();
        assert!(sol.negative_cycle_detected);
        assert!(
            sol.scoped_negative_cycle_nodes.is_none(),
            ">= 4 cycles must fall back to global freeze"
        );
        assert!(!sol.edges[&EdgeKey::new(n(1), n(2))].attribution_valid);
        assert!(is_policy_neg_frozen(Some(&sol), true, Some(&[n(1), n(2)])));
    }

    #[test]
    fn scoped_graph_never_unit_cost() {
        // Direct 1->2 = 80 ms (1 hop); relay 1->3->2 = 10 + 10 = 20 ms (2 hops).
        // Unrelated negative pair 4<->5 = -5 ms each.
        // Under unit cost, 1->2 (1 hop) would wrongly beat 1->3->2 (2 hops)!
        // Under H14 scoped reopt_graph, negative_cycle=false and 4,5 are pruned -> picks [1, 3, 2]!
        let (n1, n2, n3, n4, n5) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
            NodeId::new(5).unwrap(),
        );
        let mk_o = |ms: i64| DirectedObservation {
            raw_offset_ns: ms * 1_000_000,
            baseline_offset_ns: ms * 1_000_000,
            p95_offset_ns: ms * 1_000_000,
            jitter_ms: 0.2,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 1000.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut obs = BTreeMap::new();
        obs.insert(EdgeKey::new(n1, n2), mk_o(80));
        obs.insert(EdgeKey::new(n2, n1), mk_o(80));
        obs.insert(EdgeKey::new(n1, n3), mk_o(10));
        obs.insert(EdgeKey::new(n3, n1), mk_o(10));
        obs.insert(EdgeKey::new(n3, n2), mk_o(10));
        obs.insert(EdgeKey::new(n2, n3), mk_o(10));
        obs.insert(EdgeKey::new(n2, n4), mk_o(15));
        obs.insert(EdgeKey::new(n4, n2), mk_o(15));
        obs.insert(EdgeKey::new(n4, n5), mk_o(-5));
        obs.insert(EdgeKey::new(n5, n4), mk_o(-5));

        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(
            ComputeReq {
                topology_gen: 1,
                stats_tick_gen: 1,
                now_ns: 1_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::new(),
                observations: obs.into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: BTreeMap::new(),
                policy_specs: vec![(
                    0,
                    n2,
                    ObjectiveKind::MinLatency,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    Some(vec![n1, n2]),
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert!(resp.graph.negative_cycle);
        assert!(resp.reopt_graph.is_some());
        assert!(!resp.effective_reopt_graph().negative_cycle);
        assert!(!resp
            .effective_reopt_graph()
            .edges
            .contains_key(&EdgeKey::new(n4, n5)));
        let cand = resp.candidates[0]
            .0
            .as_ref()
            .expect("unaffected policy must compute real path");
        assert_eq!(
            cand.hops,
            vec![n1, n3, n2],
            "scoped reopt_graph must use real latencies, never unit cost"
        );
    }

    #[test]
    fn scoped_freeze_initial_install_endpoint_in_c() {
        // Gate W3 P1-2: Headend 1 -> Endpoint 4 where 4<->5 forms a negative pair (C = {4, 5}).
        // Even with active_hops = None, initial install MUST still succeed via base_graph emergency!
        let (n1, n2, n4, n5) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(4).unwrap(),
            NodeId::new(5).unwrap(),
        );
        let mk_o = |ms: i64| DirectedObservation {
            raw_offset_ns: ms * 1_000_000,
            baseline_offset_ns: ms * 1_000_000,
            p95_offset_ns: ms * 1_000_000,
            jitter_ms: 0.2,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 1000.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut obs = BTreeMap::new();
        for &(a, b, d) in &[(n1, n2, 10), (n2, n4, 10), (n4, n5, -5)] {
            obs.insert(EdgeKey::new(a, b), mk_o(d));
            obs.insert(EdgeKey::new(b, a), mk_o(d));
        }
        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(
            ComputeReq {
                topology_gen: 1,
                stats_tick_gen: 1,
                now_ns: 1_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::new(),
                observations: obs.into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: BTreeMap::new(),
                policy_specs: vec![(
                    0,
                    n4,
                    ObjectiveKind::MinLatency,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    None,
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert!(resp
            .solution
            .as_ref()
            .unwrap()
            .scoped_negative_cycle_nodes
            .is_some());
        let cand = resp.candidates[0]
            .0
            .as_ref()
            .expect("initial install with endpoint in C must not return None");
        assert_eq!(cand.hops, vec![n1, n2, n4]);
    }

    #[test]
    fn scoped_freeze_keeps_sbfd_slots() {
        // Gate W3 P1-2: Color 30 policy whose active path touches C (or whose backup crosses C)
        // must keep BOTH primary_slot_path and backup armed instead of overwriting with None!
        let (n1, n2, n3, n4, n5) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
            NodeId::new(4).unwrap(),
            NodeId::new(5).unwrap(),
        );
        let mk_o = |ms: i64| DirectedObservation {
            raw_offset_ns: ms * 1_000_000,
            baseline_offset_ns: ms * 1_000_000,
            p95_offset_ns: ms * 1_000_000,
            jitter_ms: 0.2,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 1000.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut obs = BTreeMap::new();
        // 1<->2 direct, 1<->3<->2 and 1<->4<->2 disjoint paths; 4<->5 negative pair (C = {4, 5}).
        for &(a, b, d) in &[
            (n1, n2, 10),
            (n1, n3, 15),
            (n3, n2, 15),
            (n1, n4, 12),
            (n4, n2, 12),
            (n4, n5, -5),
        ] {
            obs.insert(EdgeKey::new(a, b), mk_o(d));
            obs.insert(EdgeKey::new(b, a), mk_o(d));
        }
        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(
            ComputeReq {
                topology_gen: 1,
                stats_tick_gen: 1,
                now_ns: 1_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::new(),
                observations: obs.into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: BTreeMap::new(),
                policy_specs: vec![
                    // Policy 0: frozen Color 30 active [1, 4, 2] touching C={4,5} -> keeps pri+bk!
                    (
                        0,
                        n2,
                        ObjectiveKind::DisjointPair,
                        5,
                        0.02,
                        None,
                        None,
                        false,
                        0,
                        Some(vec![n1, n4, n2]),
                        Some(vec![n1, n2]),
                    ),
                    // Policy 1: unaffected Color 30 active [1, 2], previous backup [1, 4, 2] crossing C!
                    (
                        1,
                        n2,
                        ObjectiveKind::DisjointPair,
                        5,
                        0.02,
                        None,
                        None,
                        false,
                        0,
                        Some(vec![n1, n2]),
                        Some(vec![n1, n4, n2]),
                    ),
                ],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        // Policy 0 (frozen on C) must retain BOTH primary and backup S-BFD slots.
        assert!(
            resp.candidates[0].1.is_some(),
            "frozen Color 30 primary S-BFD slot was disarmed"
        );
        assert!(
            resp.candidates[0].2.is_some(),
            "frozen Color 30 backup S-BFD slot was disarmed"
        );
        // Policy 1 (unaffected) keeps a valid backup slot (prev [1, 4, 2] stays alive on base_graph).
        assert!(resp.candidates[1].1.is_some());
        assert!(
            resp.candidates[1].2.is_some(),
            "unaffected Color 30 backup S-BFD slot was dropped"
        );
    }

    #[test]
    fn fast_delay_trigger_honors_self_load_clamp() {
        // Gate W3 P1-4 + P2-8: A +18 ms self-load jump at u=0.85 on a non-reference transport
        // (delta_ms = +5 ms) stays clamped to baseline + delta + jitter (26 ms) and does NOT
        // reroute onto a 30 ms alternate when local_out_util is propagated into ComputeReq.
        let (n1, n2, n3) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
        );
        let mk_o = |raw_ms: i64, base_ms: i64| DirectedObservation {
            raw_offset_ns: raw_ms * 1_000_000,
            baseline_offset_ns: base_ms * 1_000_000,
            p95_offset_ns: raw_ms * 1_000_000,
            jitter_ms: 1.0,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 100.0,
            residual_mbps: 100.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let mut obs = BTreeMap::new();
        obs.insert(EdgeKey::new(n1, n2), mk_o(38, 20)); // +18 ms self-load bloat
        obs.insert(EdgeKey::new(n2, n1), mk_o(20, 20));
        obs.insert(EdgeKey::new(n1, n3), mk_o(15, 15));
        obs.insert(EdgeKey::new(n3, n1), mk_o(15, 15));
        obs.insert(EdgeKey::new(n3, n2), mk_o(15, 15));
        obs.insert(EdgeKey::new(n2, n3), mk_o(15, 15));

        let mut adjs = BTreeMap::new();
        adjs.insert(
            EdgeKey::new(n1, n2),
            EdgeTransportAdjustment {
                delta_ms: 5.0,
                jitter_ms: 1.0,
                loss_short: 0.0,
                loss_long: 0.0,
            },
        );
        let mut util = BTreeMap::new();
        util.insert(n2, 0.85);

        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(
            ComputeReq {
                topology_gen: 1,
                stats_tick_gen: 1,
                now_ns: 1_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::new(),
                observations: obs.into(),
                indep_rtts: Default::default(),
                transport_adjustments: adjs,
                local_out_util: util,
                policy_specs: vec![(
                    0,
                    n2,
                    ObjectiveKind::MinLatency,
                    5,
                    0.02,
                    None,
                    None,
                    false,
                    0,
                    Some(vec![n1, n2]),
                    None,
                )],
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert_eq!(resp.self_load_compensated_edges, 1);
        assert!(resp.reopt_graph.is_some());
        let clamped_12 = resp.effective_reopt_graph().edges[&EdgeKey::new(n1, n2)].delay_ms;
        // Target = (20 + 5).max(0.05) + 1 = 26.0 ms (honoring +5 ms non-reference transport delta!).
        assert!(
            (clamped_12 - 26.0).abs() < 0.25,
            "expected ~26.0 ms, got {clamped_12}"
        );
        assert_eq!(resp.candidates[0].0.as_ref().unwrap().hops, vec![n1, n2]);
    }

    #[test]
    fn reopt_graph_omitted_when_idle_and_dense_skipped_without_policies() {
        let (n1, n2) = (NodeId::new(1).unwrap(), NodeId::new(2).unwrap());
        let mk_o = |raw_ms: i64, base_ms: i64| DirectedObservation {
            raw_offset_ns: raw_ms * 1_000_000,
            baseline_offset_ns: base_ms * 1_000_000,
            p95_offset_ns: raw_ms * 1_000_000,
            jitter_ms: 0.2,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 100.0,
            residual_mbps: 100.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
        };
        let obs = BTreeMap::from([
            (EdgeKey::new(n1, n2), mk_o(10, 10)),
            (EdgeKey::new(n2, n1), mk_o(10, 10)),
        ]);
        let mut warm = GaugeWarmState::default();
        let resp = run_compute_job(
            ComputeReq {
                topology_gen: 1,
                stats_tick_gen: 1,
                now_ns: 1_000_000_000,
                my_id: n1,
                reset_nodes: Vec::new(),
                admin_down: BTreeSet::new(),
                silent_down: BTreeSet::new(),
                observations: obs.into(),
                indep_rtts: Default::default(),
                transport_adjustments: BTreeMap::new(),
                local_out_util: BTreeMap::new(),
                policy_specs: Vec::new(),
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
            },
            &mut warm,
        );
        assert!(resp.reopt_graph.is_none());
        assert!(resp.candidates.is_empty());
        assert_eq!(resp.self_load_compensated_edges, 0);
        assert_eq!(
            resp.effective_reopt_graph().edges.len(),
            resp.graph.edges.len()
        );
    }

    fn w53_obs(raw_ms: i64, base_ms: i64, mtu: u16) -> DirectedObservation {
        DirectedObservation {
            raw_offset_ns: raw_ms * 1_000_000,
            baseline_offset_ns: base_ms * 1_000_000,
            p95_offset_ns: raw_ms * 1_000_000,
            jitter_ms: 1.0,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 100.0,
            residual_mbps: 100.0,
            effective_mtu: mtu,
            mtu_verified: true,
            link_down: false,
        }
    }

    /// Triangle 1-2-3 with 1->2 bloated by self-load; `direct_mtu` applies to 1<->2 only.
    fn w53_req(direct_mtu: u16, util_1_2: f64, policy_specs: Vec<ComputePolicySpec>) -> ComputeReq {
        let (n1, n2, n3) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
        );
        let observations = BTreeMap::from([
            (EdgeKey::new(n1, n2), w53_obs(35, 20, direct_mtu)),
            (EdgeKey::new(n2, n1), w53_obs(20, 20, direct_mtu)),
            (EdgeKey::new(n1, n3), w53_obs(14, 14, 1420)),
            (EdgeKey::new(n3, n1), w53_obs(14, 14, 1420)),
            (EdgeKey::new(n3, n2), w53_obs(14, 14, 1420)),
            (EdgeKey::new(n2, n3), w53_obs(14, 14, 1420)),
        ]);
        ComputeReq {
            topology_gen: 1,
            stats_tick_gen: 1,
            now_ns: 1_000_000_000,
            my_id: n1,
            reset_nodes: Vec::new(),
            admin_down: BTreeSet::new(),
            silent_down: BTreeSet::new(),
            observations: observations.into(),
            indep_rtts: Default::default(),
            transport_adjustments: BTreeMap::new(),
            local_out_util: BTreeMap::from([(n2, util_1_2)]),
            policy_specs,
            hyst_abs_ms: 3.0,
            hyst_rtt_pct: 0.10,
        }
    }

    fn w53_spec(
        objective: ObjectiveKind,
        max_hops: usize,
        req_mtu: u16,
        active: Option<&[u16]>,
    ) -> ComputePolicySpec {
        (
            0,
            NodeId::new(2).unwrap(),
            objective,
            max_hops,
            0.02,
            None,
            None,
            false,
            req_mtu,
            active.map(|h| h.iter().map(|&n| NodeId::new(n).unwrap()).collect()),
            None,
        )
    }

    fn w53_run(req: ComputeReq) -> (ComputeResp, usize) {
        BASE_DENSE_BUILDS.with(|n| n.set(0));
        let resp = run_compute_job(req, &mut GaugeWarmState::default());
        (resp, BASE_DENSE_BUILDS.with(|n| n.get()))
    }

    fn assert_inert(c: &ComputeCandidate) {
        assert!(c.0.is_none() && c.1.is_none() && c.2.is_none() && !c.3 && !c.4);
    }

    #[test]
    fn flex_algo_only_policy_set_skips_dense_and_reopt_graphs() {
        let specs = vec![
            w53_spec(ObjectiveKind::FlexAlgo, 5, 0, None),
            w53_spec(ObjectiveKind::FlexAlgo, 1, 1400, None),
        ];
        let (resp, builds) = w53_run(w53_req(1300, 0.85, specs));
        assert_eq!(resp.candidates.len(), 2);
        resp.candidates.iter().for_each(assert_inert);
        assert_eq!(resp.self_load_compensated_edges, 1);
        assert!(resp.reopt_graph.is_none());
        assert_eq!(builds, 0);
    }

    #[test]
    fn mixed_flex_and_min_latency_candidates_stay_index_aligned() {
        let specs = vec![
            w53_spec(ObjectiveKind::FlexAlgo, 5, 0, None),
            w53_spec(ObjectiveKind::MinLatency, 5, 0, None),
            w53_spec(ObjectiveKind::MinLatency, 5, 0, None),
        ];
        let (resp, builds) = w53_run(w53_req(1420, 0.0, specs));
        assert_eq!(resp.candidates.len(), 3);
        assert_inert(&resp.candidates[0]);
        let (n1, n2) = (NodeId::new(1).unwrap(), NodeId::new(2).unwrap());
        let eager = solve_color10_cached_mtu_pen(
            &resp.graph,
            &resp.graph.to_dense(),
            &mut SingleSourceCache::new(),
            n1,
            n2,
            5,
            0.02,
            true,
            0,
            SoftCapPenalty::NONE,
        )
        .unwrap()
        .0;
        for c in &resp.candidates[1..] {
            let got = c.0.as_ref().unwrap();
            assert_eq!(got.hops, eager.hops);
            assert_eq!(got.cost_ms.to_bits(), eager.cost_ms.to_bits());
        }
        assert_eq!(builds, 1);
    }

    #[test]
    fn all_reopt_policy_set_skips_base_dense_graph() {
        let specs = vec![w53_spec(ObjectiveKind::MinLatency, 5, 0, Some(&[1, 2]))];
        let (resp, builds) = w53_run(w53_req(1420, 0.85, specs));
        assert!(resp.reopt_graph.is_some());
        assert_eq!(
            resp.candidates[0].0.as_ref().unwrap().hops,
            vec![NodeId::new(1).unwrap(), NodeId::new(2).unwrap()]
        );
        assert_eq!(builds, 0);
    }

    #[test]
    fn all_reopt_policy_set_still_reports_mtu_infeasible() {
        // Direct 1->2 fails MTU and the MTU-OK active path exceeds max_hops, so only the
        // base-graph probe needs the base dense form; it is built once for both policies.
        let spec = w53_spec(ObjectiveKind::MinLatency, 1, 1400, Some(&[1, 3, 2]));
        let (resp, builds) = w53_run(w53_req(1300, 0.85, vec![spec.clone(), spec]));
        assert!(resp.reopt_graph.is_some());
        for c in &resp.candidates {
            assert!(c.0.is_none() && c.4);
        }
        assert_eq!(builds, 1);
    }

    /// Symmetric link `a <-> b` as `(a, b, one_way_ms, capacity_mbps)`.
    type W31Link = (u16, u16, i64, f64);

    /// `4 <-> 5` is a negative 2-cycle, so `C = {4, 5}` and `graph` solves at unit cost.
    const W31_CYCLE: [W31Link; 2] = [(1, 4, 10, 1000.0), (4, 5, -5, 1000.0)];

    fn w31_obs(links: &[W31Link]) -> BTreeMap<EdgeKey, DirectedObservation> {
        let n = |i: u16| NodeId::new(i).unwrap();
        let mut obs = BTreeMap::new();
        for &(a, b, ms, cap) in links.iter().chain(W31_CYCLE.iter()) {
            for k in [EdgeKey::new(n(a), n(b)), EdgeKey::new(n(b), n(a))] {
                let mut o = w53_obs(ms, ms, 1420);
                o.capacity_mbps = cap;
                o.residual_mbps = cap;
                obs.insert(k, o);
            }
        }
        obs
    }

    fn w31_lossy(obs: &mut BTreeMap<EdgeKey, DirectedObservation>, a: u16, b: u16) {
        let k = EdgeKey::new(NodeId::new(a).unwrap(), NodeId::new(b).unwrap());
        let o = obs.get_mut(&k).unwrap();
        o.loss_short = 0.5;
        o.loss_long = 0.5;
    }

    fn w31_path(hops: &[u16]) -> Vec<NodeId> {
        hops.iter().map(|&h| NodeId::new(h).unwrap()).collect()
    }

    /// Policy `1 -> 2` whose active path `1 -> 3 -> 2` (if given) lost its first hop.
    fn w31_req(
        obs: BTreeMap<EdgeKey, DirectedObservation>,
        objective: ObjectiveKind,
        active: Option<&[u16]>,
        prev_bk: Option<&[u16]>,
        local_out_util: BTreeMap<NodeId, f64>,
    ) -> ComputeReq {
        let n = |i: u16| NodeId::new(i).unwrap();
        let mut req = w53_req(1420, 0.0, Vec::new());
        req.observations = Arc::new(obs);
        req.admin_down = BTreeSet::from([n(3)]);
        req.local_out_util = local_out_util;
        req.policy_specs = vec![(
            0,
            n(2),
            objective,
            5,
            0.02,
            None,
            None,
            false,
            0,
            active.map(w31_path),
            prev_bk.map(w31_path),
        )];
        req
    }

    fn w31_solve(req: ComputeReq, warm: &mut GaugeWarmState) -> ComputeResp {
        let n = |i: u16| NodeId::new(i).unwrap();
        let resp = run_compute_job(req, warm);
        let sol = resp.solution.as_ref().unwrap();
        assert!(resp.graph.negative_cycle);
        assert_eq!(
            sol.scoped_negative_cycle_nodes,
            Some(BTreeSet::from([n(4), n(5)]))
        );
        resp
    }

    fn w31_run(
        obs: BTreeMap<EdgeKey, DirectedObservation>,
        objective: ObjectiveKind,
        active: Option<&[u16]>,
        local_out_util: BTreeMap<NodeId, f64>,
    ) -> ComputeResp {
        let req = w31_req(obs, objective, active, None, local_out_util);
        w31_solve(req, &mut GaugeWarmState::default())
    }

    fn w31_ids(path: &Option<AbstractPath>) -> Vec<u16> {
        path.as_ref()
            .map(|p| p.hops.iter().map(|h| h.get()).collect())
            .unwrap_or_default()
    }

    /// Both slot paths of a Color 30 candidate, sorted.
    fn w31_pair(resp: &ComputeResp) -> Vec<Vec<u16>> {
        let (_, pri, bk, _, _) = &resp.candidates[0];
        let mut pair = vec![w31_ids(pri), w31_ids(bk)];
        pair.sort();
        pair
    }

    fn w31_failover(links: &[W31Link], objective: ObjectiveKind) -> ComputeResp {
        w31_run(w31_obs(links), objective, Some(&[1, 3, 2]), BTreeMap::new())
    }

    /// Direct `1 -> 2` costs 80 ms, `1 -> 6 -> 2` costs 20 ms; both are one or two unit hops.
    const W31_TWO_WAYS: [W31Link; 4] = [
        (1, 3, 1, 1000.0),
        (1, 2, 80, 1000.0),
        (1, 6, 10, 1000.0),
        (6, 2, 10, 1000.0),
    ];

    #[test]
    fn failover_prefers_scoped_real_latency_over_unit_cost() {
        let resp = w31_failover(&W31_TWO_WAYS, ObjectiveKind::MinLatency);
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 6, 2]);
    }

    /// Pruned graph cannot reach `2`; through C, `1 -> 4 -> 2` is lossy and `1 -> 4 -> 6 -> 2` clean.
    fn w31_clean_only_long_through_c() -> BTreeMap<EdgeKey, DirectedObservation> {
        let mut obs = w31_obs(&[
            (1, 3, 1, 1000.0),
            (4, 2, 10, 1000.0),
            (4, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
        ]);
        w31_lossy(&mut obs, 4, 2);
        obs
    }

    #[test]
    fn color10_failover_within_loss_through_c_when_scoped_unreachable() {
        let resp = w31_run(
            w31_clean_only_long_through_c(),
            ObjectiveKind::MinLatency,
            Some(&[1, 3, 2]),
            BTreeMap::new(),
        );
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 4, 6, 2]);
    }

    #[test]
    fn color10_failover_within_loss_through_c_over_lossy_scoped() {
        let mut obs = w31_obs(&[(1, 3, 1, 1000.0), (1, 2, 80, 1000.0), (4, 2, 10, 1000.0)]);
        w31_lossy(&mut obs, 1, 2);
        let resp = w31_run(
            obs,
            ObjectiveKind::MinLatency,
            Some(&[1, 3, 2]),
            BTreeMap::new(),
        );
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 4, 2]);
    }

    #[test]
    fn color10_initial_install_within_loss_through_c() {
        let resp = w31_run(
            w31_clean_only_long_through_c(),
            ObjectiveKind::MinLatency,
            None,
            BTreeMap::new(),
        );
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 4, 6, 2]);
    }

    #[test]
    fn color20_failover_uses_real_latency_at_equal_bottleneck() {
        let resp = w31_failover(&W31_TWO_WAYS, ObjectiveKind::WidestPath);
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 6, 2]);
    }

    #[test]
    fn color20_failover_never_lowers_bottleneck() {
        let links = [(1, 3, 1, 1000.0), (1, 2, 10, 10.0), (4, 2, 10, 1000.0)];
        let resp = w31_failover(&links, ObjectiveKind::WidestPath);
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 4, 2]);
    }

    #[test]
    fn failover_falls_back_to_base_when_only_path_crosses_c() {
        let links = [(1, 3, 1, 1000.0), (4, 2, 10, 1000.0)];
        let resp = w31_failover(&links, ObjectiveKind::MinLatency);
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 4, 2]);
    }

    #[test]
    fn color10_failover_rejects_lossy_scoped_path_when_base_is_clean() {
        let mut obs = w31_obs(&[
            (1, 3, 1, 1000.0),
            (4, 2, 10, 1000.0),
            (1, 6, 10, 1000.0),
            (6, 7, 10, 1000.0),
            (7, 2, 10, 1000.0),
        ]);
        w31_lossy(&mut obs, 6, 7);
        let resp = w31_run(
            obs,
            ObjectiveKind::MinLatency,
            Some(&[1, 3, 2]),
            BTreeMap::new(),
        );
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 4, 2]);
    }

    #[test]
    fn failover_scoped_graph_ignores_self_load_clamp() {
        // Unclamped: 1-6-2 = 40 ms, 1-7-2 = 30 ms. The H13 clamp would bring 1-6-2 to ~20 ms.
        let mut obs = w31_obs(&[
            (1, 3, 1, 1000.0),
            (1, 6, 30, 1000.0),
            (6, 2, 10, 1000.0),
            (1, 7, 15, 1000.0),
            (7, 2, 15, 1000.0),
        ]);
        let k = EdgeKey::new(NodeId::new(1).unwrap(), NodeId::new(6).unwrap());
        obs.get_mut(&k).unwrap().baseline_offset_ns = 10_000_000;
        let util = BTreeMap::from([(NodeId::new(6).unwrap(), 0.95)]);
        let resp = w31_run(obs, ObjectiveKind::MinLatency, Some(&[1, 3, 2]), util);
        assert!(resp.self_load_compensated_edges > 0);
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 7, 2]);
    }

    #[test]
    fn initial_install_falls_back_when_c_is_cut_set() {
        let resp = w31_run(
            w31_obs(&[(4, 2, 10, 1000.0)]),
            ObjectiveKind::MinLatency,
            None,
            BTreeMap::new(),
        );
        assert_eq!(w31_ids(&resp.candidates[0].0), vec![1, 4, 2]);
    }

    #[test]
    fn color30_failover_uses_scoped_node_disjoint_pair() {
        let links = [
            (1, 3, 1, 1000.0),
            (1, 2, 80, 1000.0),
            (1, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
            (4, 2, 10, 1000.0),
        ];
        let resp = w31_failover(&links, ObjectiveKind::DisjointPair);
        assert_eq!(w31_pair(&resp), vec![vec![1, 2], vec![1, 6, 2]]);
    }

    #[test]
    fn color30_failover_keeps_backup_when_scoped_has_none() {
        let links = [(1, 3, 1, 1000.0), (1, 2, 80, 1000.0), (4, 2, 10, 1000.0)];
        let resp = w31_failover(&links, ObjectiveKind::DisjointPair);
        assert_eq!(w31_pair(&resp), vec![vec![1, 2], vec![1, 4, 2]]);
    }

    #[test]
    fn color30_failover_keeps_node_disjoint_over_scoped_edge_disjoint() {
        // Without `C` every pair shares node 6.
        let links = [
            (1, 3, 1, 1000.0),
            (1, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
            (1, 7, 10, 1000.0),
            (7, 6, 10, 1000.0),
            (6, 8, 10, 1000.0),
            (8, 2, 10, 1000.0),
            (4, 2, 10, 1000.0),
        ];
        let resp = w31_failover(&links, ObjectiveKind::DisjointPair);
        let pair = w31_pair(&resp);
        assert!(pair.contains(&vec![1, 4, 2]), "{pair:?}");
    }

    #[test]
    fn color30_failover_keeps_within_loss_pair_over_lossy_scoped_pair() {
        let mut obs = w31_obs(&[
            (1, 3, 1, 1000.0),
            (1, 2, 80, 1000.0),
            (1, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
            (4, 2, 10, 1000.0),
        ]);
        w31_lossy(&mut obs, 6, 2);
        let resp = w31_run(
            obs,
            ObjectiveKind::DisjointPair,
            Some(&[1, 3, 2]),
            BTreeMap::new(),
        );
        assert_eq!(w31_pair(&resp), vec![vec![1, 2], vec![1, 4, 2]]);
    }

    /// `(cand, primary slot, backup slot, degraded)` of the only candidate.
    fn w31_slots(resp: &ComputeResp) -> (Vec<u16>, Vec<u16>, Vec<u16>, bool) {
        let (cand, pri, bk, deg, _) = &resp.candidates[0];
        (w31_ids(cand), w31_ids(pri), w31_ids(bk), *deg)
    }

    fn w31_c30(obs: BTreeMap<EdgeKey, DirectedObservation>, active: Option<&[u16]>) -> ComputeResp {
        w31_run(obs, ObjectiveKind::DisjointPair, active, BTreeMap::new())
    }

    /// Without `C` there is only the direct path; the sole backup is `1 -> 4 -> 2`.
    const W31_BK_VIA_C: [W31Link; 3] = [(1, 3, 1, 1000.0), (1, 2, 80, 1000.0), (4, 2, 10, 1000.0)];

    #[test]
    fn color30_initial_install_fills_backup_through_c() {
        let resp = w31_c30(w31_obs(&W31_BK_VIA_C), None);
        assert_eq!(
            w31_slots(&resp),
            (vec![1, 2], vec![1, 2], vec![1, 4, 2], false)
        );
    }

    #[test]
    fn color30_reopt_fills_backup_without_previous() {
        let resp = w31_c30(w31_obs(&W31_BK_VIA_C), Some(&[1, 2]));
        assert_eq!(
            w31_slots(&resp),
            (vec![1, 2], vec![1, 2], vec![1, 4, 2], false)
        );
    }

    #[test]
    fn color30_fill_never_takes_primary_from_base() {
        let links = [(1, 6, 30, 1000.0), (6, 2, 30, 1000.0), (4, 2, 1, 1000.0)];
        let resp = w31_c30(w31_obs(&links), None);
        assert_eq!(
            w31_slots(&resp),
            (vec![1, 6, 2], vec![1, 6, 2], vec![1, 4, 2], false)
        );
    }

    /// A usable pruned backup is not traded for a path through `C` on node-disjointness alone:
    /// failing over onto it would freeze the policy there until the cycle clears.
    #[test]
    fn color30_reopt_keeps_usable_node_sharing_backup() {
        let links = [
            (1, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
            (1, 7, 10, 1000.0),
            (7, 6, 10, 1000.0),
            (6, 8, 10, 1000.0),
            (8, 2, 10, 1000.0),
            (4, 2, 10, 1000.0),
        ];
        let resp = w31_c30(w31_obs(&links), None);
        assert_eq!(
            w31_slots(&resp),
            (vec![1, 6, 2], vec![1, 6, 2], vec![1, 7, 6, 8, 2], false)
        );
    }

    #[test]
    fn color30_reopt_upgrades_lossy_backup() {
        let mut obs = w31_obs(&[
            (1, 2, 80, 1000.0),
            (1, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
            (4, 2, 10, 1000.0),
        ]);
        w31_lossy(&mut obs, 6, 2);
        let resp = w31_c30(obs, None);
        assert_eq!(
            w31_slots(&resp),
            (vec![1, 2], vec![1, 2], vec![1, 4, 2], false)
        );
    }

    /// The primary stays lossy either way; only the backup leg can improve, and the policy still
    /// reports degraded.
    #[test]
    fn color30_reopt_upgrades_backup_of_lossy_primary() {
        let mut obs = w31_obs(&[
            (1, 2, 80, 1000.0),
            (1, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
            (4, 2, 10, 1000.0),
        ]);
        w31_lossy(&mut obs, 1, 2);
        w31_lossy(&mut obs, 6, 2);
        let resp = w31_c30(obs, None);
        assert_eq!(
            w31_slots(&resp),
            (vec![1, 6, 2], vec![1, 6, 2], vec![1, 4, 2], true)
        );
    }

    /// `1 -> 4 -> 7 -> 6 -> 8 -> 2` would cross primary link `6 - 7` in reverse.
    #[test]
    fn color30_fill_rejects_primary_link_in_reverse() {
        let links = [
            (1, 6, 10, 1000.0),
            (6, 7, 10, 1000.0),
            (7, 2, 10, 1000.0),
            (6, 8, 10, 1000.0),
            (8, 2, 20, 1000.0),
            (4, 7, 10, 1000.0),
        ];
        let resp = w31_c30(w31_obs(&links), None);
        assert_eq!(
            w31_slots(&resp),
            (vec![1, 6, 7, 2], vec![1, 6, 7, 2], vec![], true)
        );
    }

    #[test]
    fn color30_reopt_keeps_scoped_pair_when_top_tier() {
        let links = [
            (1, 2, 80, 1000.0),
            (1, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
            (4, 2, 10, 1000.0),
        ];
        let resp = w31_c30(w31_obs(&links), None);
        assert_eq!(w31_pair(&resp), vec![vec![1, 2], vec![1, 6, 2]]);
    }

    /// One lossy tick fills a backup through `C`; once the clean pruned backup returns it must
    /// replace the fill without having to win on cost.
    #[test]
    fn color30_fill_does_not_stick_after_pruned_backup_recovers() {
        let links = [
            (1, 2, 80, 1000.0),
            (1, 6, 10, 1000.0),
            (6, 2, 10, 1000.0),
            (4, 2, 10, 1000.0),
        ];
        let mut warm = GaugeWarmState::default();
        let mut obs = w31_obs(&links);
        w31_lossy(&mut obs, 6, 2);
        let req = w31_req(
            obs,
            ObjectiveKind::DisjointPair,
            None,
            None,
            BTreeMap::new(),
        );
        let first = w31_slots(&w31_solve(req, &mut warm));
        assert_eq!(first.2, vec![1, 4, 2]);

        let req = w31_req(
            w31_obs(&links),
            ObjectiveKind::DisjointPair,
            Some(&first.0),
            Some(&first.2),
            BTreeMap::new(),
        );
        assert_eq!(
            w31_slots(&w31_solve(req, &mut warm)),
            (vec![1, 6, 2], vec![1, 2], vec![1, 6, 2], false)
        );
    }

    /// Accepted cost of the fill: traffic that fails over onto it stays frozen there.
    #[test]
    fn color30_traffic_on_filled_backup_is_frozen() {
        let resp = w31_c30(w31_obs(&W31_BK_VIA_C), Some(&[1, 2]));
        let (_, _, bk, _, _) = &resp.candidates[0];
        assert!(is_policy_neg_frozen(
            resp.solution.as_deref(),
            resp.graph.negative_cycle,
            bk.as_ref().map(|b| b.hops.as_slice()),
        ));
    }

    /// The fill is chosen by hop count, so it must not displace a still-valid backup on cost.
    #[test]
    fn color30_fill_keeps_valid_previous_backup() {
        let obs = w31_obs(&[
            (1, 2, 80, 1000.0),
            (4, 6, 10, 1000.0),
            (6, 2, 100, 1000.0),
            (4, 2, 10, 1000.0),
        ]);
        let req = w31_req(
            obs,
            ObjectiveKind::DisjointPair,
            Some(&[1, 2]),
            Some(&[1, 4, 6, 2]),
            BTreeMap::new(),
        );
        let resp = w31_solve(req, &mut GaugeWarmState::default());
        assert_eq!(
            w31_slots(&resp),
            (vec![1, 2], vec![1, 2], vec![1, 4, 6, 2], false)
        );
    }

    #[test]
    fn color30_filled_backup_is_stable_across_ticks() {
        let mut warm = GaugeWarmState::default();
        let want = (vec![1, 2], vec![1, 2], vec![1, 4, 2], false);
        let mut active: Option<Vec<u16>> = None;
        let mut prev_bk: Option<Vec<u16>> = None;
        for direct_ms in [80, 80, 81] {
            let mut links = W31_BK_VIA_C;
            links[1].2 = direct_ms;
            let req = w31_req(
                w31_obs(&links),
                ObjectiveKind::DisjointPair,
                active.as_deref(),
                prev_bk.as_deref(),
                BTreeMap::new(),
            );
            let resp = w31_solve(req, &mut warm);
            let got = w31_slots(&resp);
            assert_eq!(got, want);
            active = Some(got.0);
            prev_bk = Some(got.2);
        }
    }

    #[test]
    fn stabilize_backup_rejects_primary_link_in_reverse() {
        let n = |i: u16| NodeId::new(i).unwrap();
        let mut g = TopologyGraph::new();
        for (a, b) in [
            (1, 6),
            (6, 7),
            (7, 2),
            (1, 4),
            (4, 7),
            (7, 6),
            (6, 8),
            (8, 2),
        ] {
            g.insert_edge(
                n(a),
                n(b),
                GraphEdge {
                    delay_ms: 10.0,
                    jitter_ms: 0.0,
                    loss_ratio: 0.0,
                    rtt_ms: 20.0,
                    capacity_mbps: 100.0,
                    residual_mbps: 100.0,
                    effective_mtu: 1420,
                    mtu_verified: true,
                    link_down: false,
                },
            );
        }
        let kept = stabilize_backup_slot_path(
            &g,
            &w31_path(&[1, 6, 7, 2]),
            Some(&w31_path(&[1, 4, 7, 6, 8, 2])),
            None,
            5,
            false,
            0,
            0.02,
            5.0,
            0.1,
        );
        assert!(kept.is_none(), "{kept:?}");
    }

    #[test]
    fn hand_off_shares_only_when_the_tick_still_reads_the_map() {
        let mut map = Arc::new(BTreeMap::from([(1u8, 2u8)]));
        let original = Arc::as_ptr(&map);
        let shared = hand_off(&mut map, true);
        assert!(Arc::ptr_eq(&shared, &map));
        drop(shared);
        let moved = hand_off(&mut map, false);
        assert_eq!(Arc::as_ptr(&moved), original);
        assert_eq!(Arc::strong_count(&moved), 1);
        assert!(map.is_empty());
    }

    #[test]
    fn run_compute_job_releases_shared_observations() {
        let n = |i: u16| NodeId::new(i).unwrap();
        let mut obs = BTreeMap::new();
        for peer in 2..=4 {
            for key in [EdgeKey::new(n(1), n(peer)), EdgeKey::new(n(peer), n(1))] {
                let mut o = w53_obs(14, 14, 1420);
                o.loss_short = if peer < 4 { 0.10 } else { 0.0 };
                o.link_down = peer == 2;
                obs.insert(key, o);
            }
        }
        let shared = Arc::new(obs);
        let mut req = w53_req(1420, 0.0, Vec::new());
        req.observations = Arc::clone(&shared);
        assert!(detect_local_uplink_congestion_obs(
            &shared,
            n(1),
            &req.admin_down,
            &req.silent_down
        ));
        let resp = run_compute_job(req, &mut GaugeWarmState::default());
        assert!(resp.graph.edges.contains_key(&EdgeKey::new(n(1), n(2))));
        assert_eq!(Arc::strong_count(&shared), 1);
        assert!(shared[&EdgeKey::new(n(1), n(2))].link_down);
    }

    /// Both directions of each `(a, b, one-way ms)` link.
    fn pm_graph(links: &[(u16, u16, f64)]) -> TopologyGraph {
        let mut g = TopologyGraph::new();
        for &(a, b, delay_ms) in links {
            let e = GraphEdge {
                delay_ms,
                jitter_ms: 0.0,
                loss_ratio: 0.0,
                rtt_ms: delay_ms * 2.0,
                capacity_mbps: 100.0,
                residual_mbps: 100.0,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: false,
            };
            g.insert_edge(nid(a), nid(b), e);
            g.insert_edge(nid(b), nid(a), e);
        }
        g
    }

    fn nid(n: u16) -> NodeId {
        NodeId::new(n).unwrap()
    }

    fn hops(path: &[u16]) -> Vec<NodeId> {
        path.iter().map(|&n| nid(n)).collect()
    }

    /// Direct 30 ms one-way, via-3 10 ms, via-4 70 ms (the netns `cheap_c` shape).
    fn pm_three_paths() -> TopologyGraph {
        pm_graph(&[
            (1, 2, 30.0),
            (1, 3, 5.0),
            (3, 2, 5.0),
            (1, 4, 35.0),
            (4, 2, 35.0),
        ])
    }

    /// Slot 0 on the newest entry and unanswered for the whole silence bound, slot 1 bound to `bk`.
    fn pm_memory(failed: &[&[u16]], bk: &[u16], bk_alive: bool, bk_silent: bool) -> PathMemory {
        PathMemory {
            failed: failed.iter().map(|p| hops(p)).collect(),
            probing: hops(failed[failed.len() - 1]),
            pri_healthy: false,
            pri_answering: false,
            pri_silent: true,
            bk_hops: hops(bk),
            bk_alive,
            bk_silent,
            unanswered: Vec::new(),
        }
    }

    struct Steer {
        graph: TopologyGraph,
        down: BTreeSet<NodeId>,
        active: Option<Vec<u16>>,
        req_mtu: u16,
        congested: bool,
    }

    impl Steer {
        fn on(graph: TopologyGraph, active: &[u16]) -> Self {
            Self {
                graph,
                down: BTreeSet::new(),
                active: Some(active.to_vec()),
                req_mtu: 0,
                congested: false,
            }
        }

        /// `apply_path_memory` as the runtime calls it, given compute's candidate and slots.
        fn run(&self, mem: Option<&PathMemory>, computed: [Option<&[u16]>; 3]) -> PathChoice {
            let mut rule = mk_runtime(ObjectiveKind::DisjointPair).rule;
            rule.endpoint = nid(2);
            let params = SolveParams::for_rule(nid(1), &rule, 5, self.req_mtu, true);
            let summarize = |p: &[u16]| {
                self.graph
                    .summarize_path(&hops(p))
                    .unwrap_or_else(|| mk_path(p))
            };
            let active = self.active.as_deref().map(summarize);
            let (cur_valid, cur_cost) = match &active {
                Some(a) => {
                    let c = eval_path_in_graph(a, &self.graph, &self.down, false, self.req_mtu);
                    (c.is_some(), c.map(|c| c.0))
                }
                None => (true, None),
            };
            let view = PathView {
                graph: &self.graph,
                reopt_graph: &self.graph,
                c_nodes: None,
                params: &params,
                down: &self.down,
                active: active.as_ref(),
                cur_valid,
                cur_cost,
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
                congested: self.congested,
            };
            let [cand, pri, bk] = computed.map(|p| p.map(summarize));
            apply_path_memory(mem, &view, cand, pri, bk)
        }
    }

    /// `(candidate, slot 0, slot 1, leave)`.
    fn chosen(c: PathChoice) -> (Vec<u16>, Vec<u16>, Vec<u16>, bool) {
        let ids = |p: Option<AbstractPath>| {
            p.map(|p| p.hops.iter().map(|h| h.get()).collect())
                .unwrap_or_default()
        };
        (ids(c.cand), ids(c.pri_slot), ids(c.bk_slot), c.leave)
    }

    fn pm(
        cand: &[u16],
        pri: &[u16],
        bk: &[u16],
        leave: bool,
    ) -> (Vec<u16>, Vec<u16>, Vec<u16>, bool) {
        (cand.to_vec(), pri.to_vec(), bk.to_vec(), leave)
    }

    const DIRECT: &[u16] = &[1, 2];
    const VIA3: &[u16] = &[1, 3, 2];
    const VIA4: &[u16] = &[1, 4, 2];

    #[test]
    fn path_memory_empty_is_the_identity() {
        let s = Steer::on(pm_three_paths(), VIA4);
        let out = s.run(None, [Some(DIRECT), Some(VIA4), Some(VIA3)]);
        assert_eq!(chosen(out), pm(DIRECT, VIA4, VIA3, false));
        assert_eq!(
            chosen(s.run(None, [None, None, None])),
            pm(&[], &[], &[], false)
        );
    }

    #[test]
    fn path_memory_never_proposes_a_remembered_path() {
        // Only the failed direct path and the detour: compute's pair and its flip both offer direct.
        let s = Steer::on(pm_graph(&[(1, 2, 30.0), (1, 4, 35.0), (4, 2, 35.0)]), VIA4);
        let mem = pm_memory(&[DIRECT], VIA4, true, false);
        for computed in [
            [DIRECT, DIRECT, VIA4],
            [DIRECT, VIA4, DIRECT],
            [VIA4, VIA4, DIRECT],
        ] {
            let out = s.run(Some(&mem), computed.map(Some));
            assert_eq!(chosen(out), pm(VIA4, DIRECT, VIA4, false), "{computed:?}");
        }
    }

    #[test]
    fn path_memory_holds_an_unproven_challenger_and_proposes_a_proven_one() {
        let s = Steer::on(pm_three_paths(), VIA4);
        let computed = [Some(VIA3), Some(VIA3), Some(DIRECT)];
        // Slot 1 still on the active path: via-3 goes to slot 1 to be proven, traffic stays.
        let mem = pm_memory(&[DIRECT], VIA4, true, false);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(VIA4, DIRECT, VIA3, false)
        );
        let mem = pm_memory(&[DIRECT], VIA3, false, false);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(VIA4, DIRECT, VIA3, false)
        );
        // A silent one is never proposed, and stays under probe.
        let mem = pm_memory(&[DIRECT], VIA3, false, true);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(VIA4, DIRECT, VIA3, false)
        );
        let mem = pm_memory(&[DIRECT], VIA3, true, false);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(VIA3, DIRECT, VIA3, false)
        );
    }

    #[test]
    fn path_memory_discretionary_move_needs_the_hysteresis_margin() {
        // Direct failed; via-3 is only 2 ms under the active via-4.
        let s = Steer::on(
            pm_graph(&[
                (1, 2, 30.0),
                (1, 3, 34.0),
                (3, 2, 34.0),
                (1, 4, 35.0),
                (4, 2, 35.0),
            ]),
            VIA4,
        );
        let mem = pm_memory(&[DIRECT], VIA3, true, false);
        let out = s.run(Some(&mem), [Some(VIA3), Some(VIA3), Some(DIRECT)]);
        assert_eq!(chosen(out), pm(VIA4, DIRECT, VIA4, false));
    }

    #[test]
    fn path_memory_keeps_the_challenger_under_proof_against_a_near_equal_one() {
        let s = Steer::on(
            pm_graph(&[
                (1, 2, 30.0),
                (1, 3, 5.0),
                (3, 2, 5.0),
                (1, 5, 5.2),
                (5, 2, 5.2),
                (1, 4, 35.0),
                (4, 2, 35.0),
            ]),
            VIA4,
        );
        let via5: &[u16] = &[1, 5, 2];
        let computed = [Some(VIA3), Some(VIA3), Some(DIRECT)];
        let mem = pm_memory(&[DIRECT], via5, false, false);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(VIA4, DIRECT, via5, false)
        );
        let mem = pm_memory(&[DIRECT], via5, false, true);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(VIA4, DIRECT, VIA3, false)
        );
    }

    #[test]
    fn path_memory_keeps_a_clean_active_over_a_primary_sharing_a_failed_link() {
        // 1-3-2 failed on the 3-2 hop; 1-4-3-2 (15 ms) still crosses it, direct is clean.
        let g = || {
            pm_graph(&[
                (1, 2, 30.0),
                (1, 3, 5.0),
                (3, 2, 5.0),
                (1, 4, 5.0),
                (4, 3, 5.0),
                (4, 2, 35.0),
            ])
        };
        let across: &[u16] = &[1, 4, 3, 2];
        let mem = pm_memory(&[VIA3], DIRECT, true, false);
        let computed = [Some(across), Some(DIRECT), Some(across)];
        let out = Steer::on(g(), DIRECT).run(Some(&mem), computed);
        assert_eq!(chosen(out), pm(DIRECT, VIA3, DIRECT, false));
        // The 1-3 link goes down: no entry is probeable, so slot 0 follows the traffic and slot 1
        // takes a backup clear of the failed links.
        let mut cut = Steer::on(g(), DIRECT);
        cut.graph.edges.remove(&EdgeKey::new(nid(1), nid(3)));
        let out = cut.run(Some(&mem), computed);
        assert_eq!(chosen(out), pm(DIRECT, DIRECT, VIA4, false));
        // A down first hop releases slot 0 the same way while the edge is still in the graph.
        let mut down = Steer::on(g(), DIRECT);
        down.down.insert(nid(3));
        assert_eq!(
            chosen(down.run(Some(&mem), computed)),
            pm(DIRECT, DIRECT, VIA4, false)
        );
    }

    #[test]
    fn path_memory_backup_of_a_released_slot_is_not_churned_by_jitter() {
        // Direct is link-down, so S-BFD protects via-3 again. Backups via-4 and via-5 are 0.4 ms apart.
        let g = |via5_ms| {
            pm_graph(&[
                (1, 3, 5.0),
                (3, 2, 5.0),
                (1, 4, 35.0),
                (4, 2, 35.0),
                (1, 5, via5_ms),
                (5, 2, via5_ms),
            ])
        };
        let computed = [Some(VIA3), Some(VIA3), Some(VIA4)];
        let mem = pm_memory(&[DIRECT], VIA4, true, false);
        let out = Steer::on(g(34.8), VIA3).run(Some(&mem), computed);
        assert_eq!(chosen(out), pm(VIA3, VIA3, VIA4, false));
        // A backup cheaper by more than the hysteresis margin still takes the slot.
        let out = Steer::on(g(10.0), VIA3).run(Some(&mem), computed);
        assert_eq!(chosen(out), pm(VIA3, VIA3, &[1, 5, 2], false));
    }

    #[test]
    fn path_memory_leaves_a_dead_remembered_active_at_once_and_keeps_an_answering_one() {
        let computed = [Some(DIRECT), Some(DIRECT), Some(VIA3)];
        let s = Steer::on(
            pm_graph(&[(1, 2, 30.0), (1, 4, 35.0), (4, 2, 35.0)]),
            DIRECT,
        );
        let computed4 = [Some(DIRECT), Some(DIRECT), Some(VIA4)];
        let mem = pm_memory(&[DIRECT], VIA4, true, false);
        assert_eq!(
            chosen(s.run(Some(&mem), computed4)),
            pm(VIA4, DIRECT, VIA4, true)
        );
        // Slot 0 healthy on it, or slot 1 alive on it, is an answer.
        let mut healthy = mem.clone();
        healthy.pri_healthy = true;
        healthy.pri_silent = false;
        assert!(!s.run(Some(&healthy), computed4).leave);
        let on_bk = pm_memory(&[DIRECT], DIRECT, true, false);
        assert!(!s.run(Some(&on_bk), computed4).leave);
        // The only path is held, and both slots probe it.
        let only = Steer::on(pm_graph(&[(1, 2, 30.0)]), DIRECT);
        let mem = pm_memory(&[DIRECT], DIRECT, false, true);
        assert_eq!(
            chosen(only.run(Some(&mem), computed)),
            pm(DIRECT, DIRECT, DIRECT, false)
        );
    }

    #[test]
    fn path_memory_keeps_slot1_on_a_held_failed_path_until_slot0_vouches_for_it() {
        // Traffic is on direct, the older entry; slot 0 watches via-4 and slot 1 shows direct alive.
        let s = Steer::on(pm_three_paths(), DIRECT);
        let computed = [Some(VIA3), Some(VIA3), Some(DIRECT)];
        let mem = pm_memory(&[DIRECT, VIA4], DIRECT, true, false);
        // Giving slot 1 to via-3 would leave direct unprobed, and so look dead a tick later.
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(DIRECT, VIA4, DIRECT, false)
        );
        // Once slot 0 watches direct and it answers, slot 1 is free to prove via-3.
        let mut watched = pm_memory(&[VIA4, DIRECT], DIRECT, true, false);
        watched.pri_healthy = true;
        assert_eq!(
            chosen(s.run(Some(&watched), computed)),
            pm(DIRECT, DIRECT, VIA3, false)
        );
    }

    #[test]
    fn path_memory_leaves_a_silent_shared_link_active_for_a_clean_path() {
        let g = pm_graph(&[
            (1, 2, 30.0),
            (1, 3, 5.0),
            (3, 2, 5.0),
            (1, 4, 5.0),
            (4, 3, 5.0),
        ]);
        let across: &[u16] = &[1, 4, 3, 2];
        let s = Steer::on(g, across);
        let computed = [Some(across), Some(across), Some(DIRECT)];
        let mem = pm_memory(&[VIA3], across, false, true);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(DIRECT, VIA3, DIRECT, true)
        );
        let mem = pm_memory(&[VIA3], across, false, false);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(across, VIA3, across, false)
        );
    }

    #[test]
    fn path_memory_falls_back_to_the_remembered_path_when_it_is_the_only_one() {
        // The active via-3 loses its second hop: only the remembered direct path is left.
        let mut s = Steer::on(pm_graph(&[(1, 2, 30.0), (1, 3, 25.0), (3, 2, 25.0)]), VIA3);
        s.graph.edges.remove(&EdgeKey::new(nid(3), nid(2)));
        let mem = pm_memory(&[DIRECT], VIA3, false, true);
        let out = s.run(Some(&mem), [None, None, None]);
        assert_eq!(out.cand.as_ref().map(|c| c.cost_ms), Some(30.0));
        assert_eq!(chosen(out), pm(DIRECT, DIRECT, DIRECT, false));
        // Not onto a path that fails the hard MTU.
        s.req_mtu = 1500;
        assert!(s.run(Some(&mem), [None, None, None]).cand.is_none());
    }

    #[test]
    fn path_memory_initial_install_skips_the_remembered_path() {
        let mut s = Steer::on(pm_three_paths(), DIRECT);
        s.active = None;
        let mem = pm_memory(&[DIRECT], VIA4, true, false);
        let out = s.run(Some(&mem), [Some(DIRECT), Some(DIRECT), Some(VIA4)]);
        assert_eq!(chosen(out), pm(VIA3, DIRECT, VIA3, false));
    }

    /// Feeds each choice back in as the next tick's state: traffic moves once and stays.
    #[test]
    fn path_memory_does_not_ping_pong() {
        for start in [DIRECT, VIA4] {
            let mut active = start.to_vec();
            let mut bk = VIA4.to_vec();
            let mut rebound = false;
            let mut moves = Vec::new();
            for _ in 0..8 {
                // Direct is dead; a rebound slot 1 needs a tick to answer.
                let dead = bk == DIRECT;
                let mem = pm_memory(&[DIRECT], &bk, !dead && !rebound, dead);
                let s = Steer::on(pm_three_paths(), &active);
                let out = chosen(s.run(Some(&mem), [Some(VIA3), Some(VIA3), Some(DIRECT)]));
                if out.0 != active {
                    active = out.0;
                    moves.push(active.clone());
                }
                rebound = out.2 != bk;
                bk = out.2;
            }
            assert_eq!(moves, vec![VIA3.to_vec()], "{start:?}");
        }
    }

    #[test]
    fn using_backup_stays_true_on_a_detour_around_a_remembered_path() {
        let mut st = SbfdSessionState::new(nid(1), nid(4), 0);
        st.failed = vec![hops(&[1, 4])];
        let state = Arc::new(std::sync::Mutex::new(st));
        let mut p = mk_runtime(ObjectiveKind::DisjointPair);
        p.sbfd = Some(Arc::clone(&state));
        p.sm.commit_install(1, mk_path(&[1, 3, 4]), true);
        // Slot 1 probes a challenger, not the active path.
        p.primary_slot_path = Some(mk_path(&[1, 4]));
        p.backup = Some(mk_path(&[1, 2, 4]));
        p.refresh_using_backup();
        assert!(p.using_backup);
        p.sm.commit_install(2, mk_path(&[1, 4]), true);
        p.refresh_using_backup();
        assert!(!p.using_backup);
        state.lock().unwrap().failed.clear();
        p.sm.commit_install(3, mk_path(&[1, 3, 4]), true);
        p.refresh_using_backup();
        assert!(!p.using_backup);
    }

    #[test]
    fn path_memory_does_not_leave_a_held_failed_path_on_a_single_slot0_gap() {
        // Traffic is on the remembered direct path, slot 1 proves via-3; slot 0 missed a reply.
        let s = Steer::on(pm_three_paths(), DIRECT);
        let computed = [Some(VIA3), Some(VIA3), Some(DIRECT)];
        for silent in [false, true] {
            let mut mem = pm_memory(&[DIRECT], VIA3, false, silent);
            mem.pri_silent = false;
            let out = s.run(Some(&mem), computed);
            assert!(!out.leave, "silent={silent}");
            assert_eq!(
                out.cand.map(|c| c.hops),
                Some(hops(DIRECT)),
                "silent={silent}"
            );
        }
    }

    /// The worker installed via-4 and remembered direct; its notice is still queued.
    #[test]
    fn path_memory_does_not_outbid_the_workers_backup_right_after_a_verdict() {
        let s = Steer::on(pm_three_paths(), DIRECT);
        let mut mem = pm_memory(&[DIRECT], VIA4, true, false);
        mem.pri_silent = false;
        let out = s.run(Some(&mem), [Some(VIA3), Some(VIA3), Some(DIRECT)]);
        assert!(!out.leave);
    }

    /// Path 1-5-2 failed at node 5: 1-6-5-7-2 shares no link with it but still crosses 5.
    fn pm_transit_node() -> TopologyGraph {
        pm_graph(&[
            (1, 5, 5.0),
            (5, 2, 5.0),
            (1, 6, 10.0),
            (6, 5, 8.0),
            (5, 7, 8.0),
            (7, 2, 9.0),
            (1, 8, 20.0),
            (8, 2, 20.0),
            (1, 9, 15.0),
            (9, 2, 15.0),
        ])
    }

    #[test]
    fn path_memory_ranks_a_path_through_a_failed_transit_node_behind_a_node_disjoint_one() {
        let failed: &[u16] = &[1, 5, 2];
        let traffic: &[u16] = &[1, 9, 2];
        let clear: &[u16] = &[1, 8, 2];
        // The active path goes away: the replacement avoids node 5 though it is dearer.
        let mut s = Steer::on(pm_transit_node(), traffic);
        s.graph.edges.remove(&EdgeKey::new(nid(9), nid(2)));
        let mem = pm_memory(&[failed], traffic, false, false);
        let out = s.run(Some(&mem), [None, None, None]);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(clear)));
        // So does the backup of a traffic path S-BFD protects again (link 1-5 down).
        let mut s = Steer::on(pm_transit_node(), traffic);
        s.graph.edges.remove(&EdgeKey::new(nid(1), nid(5)));
        let out = s.run(Some(&mem), [Some(traffic), Some(traffic), None]);
        assert_eq!(out.bk_slot.map(|c| c.hops), Some(hops(clear)));
    }

    #[test]
    fn path_memory_prefers_a_remembered_path_that_answers_over_a_silent_one() {
        // Direct is remembered but slot 0 hears it again; via-3 is silent; via-4 goes down.
        let mut s = Steer::on(pm_three_paths(), VIA4);
        s.graph.edges.remove(&EdgeKey::new(nid(4), nid(2)));
        let mut mem = pm_memory(&[DIRECT], VIA3, false, true);
        mem.pri_healthy = true;
        let out = s.run(Some(&mem), [Some(VIA3), Some(VIA3), Some(DIRECT)]);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(DIRECT)));
    }

    /// With two remembered paths, removing one link always leaves the other one to be chosen.
    #[test]
    fn path_memory_finds_a_usable_path_that_no_single_link_removal_reaches() {
        let g = pm_graph(&[
            (1, 3, 1.0),
            (3, 2, 1.0),
            (1, 4, 1.5),
            (4, 2, 1.0),
            (3, 4, 20.0),
        ]);
        let mut s = Steer::on(g, VIA4);
        s.active = None;
        let mem = pm_memory(&[VIA3, VIA4], VIA4, false, true);
        let out = s.run(Some(&mem), [None, None, None]);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(&[1, 3, 4, 2])));
    }

    #[test]
    fn path_memory_without_a_pinned_path_takes_the_computed_path_off_a_lossy_one() {
        // 1-5-2 failed and link 5-2 is gone, so S-BFD protects traffic again.
        let failed: &[u16] = &[1, 5, 2];
        let across: &[u16] = &[1, 5, 3, 2];
        let graph = |loss| {
            let mut g = pm_graph(&[
                (1, 5, 5.0),
                (5, 3, 5.0),
                (3, 2, 5.0),
                (1, 4, 20.0),
                (4, 2, 20.0),
            ]);
            g.edges
                .get_mut(&EdgeKey::new(nid(1), nid(4)))
                .unwrap()
                .loss_ratio = loss;
            g
        };
        let mem = pm_memory(&[failed], VIA4, true, false);
        let computed = [Some(across), Some(across), Some(VIA4)];
        let out = Steer::on(graph(0.30), VIA4).run(Some(&mem), computed);
        assert!(!out.leave);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(across)));
        // While traffic is within its loss bound a link of a failed path is still avoided.
        let out = Steer::on(graph(0.0), VIA4).run(Some(&mem), computed);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(VIA4)));
    }

    /// Direct [1,2] is remembered and its link is gone, so S-BFD protects the traffic path again.
    /// via-3 (10 ms) is silent on slot 1; via-5 is 20 ms, the held via-4 70 ms.
    #[test]
    fn path_memory_without_a_pinned_path_never_proposes_the_silent_backup() {
        let via5: &[u16] = &[1, 5, 2];
        let links = [(1, 3, 5.0), (3, 2, 5.0), (1, 4, 35.0), (4, 2, 35.0)];
        let mem = pm_memory(&[DIRECT], VIA3, false, true);
        let computed = [Some(VIA3), Some(VIA3), Some(VIA4)];
        // via-3 is both the computed path and the cheapest one: it is not installed either way.
        let out = Steer::on(pm_graph(&links), VIA4).run(Some(&mem), computed);
        assert!(!out.leave);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(VIA4)));
        // The next cheapest path that passes is still found.
        let mut more = links.to_vec();
        more.extend([(1, 5, 10.0), (5, 2, 10.0)]);
        let out = Steer::on(pm_graph(&more), VIA4).run(Some(&mem), computed);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(via5)));
    }

    /// Path 1-5-2 failed and link 1-5 is gone. 1-3-5-6-2 is cheaper than the held via-4 and shares
    /// no link with it, but crosses its transit node.
    #[test]
    fn path_memory_without_a_pinned_path_avoids_a_failed_transit_node_while_within_loss() {
        let failed: &[u16] = &[1, 5, 2];
        let through: &[u16] = &[1, 3, 5, 6, 2];
        let graph = |loss| {
            let mut g = pm_graph(&[
                (1, 4, 35.0),
                (4, 2, 35.0),
                (1, 3, 5.0),
                (3, 5, 5.0),
                (5, 6, 5.0),
                (6, 2, 5.0),
            ]);
            g.edges
                .get_mut(&EdgeKey::new(nid(1), nid(4)))
                .unwrap()
                .loss_ratio = loss;
            g
        };
        let mem = pm_memory(&[failed], VIA4, true, false);
        let computed = [Some(through), Some(through), Some(VIA4)];
        let out = Steer::on(graph(0.0), VIA4).run(Some(&mem), computed);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(VIA4)));
        // Over the loss bound, crossing the node is the way back within it.
        let out = Steer::on(graph(0.30), VIA4).run(Some(&mem), computed);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(through)));
    }

    /// Direct is remembered and probed by slot 0. via-3 (10 ms) drops traffic too, via-5 (20 ms) is
    /// healthy, via-4 (70 ms) is held.
    #[test]
    fn path_memory_gives_slot1_to_the_next_candidate_once_one_is_silent() {
        let via5: &[u16] = &[1, 5, 2];
        let via6: &[u16] = &[1, 6, 2];
        let mut links = vec![
            (1, 2, 30.0),
            (1, 3, 5.0),
            (3, 2, 5.0),
            (1, 5, 10.0),
            (5, 2, 10.0),
            (1, 4, 35.0),
            (4, 2, 35.0),
        ];
        let computed = [Some(VIA3), Some(VIA3), Some(VIA4)];
        let s = Steer::on(pm_graph(&links), VIA4);
        let mem = pm_memory(&[DIRECT], VIA3, false, true);
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(VIA4, DIRECT, via5, false)
        );
        // Rebound to via-5, via-3 stays behind it, and the proven path is proposed.
        let mut mem = pm_memory(&[DIRECT], via5, true, false);
        mem.unanswered = vec![hops(VIA3)];
        assert_eq!(
            chosen(s.run(Some(&mem), computed)),
            pm(via5, DIRECT, via5, false)
        );
        // A second silent path does not hand the slot back to the first.
        links.extend([(1, 6, 12.0), (6, 2, 12.0)]);
        let mut mem = pm_memory(&[DIRECT], via5, false, true);
        mem.unanswered = vec![hops(VIA3)];
        let out = Steer::on(pm_graph(&links), VIA4).run(Some(&mem), computed);
        assert_eq!(chosen(out), pm(VIA4, DIRECT, via6, false));
    }

    /// The held remembered path is dead. A path found silent earlier is left to the last.
    #[test]
    fn path_memory_leaves_a_dead_path_for_an_earlier_silent_one_only_as_a_last_resort() {
        let mut mem = pm_memory(&[DIRECT], DIRECT, false, true);
        mem.unanswered = vec![hops(VIA3), hops(DIRECT)];
        let computed = [Some(VIA3), Some(VIA3), Some(DIRECT)];
        let out = Steer::on(pm_three_paths(), DIRECT).run(Some(&mem), computed);
        assert!(out.leave);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(VIA4)));
        let only = pm_graph(&[(1, 2, 30.0), (1, 3, 5.0), (3, 2, 5.0)]);
        let out = Steer::on(only, DIRECT).run(Some(&mem), computed);
        assert!(out.leave);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(VIA3)));
    }

    /// Feeds each choice into a real session state, as the worker does: two dead paths cheaper than
    /// a healthy third one must not take slot 1 from each other for ever.
    #[test]
    fn path_memory_reaches_a_healthy_path_behind_two_dead_ones_and_stays() {
        const MS: u64 = 1_000_000;
        let via6: &[u16] = &[1, 6, 2];
        let mut s = Steer::on(
            pm_graph(&[
                (1, 2, 30.0),
                (1, 3, 5.0),
                (3, 2, 5.0),
                (1, 5, 10.0),
                (5, 2, 10.0),
                (1, 6, 12.0),
                (6, 2, 12.0),
                (1, 4, 35.0),
                (4, 2, 35.0),
            ]),
            VIA4,
        );
        let mut st = SbfdSessionState::new(nid(1), nid(2), 0);
        st.pri_hops = hops(DIRECT);
        st.failed = vec![hops(DIRECT)];
        st.bk_hops = hops(VIA4);
        let (mut seq, mut active, mut moves) = (0, VIA4.to_vec(), Vec::new());
        // 90 s in 100 ms steps, past the expiry of every silence.
        for step in 1..=900u64 {
            let now = step * 100 * MS;
            if st.bk_hops == hops(via6) || st.bk_hops == hops(VIA4) {
                seq += 1;
                let reply = SbfdPacket {
                    is_reply: true,
                    multi_ok: true,
                    path_slot: 1,
                    return_leg: SBFD_LEG_LEGACY,
                    src: nid(2),
                    dst: nid(1),
                    seq,
                    tx_mono_raw_ns: (now - MS) as i64,
                };
                st.on_reply(&reply, now);
            }
            if step % 10 != 0 {
                continue;
            }
            let mem = st.path_memory(now, 300 * MS);
            let out = chosen(s.run(mem.as_ref(), [Some(VIA3), Some(VIA3), Some(VIA4)]));
            if hops(&out.2) != st.bk_hops {
                st.on_backup_path_changed_at(now, seq);
                st.bk_hops = hops(&out.2);
            }
            if out.0 != active {
                active = out.0;
                moves.push(active.clone());
                s.active = Some(active.clone());
            }
        }
        assert_eq!(moves, vec![via6.to_vec()]);
    }

    /// Between the worker's install and the main loop committing it, the memory is ahead of the
    /// active path: acting on it would undo the failover.
    #[test]
    fn steer_changes_nothing_while_the_workers_install_is_uncommitted() {
        let mut st = SbfdSessionState::new(nid(1), nid(4), 0);
        st.failed = vec![hops(&[1, 2, 4])];
        st.pri_hops = hops(&[1, 2, 4]);
        st.begin_install();
        let state = Arc::new(std::sync::Mutex::new(st));
        let g = pm_graph(&[
            (1, 2, 5.0),
            (2, 4, 5.0),
            (1, 3, 5.0),
            (3, 4, 5.0),
            (1, 5, 1.0),
            (5, 4, 1.0),
        ]);
        let mut p = mk_runtime(ObjectiveKind::DisjointPair);
        p.sbfd = Some(Arc::clone(&state));
        p.sm.commit_install(1, mk_path(&[1, 2, 4]), true);
        p.primary_slot_path = Some(mk_path(&[1, 2, 4]));
        p.backup = Some(mk_path(&[1, 3, 4]));
        let params = SolveParams::for_rule(nid(1), &p.rule, 5, 0, true);
        let down = BTreeSet::new();
        let steer = |p: &PolicyRuntime, cur_valid| {
            let view = PathView {
                graph: &g,
                reopt_graph: &g,
                c_nodes: None,
                params: &params,
                down: &down,
                active: p.sm.active.as_ref(),
                cur_valid,
                cur_cost: Some(10.0),
                hyst_abs_ms: 3.0,
                hyst_rtt_pct: 0.10,
                congested: false,
            };
            let cheap = Some(mk_path(&[1, 5, 4]));
            steer_color30(
                p,
                &view,
                10_000_000_000,
                300_000_000,
                cheap.clone(),
                cheap.clone(),
                cheap,
            )
        };
        let out = steer(&p, true);
        assert_eq!(chosen(out), pm(&[1, 2, 4], &[1, 2, 4], &[1, 3, 4], false));
        // A path that is down is replaced all the same.
        assert_ne!(chosen(steer(&p, false)).0, hops_u16(&[1, 2, 4]));
        // Once the notice is handled the memory steers again.
        state.lock().unwrap().ack_install();
        assert_ne!(chosen(steer(&p, true)).2, hops_u16(&[1, 3, 4]));
    }

    fn hops_u16(path: &[u16]) -> Vec<u16> {
        path.to_vec()
    }

    #[test]
    fn path_memory_does_not_force_a_departure_under_uplink_congestion() {
        let computed = [Some(DIRECT), Some(DIRECT), Some(VIA4)];
        let mut s = Steer::on(
            pm_graph(&[(1, 2, 30.0), (1, 4, 35.0), (4, 2, 35.0)]),
            DIRECT,
        );
        let mem = pm_memory(&[DIRECT], VIA4, true, false);
        assert!(s.run(Some(&mem), computed).leave);
        s.congested = true;
        let out = s.run(Some(&mem), computed);
        assert!(!out.leave);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(DIRECT)));
    }

    #[test]
    fn path_memory_leaves_a_dead_path_only_for_one_slot1_is_not_still_waiting_on() {
        // Direct is held and dead; via-3 is under probe on slot 1.
        let s = Steer::on(pm_three_paths(), DIRECT);
        let computed = [Some(VIA3), Some(VIA3), Some(DIRECT)];
        // Still waiting on via-3: stay until it answers or is silent.
        let mem = pm_memory(&[DIRECT], VIA3, false, false);
        let out = s.run(Some(&mem), computed);
        assert!(!out.leave);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(DIRECT)));
        let mem = pm_memory(&[DIRECT], VIA3, false, true);
        let out = s.run(Some(&mem), computed);
        assert!(out.leave);
        assert_eq!(
            out.cand.map(|c| c.hops),
            Some(hops(VIA4)),
            "via-3 is silent"
        );
        let mem = pm_memory(&[DIRECT], VIA3, true, false);
        let out = s.run(Some(&mem), computed);
        assert_eq!(out.cand.map(|c| c.hops), Some(hops(VIA3)), "via-3 answers");
    }

    #[test]
    fn loss_escape_needs_a_path_far_over_the_bound_and_a_compliant_candidate() {
        let n = |i: u16| NodeId::new(i).unwrap();
        let graph = |direct_loss: f64, via_loss: f64| {
            let mut g = TopologyGraph::new();
            for (a, b, loss) in [(1, 2, direct_loss), (1, 3, via_loss), (3, 2, 0.0)] {
                g.insert_edge(
                    n(a),
                    n(b),
                    veer_cspf::GraphEdge {
                        delay_ms: 10.0,
                        jitter_ms: 0.1,
                        loss_ratio: loss,
                        rtt_ms: 20.0,
                        capacity_mbps: 100.0,
                        residual_mbps: 100.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: false,
                    },
                );
            }
            g
        };
        let active = mk_path(&[1, 2]);
        let cand = mk_path(&[1, 3, 2]);
        let due = |g: &TopologyGraph, valid, max_loss| {
            loss_escape_due(g, Some(&active), valid, Some(&cand), max_loss)
        };
        assert!(due(&graph(0.30, 0.0), true, 0.02));
        // The margin is the larger of twice the bound and two points over it.
        assert!(!due(&graph(0.04, 0.0), true, 0.02));
        assert!(due(&graph(0.041, 0.0), true, 0.02));
        assert!(!due(&graph(0.19, 0.0), true, 0.10));
        assert!(due(&graph(0.21, 0.0), true, 0.10));
        assert!(
            !due(&graph(0.30, 0.03), true, 0.02),
            "candidate over the bound"
        );
        assert!(
            !due(&graph(0.30, 0.0), false, 0.02),
            "a dead path fails over"
        );
        assert!(!due(&graph(0.30, 0.0), true, 1.0), "no bound to enforce");
    }

    #[test]
    fn a_forced_departure_is_proposed_through_hold_down_and_freeze() {
        use veer_cspf::AntiFlapState;
        let propose = |restart_hold, leave, frozen| {
            let mut sm = AntiFlapState::new(AntiFlapConfig::default());
            sm.commit_install(100, mk_path(&[1, 2]), false);
            propose_steered(
                &mut sm,
                restart_hold,
                leave,
                101,
                ObjectiveKind::DisjointPair,
                Some(mk_path(&[1, 3, 2])),
                true,
                Some(50.0),
                None,
                frozen,
                None,
                Some(1),
                0,
            )
        };
        // Inside hold-down the same candidate is otherwise not installed.
        assert!(!matches!(
            propose(false, false, false),
            Proposal::Install { .. }
        ));
        for frozen in [false, true] {
            assert!(matches!(
                propose(false, true, frozen),
                Proposal::Install { reason, is_failover: true, .. } if reason == SBFD_AVOID_REASON
            ));
        }
        assert!(
            matches!(propose(true, true, false), Proposal::Frozen(r) if r == "sbfd_restart_hold")
        );
    }

    /// Drives the live detector and `update_advertised_silent` as `probe_tick` does (100 ms probes,
    /// 350 ms silence threshold). `lost(peer, probe)` says whether that probe is dropped.
    /// Returns, per peer, the probe index at which it was first originated as LINK_DOWN.
    fn run_advertise_sim(
        peers: &[u16],
        probes: u64,
        lost: impl Fn(u16, u64) -> bool,
    ) -> BTreeMap<u16, u64> {
        run_advertise_sim_with_data(peers, probes, lost, |_, _| false)
    }

    /// As above; `data(peer, probe)` says whether data arrived from the peer in the 100 ms before
    /// that probe slot ends.
    fn run_advertise_sim_with_data(
        peers: &[u16],
        probes: u64,
        lost: impl Fn(u16, u64) -> bool,
        data: impl Fn(u16, u64) -> bool,
    ) -> BTreeMap<u16, u64> {
        const MS: i64 = 1_000_000;
        let me = NodeId::new(1).unwrap();
        let adjs: Vec<_> = peers.iter().map(|&p| mk_sim_adj(p)).collect();
        let db = veer_probe::lsa::LsaDb::new(10);
        let mut incoming = BTreeMap::new();
        for &p in peers {
            incoming.insert(
                (NodeId::new(p).unwrap(), veer_common::TransportId::PRIMARY),
                veer_probe::stats::IncomingEdgeStats::new(0.3, 100),
            );
        }
        let mut advertised = BTreeSet::new();
        let mut since: BTreeMap<NodeId, i64> = BTreeMap::new();
        let mut silent_down = BTreeSet::new();
        let mut first = BTreeMap::new();
        let mut liveness = crate::data_liveness::DataLiveness::default();
        let start = LinkCounters {
            rx_bytes: 1_000,
            ..Default::default()
        };
        let mut counters: LinkBytesMap = peers.iter().map(|p| (format!("wg{p}"), start)).collect();
        for i in 1..=probes {
            for &p in peers {
                if !lost(p, i) {
                    let tx = i as i64 * 100 * MS + p as i64 * 7 * MS; // peers probe out of phase
                    incoming
                        .get_mut(&(NodeId::new(p).unwrap(), veer_common::TransportId::PRIMARY))
                        .unwrap()
                        .record_probe(1, i, tx, tx + 30 * MS, 1, 0, 0, 0);
                }
            }
            let now = i as i64 * 100 * MS + 130 * MS;
            for st in incoming.values_mut() {
                if i.is_multiple_of(10) {
                    st.tick_1s(now);
                }
                st.check_silent_timeout(now, 350 * MS);
            }
            for &p in peers {
                if data(p, i) {
                    counters.get_mut(&format!("wg{p}")).unwrap().rx_bytes += 10_000;
                }
            }
            liveness.judge(
                &adjs,
                &incoming,
                |_| veer_common::TransportId::PRIMARY,
                || (counters.clone(), now - MS),
                &mut since,
                &mut silent_down,
                &BTreeSet::new(),
                now,
            );
            let hard =
                collect_hard_down_peers(me, &adjs, &db, &BTreeSet::new(), &since, now, 2_000 * MS);
            let evidence = local_uplink_evidence(
                me,
                &adjs,
                &db,
                &incoming,
                |_| veer_common::TransportId::PRIMARY,
                &hard,
                &silent_down,
                None,
            );
            update_advertised_silent(&mut advertised, &silent_down, &hard, evidence);
            for &p in &advertised {
                first.entry(p.get()).or_insert(i);
            }
        }
        first
    }

    fn mk_sim_adj(pid: u16) -> veer_common::AdjConfig {
        veer_common::AdjConfig {
            peer_id: NodeId::new(pid).unwrap(),
            peer_name: format!("n{pid}"),
            iface: format!("wg{pid}"),
            local_addr: Ipv4Addr::new(10, 98, pid as u8, 1),
            remote_addr: Ipv4Addr::new(10, 98, pid as u8, 2),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 1000.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: None,
            peer_nat_role: veer_common::NatRole::Disabled,
            transport_mode: veer_common::TransportMode::PrimaryOnly,
            underlay: veer_common::UnderlayFamily::Ipv4,
            bias_ms: 0.0,
            transports: Vec::new(),
        }
    }

    const SIM_PEERS: [u16; 5] = [2, 3, 4, 10, 11];

    /// Deterministic loss of roughly 1 probe in 7 per peer, never 2 in a row.
    fn sim_background_loss(p: u16, i: u64) -> bool {
        (i + p as u64 * 3).is_multiple_of(7)
    }

    #[test]
    fn saturated_download_does_not_originate_link_down_for_a_live_peer() {
        // Every peer loses about 14% of its probes, and peer 2 loses 6 in a row (600 ms) at
        // t = 30 s: the local failover is suppressed, so no LINK_DOWN may reach the peers either.
        let first = run_advertise_sim(&SIM_PEERS, 400, |p, i| {
            i >= 200 && (sim_background_loss(p, i) || (p == 2 && (300..306).contains(&i)))
        });
        assert!(
            first.is_empty(),
            "originated LINK_DOWN under local congestion: {first:?}"
        );
    }

    #[test]
    fn loss_burst_at_download_onset_is_recognised_as_congestion() {
        // No loss for 30 s, then all peers drop probes at once; peer 2 is silent for 600 ms while
        // the 100-probe loss window of every other peer is still at 2 to 3%.
        let first = run_advertise_sim(&SIM_PEERS, 330, |p, i| match i {
            300..=305 if p == 2 => true,
            300 | 302 => p != 2,
            _ => false,
        });
        assert!(
            first.is_empty(),
            "originated LINK_DOWN at the onset of congestion: {first:?}"
        );
    }

    #[test]
    fn real_single_peer_failure_is_originated_at_the_silence_threshold() {
        let first = run_advertise_sim(&SIM_PEERS, 330, |p, i| p == 2 && i >= 300);
        assert_eq!(
            first,
            BTreeMap::from([(2, 302)]),
            "a clean failure must not be delayed"
        );
    }

    #[test]
    fn one_unrelated_lossy_peer_does_not_delay_a_real_failure() {
        let first = run_advertise_sim(&SIM_PEERS, 330, |p, i| {
            i >= 300 && (p == 2 || (p == 3 && i.is_multiple_of(3)))
        });
        assert_eq!(first, BTreeMap::from([(2, 302)]));
    }

    #[test]
    fn lossy_links_do_not_delay_a_real_failure_in_small_meshes() {
        // One link with a steady 7% loss: enough for the local guard with 3 or 4 peers, but the
        // failure of peer 2 may be one-way and visible only here, so it is originated at once.
        for peers in [&[2, 3, 4][..], &[2, 3, 4, 10][..]] {
            let first = run_advertise_sim(peers, 330, |p, i| {
                (p == 2 && i >= 300) || (p == 3 && i.is_multiple_of(14))
            });
            assert_eq!(first, BTreeMap::from([(2, 302)]), "{} peers", peers.len());
        }
    }

    #[test]
    fn steady_background_loss_does_not_delay_a_real_failure() {
        // Every other peer steadily loses 1 probe in 33 (3%).
        for peers in [
            &[2, 3, 4][..],
            &SIM_PEERS[..],
            &[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12][..],
        ] {
            for phase in 0..33 {
                let first = run_advertise_sim(peers, 330, |p, i| {
                    if p == 2 {
                        i >= 300
                    } else {
                        (i + phase + p as u64 * 5).is_multiple_of(33)
                    }
                });
                assert_eq!(
                    first,
                    BTreeMap::from([(2, 302)]),
                    "{} peers, phase {phase}",
                    peers.len()
                );
            }
        }
    }

    #[test]
    fn held_back_peers_are_rechecked_until_acted_on() {
        let n2 = NodeId::new(2).unwrap();
        let since = BTreeMap::from([(n2, 5)]);
        assert_eq!(
            silent_recheck_deadline(&BTreeMap::new(), &BTreeSet::new(), 7),
            None
        );
        assert_eq!(
            silent_recheck_deadline(&since, &BTreeSet::new(), 7),
            Some(100_000_007)
        );
        assert_eq!(
            silent_recheck_deadline(&since, &BTreeSet::from([n2]), 7),
            None
        );
    }

    #[test]
    fn real_failure_under_congestion_is_originated_after_the_long_silence_limit() {
        let first = run_advertise_sim(&SIM_PEERS, 400, |p, i| {
            (i >= 200 && sim_background_loss(p, i)) || (p == 2 && i >= 300)
        });
        assert_eq!(first.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert!(
            (320..=325).contains(&first[&2]),
            "expected about 2.3 s after the cut: {first:?}"
        );
    }

    #[test]
    fn onset_deferral_is_bounded_to_one_second_of_silence() {
        // Three peers keep losing single probes without reaching the 5% average, peer 2 is dead.
        let first = run_advertise_sim(&SIM_PEERS, 330, |p, i| match p {
            2 => i >= 300,
            3 | 4 | 10 => i >= 290 && (i + p as u64).is_multiple_of(9),
            _ => false,
        });
        assert_eq!(
            first,
            BTreeMap::from([(2, 309)]),
            "held back from probe 302 for 650 ms"
        );
    }

    #[test]
    fn a_silent_peer_that_still_delivers_data_is_not_declared_down() {
        // The view from the far end of a saturated access link: only peer 2 loses probes (900 ms in
        // a row), nothing else here hints at congestion, and its data keeps arriving.
        let first = run_advertise_sim_with_data(
            &SIM_PEERS,
            400,
            |p, i| p == 2 && (300..309).contains(&i),
            |p, _| p == 2,
        );
        assert!(first.is_empty(), "declared a live link down: {first:?}");
    }

    #[test]
    fn long_dead_peers_do_not_make_a_real_failure_look_like_congestion() {
        // Peer 12 has been dead for 20 s. Two others just lost one probe each when peer 2 is cut:
        // 3 of 10 live peers are under a third, and the dead one must not tip that.
        let peers = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let first = run_advertise_sim(&peers, 330, |p, i| match p {
            2 => i >= 300,
            12 => i >= 100,
            3 | 4 => i == 299 || (i > 300 && i.is_multiple_of(9)),
            _ => false,
        });
        assert_eq!(first[&2], 302, "{first:?}");
    }

    #[test]
    fn a_cut_on_a_busy_link_is_declared_at_the_silence_threshold() {
        for cut in 300..310 {
            let first = run_advertise_sim_with_data(
                &SIM_PEERS,
                340,
                |p, i| p == 2 && i >= cut,
                |p, i| p == 2 && i < cut,
            );
            assert_eq!(first, BTreeMap::from([(2, cut + 2)]), "cut at {cut}");
        }
    }

    #[test]
    fn a_cut_during_probe_loss_is_declared_once_data_stops() {
        // Probes stop at 300, data goes on until 310, then nothing.
        let first = run_advertise_sim_with_data(
            &SIM_PEERS,
            340,
            |p, i| p == 2 && i >= 300,
            |p, i| p == 2 && i < 310,
        );
        assert_eq!(first.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert!((310..=313).contains(&first[&2]), "{first:?}");
    }

    #[test]
    fn data_cannot_hold_a_probe_silent_peer_for_more_than_two_seconds() {
        let first =
            run_advertise_sim_with_data(&SIM_PEERS, 400, |p, i| p == 2 && i >= 300, |p, _| p == 2);
        assert_eq!(first, BTreeMap::from([(2, 322)]), "2 s after probe 302");
    }

    #[test]
    fn total_local_outage_is_not_treated_as_congestion() {
        let first = run_advertise_sim(&SIM_PEERS, 330, |_, i| i >= 300);
        assert_eq!(first.len(), SIM_PEERS.len());
        assert!(first.values().all(|&i| i <= 304), "{first:?}");
    }

    #[test]
    fn advertised_silence_is_sticky_until_the_peer_is_heard() {
        let (p2, none) = (BTreeSet::from([NodeId::new(2).unwrap()]), BTreeSet::new());
        let mut adv = BTreeSet::new();
        let busy = UplinkEvidence {
            total: 5,
            affected: 3,
            alive_lossy: 2,
        };
        update_advertised_silent(&mut adv, &p2, &none, busy);
        assert!(adv.is_empty(), "deferred while congested");
        update_advertised_silent(&mut adv, &p2, &p2, busy);
        assert_eq!(adv, p2, "hard-down peers are never deferred");
        update_advertised_silent(&mut adv, &p2, &none, busy);
        assert_eq!(adv, p2, "a flickering verdict must not withdraw the flag");
        update_advertised_silent(&mut adv, &none, &none, busy);
        assert!(adv.is_empty(), "cleared once heard");
    }

    fn peers(ids: &[u16]) -> BTreeSet<NodeId> {
        ids.iter().map(|&i| NodeId::new(i).unwrap()).collect()
    }

    const BOTH_DOWN: u16 = veer_common::LSA_FLAG_LINK_DOWN | veer_common::LSA_FLAG_IFACE_DOWN;

    fn down_bits(entries: &[EdgeLsaEntry]) -> Vec<u16> {
        entries.iter().map(|e| e.flags & BOTH_DOWN).collect()
    }

    #[test]
    fn stamping_keeps_every_peer_still_down_across_urgent_sends() {
        let link = veer_common::LSA_FLAG_LINK_DOWN;
        let mut e = vec![mk_lsa_entry(2), mk_lsa_entry(3), mk_lsa_entry(4)];
        stamp_down_flags(&mut e, &peers(&[]), &peers(&[2]));
        stamp_down_flags(&mut e, &peers(&[]), &peers(&[2, 3]));
        assert_eq!(down_bits(&e), [link, link, 0], "two successive silences");

        stamp_down_flags(&mut e, &peers(&[3]), &peers(&[2]));
        assert_eq!(
            down_bits(&e),
            [link, BOTH_DOWN, 0],
            "silence then carrier down"
        );
    }

    #[test]
    fn stamping_clears_recovered_peers_and_leaves_other_flags() {
        let mut e = vec![mk_lsa_entry(2), mk_lsa_entry(3)];
        e[0].flags = veer_common::LSA_FLAG_MTU_VERIFIED | BOTH_DOWN;
        stamp_down_flags(&mut e, &peers(&[]), &peers(&[3]));
        assert_eq!(e[0].flags, veer_common::LSA_FLAG_MTU_VERIFIED);
        assert_eq!(
            e[1].flags,
            veer_common::LSA_FLAG_LINK_DOWN,
            "a silent peer never gets IFACE_DOWN"
        );
    }

    #[test]
    fn urgent_flag_retraction_is_seen_even_without_a_periodic_down_origination() {
        let mut e = vec![mk_lsa_entry(2), mk_lsa_entry(3)];
        assert!(!urgent_flag_retracted(&peers(&[]), &e));
        stamp_down_flags(&mut e, &peers(&[2]), &peers(&[]));
        assert!(!urgent_flag_retracted(&peers(&[2]), &e), "still down");
        assert!(urgent_flag_retracted(&peers(&[2, 3]), &e), "3 recovered");
        stamp_down_flags(&mut e, &peers(&[]), &peers(&[]));
        assert!(urgent_flag_retracted(&peers(&[2]), &e), "2 flapped back");
        assert!(
            urgent_flag_retracted(&peers(&[9]), &e),
            "a peer missing from the origination is not down in it"
        );
    }
}
