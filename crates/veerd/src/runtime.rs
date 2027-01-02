// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::api::{
    serve_agent_http, AgentExtraCounters, ApiSnapshot, ControlFrameKind, ControlPlaneCounters,
    ControlTxPath, EbpfMetricsSnapshot, FloodDbKind, FloodDbStat, LazyApiCache,
    OriginationCounters, PolicyPathSnapshot, RelayCounters, SbfdMetricsSnapshot, SecTickTimingsUs,
};
use crate::compute::{
    apply_path_memory, backup_is_clean, backup_usable_on_link_down, build_reopt_cspf_graph_opt,
    classify_lsa_change, down_flagged_peers, eval_path_excursion_ms, eval_path_in_graph_pen,
    is_policy_neg_frozen, propose_steered, run_compute_job, soft_cap_penalty_for_objective,
    solve_failover, solve_policy, stamp_down_flags, steer_color30, urgent_flag_retracted,
    ComputeReq, ComputeResp, LsaChangeClass, PathChoice, PathView, PolicyRuntime,
    SbfdFailoverNotice, SbfdPolicyBackupPlan, SbfdSessionHandle, SbfdSessionPlan, SolveCaches,
    SolveParams, UrgentLsaDamp, SELF_LOAD_UTIL_JITTER_THR,
};
use crate::dataplane_sync::{
    apply_failovers_batch_2pc, apply_peer_transport_2pc, build_flex_desired_rules,
    compile_policy_route, ensure_neighbor_locators, peer_nexthop_id,
    populate_multi_transport_desired_spec, reconcile_startup_orphans, sbfd_restart_hold,
    sbfd_restart_hold_end_ns, sync_probe_tables, transport_nexthop_gateway, BootDataplaneSnapshot,
    StartupDesiredSpec,
};
use crate::flex_runtime::{
    apply_flex_plans, FlexAlgoRuntime, FlexAlgoStatusSnapshot, FlexDataplanePlan, FlexLinkSets,
    FlexTickInputs, RetainInputs, FLEX_RESTART_GRACE_S,
};
use crate::identity_rt::IdentityRuntime;
use crate::l2_runtime::{
    l2_empty_prune_authorized, register_dx2_in_startup_spec, rollback_l2_map_entries,
    sync_local_dx2_routes, L2PwMapOps, L2Runtime, L2SyncCtx,
};
use crate::netns_io::{
    check_iface_up, check_nf_hooks_guardrail, now_unix_ms, open_agent_netns_sockets,
    open_pqk_sockets_in_netns, rebind_recreated_iface, send_control_to_peer, wait_shutdown_signal,
    SighupWatcher,
};
use crate::planner::{
    build_l2_static_meta, build_non_simulate_l2_status, build_non_simulate_plan_snapshot,
    L2ApiSnapshot, ShadowPlanner,
};
use crate::policy_guard::{PolicyGuard, PolicyTuneSnapshot, TuneCommand};
use crate::pqk::{PqkOutbound, PqkRuntime};
use crate::relay::{RelayPolicy, RelayView};
use crate::rx::{handle_rx_frame, RxFrameCtx};
#[cfg(target_os = "linux")]
use crate::sbfd::SbfdReflectorBatcher;
use crate::sbfd::{
    decode_sbfd, encode_sbfd, match_refl_return, open_sbfd_reflector_in_netns,
    open_sbfd_shared_tx_in_netns, open_sbfd_tx_pair_in_netns, recv_udp_with_kernel_ts,
    try_recv_udp_with_kernel_ts, ReflMultiLimiter, ReflReturn, SbfdGate, SbfdInstallRetry, SbfdKey,
    SbfdPacket, SbfdSessionState, SBFD_LEG_BACKUP, SBFD_LEG_LEGACY, SBFD_LEG_PRIMARY,
};
#[cfg(not(target_os = "linux"))]
use crate::sbfd::{recv_sbfd_with_pktinfo, send_sbfd_reflector_replies};
use crate::shipper::{spawn_event_shipper, EventShipperHandle};
use crate::transport_runtime::{
    build_outbound_candidates, newly_down_tx_peers, peer_supports_multi_transport,
    residual_capacity_mbps, EdgeTransportDb, EdgeTxChangeClass, PeerTransportSelector,
    TransportMeasurementTracker, TransportProposal, TransportSelectorConfig,
};
use crate::wg_nat::WgNatRuntime;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{Ipv6Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UdpSocket};
use veer_common::{
    encode_edge_lsa_fragments_with_caps, encode_probe_with_key, parse_ipv4_cidr, AbstractPath,
    AdjConfig, AgentConfig, EdgeKey, EdgeLsaEntry, ExecutionMode, NatRole, NodeId, NodeKeyCache,
    ObjectiveKind, ProbePacket, TeEvent, TenantTunnels, TransportId, TransportMode,
    LSA_CAP_FLEX_ALGO, LSA_CAP_MULTI_TRANSPORT, LSA_CAP_WG_NAT, LSA_FLAG_IFACE_DOWN,
    LSA_FLAG_LINK_DOWN, LSA_FLAG_MTU_VERIFIED,
};
use veer_cspf::{
    confirm_jitter_bit, solve_color10_cached_mtu, AntiFlapConfig, AntiFlapState, Proposal,
    TopologyGraph,
};
use veer_dataplane::{
    create_backend, BackendContext, DataplaneBackend, DesiredRoute, NetnsRouteProgrammer,
    ObservedRoute, RouteKey, RouteKeyV6, WriteMode,
};
use veer_probe::cadence::{
    carry_ifaces, compute_probe_silent_thr_ns, hold_on_new_epoch, step_ladder, CarryMap,
};
use veer_probe::clock::{generate_boot_epoch, mono_raw_ns};
use veer_probe::gauge::{
    detect_clock_step_on_node, solve_gauge_warm_at, DirectedObservation, GaugeSolution,
    GaugeWarmState,
};
use veer_probe::lsa::LsaDb;
use veer_probe::metrics::{Counters, TelemetrySnapshot};
use veer_probe::mtu::{run_mtu_probe_for_transport_counted_with, MtuState};
use veer_probe::netlink_stats::AsyncNetnsLinkStats;
use veer_probe::stats::{AdaptiveProbeLadder, IfaceRateTracker, IncomingEdgeStats};

struct SbfdWorkerSession {
    dst_id: NodeId,
    dst_ip: std::net::Ipv4Addr,
    tx_pri_std: std::net::UdpSocket,
    tx_bk_std: std::net::UdpSocket,
    shared_tx_std: Option<std::net::UdpSocket>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pri_mark: u32,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    bk_mark: u32,
    state: Arc<std::sync::Mutex<SbfdSessionState>>,
    plan: Arc<std::sync::Mutex<SbfdSessionPlan>>,
    seq: u64,
    last_pri_gen: u64,
    last_bk_gen: u64,
    was_ready: bool,
    last_eval_deadline_ns: u64,
    backoff_until_ns: u64,
    install_retry: SbfdInstallRetry,
}

fn drain_sbfd_sock(
    sock: &std::net::UdpSocket,
    key: &SbfdKey,
    state: &std::sync::Mutex<SbfdSessionState>,
    dbuf: &mut [u8; 128],
) -> bool {
    let mut resumed = false;
    for _ in 0..64 {
        let Ok((n, _, rx_i64)) = try_recv_udp_with_kernel_ts(sock, dbuf) else {
            break;
        };
        if let Some(pkt) = decode_sbfd(&dbuf[..n], key) {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.on_reply(&pkt, rx_i64.max(0) as u64);
            resumed |= st.take_peer_resumed_log();
        }
    }
    resumed
}

async fn send_pqk_batch(
    pkts: &[PqkOutbound],
    sock_v4: Option<&UdpSocket>,
    sock_v6: Option<&UdpSocket>,
) {
    for pkt in pkts {
        let sock = if pkt.dst.is_ipv4() { sock_v4 } else { sock_v6 };
        if let Some(s) = sock {
            let _ = s.send_to(&pkt.bytes, pkt.dst).await;
        }
    }
}

fn sync_sbfd_session_plans(
    handles: &[SbfdSessionHandle],
    policies: &[PolicyRuntime],
    backend_ctx: &BackendContext,
    cfg: &AgentConfig,
    nf_frozen: bool,
) {
    for h in handles {
        let Some(&rep_pidx) = h.policy_indices.first() else {
            continue;
        };
        let rep = &policies[rep_pidx];
        let ready = rep.primary_slot_path.is_some() && rep.backup.is_some();
        let probe_dirty = rep.pri_probe_dirty || rep.bk_probe_dirty;
        let mut targets = Vec::new();
        if !nf_frozen && !probe_dirty {
            for &pidx in &h.policy_indices {
                let p = &policies[pidx];
                if let (Some(cur), Some(bk)) = (&p.sm.active, &p.backup) {
                    // Slot 0 may probe a path other than the held active one; its death says
                    // nothing about `cur`, so S-BFD must not move traffic then.
                    let probed = rep
                        .primary_slot_path
                        .as_ref()
                        .is_some_and(|s| s.hops == cur.hops);
                    if probed && cur.hops != bk.hops {
                        let backend = create_backend(p.rule.backend.unwrap_or(cfg.default_backend));
                        if let Ok(desired) = compile_policy_route(
                            backend.as_ref(),
                            backend_ctx,
                            &p.rule,
                            p.rule.table_id,
                            p.route_key.dst,
                            p.route_key.prefix_len,
                            bk,
                        ) {
                            targets.push(SbfdPolicyBackupPlan {
                                pidx,
                                active_hops: cur.hops.clone(),
                                active_cost_ms: cur.cost_ms,
                                backup_path: bk.clone(),
                                backup_summary: backend.human_summary(&desired),
                                backup_route: desired,
                            });
                        }
                    }
                }
            }
        }
        let mut pl = h.plan.lock().unwrap_or_else(|e| e.into_inner());
        pl.ready = ready;
        pl.pri_path_gen = rep.pri_path_gen;
        pl.bk_path_gen = rep.bk_path_gen;
        pl.nf_frozen = nf_frozen;
        pl.probe_dirty = probe_dirty;
        pl.nothing_installed = h
            .policy_indices
            .iter()
            .all(|&i| policies[i].sm.active.is_none());
        // A dirty table still holds the previous path, which the published generation stands for.
        let hops_of =
            |p: &Option<AbstractPath>| p.as_ref().map(|p| p.hops.clone()).unwrap_or_default();
        if !rep.pri_probe_dirty {
            pl.pri_hops = hops_of(&rep.primary_slot_path);
        }
        if !rep.bk_probe_dirty {
            pl.bk_hops = hops_of(&rep.backup);
        }
        pl.failover_targets = targets;
    }
}

/// Resets each slot whose published path generation moved, both when the session has just become
/// ready, and binds it to that generation's hop list. Returns `false` while the plan is not ready.
fn sync_sbfd_slots(
    plan: &std::sync::Mutex<SbfdSessionPlan>,
    state: &std::sync::Mutex<SbfdSessionState>,
    was_ready: &mut bool,
    last_pri_gen: &mut u64,
    last_bk_gen: &mut u64,
    now_ns: u64,
    prev_sent_seq: u64,
) -> bool {
    // Each generation is read under one lock with the hops it stands for.
    let (pri, bk) = {
        let pl = plan.lock().unwrap_or_else(|e| e.into_inner());
        if !pl.ready {
            *was_ready = false;
            drop(pl);
            // Nothing is being probed, so silence proves nothing and no verdict is tried.
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.observe(0);
            st.end_verdicts();
            return false;
        }
        let became_ready = !*was_ready;
        (
            (became_ready || pl.pri_path_gen != *last_pri_gen)
                .then(|| (pl.pri_path_gen, pl.pri_hops.clone())),
            (became_ready || pl.bk_path_gen != *last_bk_gen)
                .then(|| (pl.bk_path_gen, pl.bk_hops.clone())),
        )
    };
    if pri.is_some() || bk.is_some() {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((gen, hops)) = pri {
            st.on_primary_path_changed_at(now_ns, prev_sent_seq);
            st.pri_hops = hops;
            *last_pri_gen = gen;
        }
        if let Some((gen, hops)) = bk {
            st.on_backup_path_changed_at(now_ns, prev_sent_seq);
            st.bk_hops = hops;
            *last_bk_gen = gen;
        }
    }
    *was_ready = true;
    true
}

/// Probe-tick bookkeeping of the S-BFD worker: a tick more than two intervals late is a scheduler
/// stall, whose grace of two primary timeouts holds every verdict.
struct SbfdTicker {
    expected_ns: u64,
    last_tick_ns: u64,
    next_tx_ns: u64,
    stall_grace_until_ns: u64,
    consecutive_stall_skips: u32,
    tick_count: u64,
}

impl SbfdTicker {
    fn new(now_ns: u64, interval_ms: u64) -> Self {
        let expected_ns = interval_ms.max(1).saturating_mul(1_000_000);
        Self {
            expected_ns,
            last_tick_ns: now_ns,
            next_tx_ns: now_ns.saturating_add(expected_ns),
            stall_grace_until_ns: 0,
            consecutive_stall_skips: 0,
            tick_count: 0,
        }
    }

    /// `None` while no probe tick is due at `now_ns`, else `(slot 1's periodic turn, stalled)`. A
    /// stall also tells every session that what went unheard is no evidence.
    fn tick<'a>(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        states: impl Iterator<Item = &'a std::sync::Mutex<SbfdSessionState>>,
    ) -> Option<(bool, bool)> {
        if now_ns < self.next_tx_ns {
            return None;
        }
        let gap_ns = now_ns.saturating_sub(self.last_tick_ns);
        self.last_tick_ns = now_ns;
        self.next_tx_ns = now_ns.saturating_add(self.expected_ns);
        let stalled =
            gap_ns > self.expected_ns.saturating_mul(2) && self.consecutive_stall_skips < 5;
        if stalled {
            self.consecutive_stall_skips += 1;
            self.stall_grace_until_ns = now_ns.saturating_add(pri_timeout_ns.saturating_mul(2));
            for state in states {
                state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_stall(now_ns);
            }
        } else {
            self.consecutive_stall_skips = 0;
        }
        self.tick_count = self.tick_count.wrapping_add(1);
        Some((self.tick_count.is_multiple_of(5), stalled))
    }
}

/// How the S-BFD worker proceeds with a failover verdict.
enum SbfdVerdict {
    /// Cannot be acted on yet: back off and evaluate again.
    Retry,
    /// No route to move: the primary is remembered as failed and nothing is installed.
    Latched,
    Install(Vec<(usize, Vec<NodeId>, f64, AbstractPath, DesiredRoute, String)>),
}

/// Whether the published plan can be acted on by a slot state reset for `slot_gens`.
fn sbfd_gate(pl: &SbfdSessionPlan, slot_gens: (u64, u64)) -> SbfdGate {
    // A newer generation was published since the slots were reset: the verdict is about an older
    // path.
    if slot_gens != (pl.pri_path_gen, pl.bk_path_gen) || pl.probe_dirty {
        SbfdGate::Stale
    } else if pl.nf_frozen {
        SbfdGate::Frozen
    } else {
        SbfdGate::Open
    }
}

/// No route of a verdict's install was verified: it may be tried again after the returned back-off.
/// Also says whether this failure is to be logged.
fn sbfd_install_failed(
    state: &std::sync::Mutex<SbfdSessionState>,
    retry: &mut SbfdInstallRetry,
    slot_gens: (u64, u64),
    now_ns: u64,
    pri_timeout_ns: u64,
) -> (u64, bool) {
    let after_seq = state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .note_install_failed();
    let (backoff_ns, warn) = retry.failed(slot_gens, after_seq, now_ns, pri_timeout_ns);
    (now_ns.saturating_add(backoff_ns), warn)
}

/// Checks a failover verdict against the published plan, settling here what moves no route.
/// `slot_gens` are the primary and backup path generations the slot state was last reset for.
/// A `never_armed` verdict is acted on only for the path traffic is on, or while nothing is
/// installed yet; its window starts over whenever it cannot be.
fn gate_sbfd_verdict(
    plan: &std::sync::Mutex<SbfdSessionPlan>,
    state: &std::sync::Mutex<SbfdSessionState>,
    slot_gens: (u64, u64),
    now_ns: u64,
    is_late_arm: bool,
    never_armed: bool,
) -> SbfdVerdict {
    // One lock for all of it: the targets must be those of the plan the gate was read from.
    let (gate, nothing_installed, targets) = {
        let pl = plan.lock().unwrap_or_else(|e| e.into_inner());
        (
            sbfd_gate(&pl, slot_gens),
            pl.nothing_installed,
            pl.failover_targets
                .iter()
                .map(|t| {
                    (
                        t.pidx,
                        t.active_hops.clone(),
                        t.active_cost_ms,
                        t.backup_path.clone(),
                        t.backup_route.clone(),
                        t.backup_summary.clone(),
                    )
                })
                .collect::<Vec<_>>(),
        )
    };
    let lock = || state.lock().unwrap_or_else(|e| e.into_inner());
    if gate != SbfdGate::Open {
        if never_armed {
            lock().reset_never_armed();
        } else {
            // Retrying alone could lose the verdict: the late-arm window can close before the table
            // is repaired, a new backup path arms or a write freeze ends. Restart it; a retry after
            // the primary timeout always lands inside it.
            lock().hold_verdict(now_ns);
        }
        lock().note_refused();
        return SbfdVerdict::Retry;
    }
    if targets.is_empty() {
        let mut st = lock();
        if !never_armed {
            st.mark_failed_over_with_late(is_late_arm);
        } else if nothing_installed {
            st.remember();
        } else {
            // Slot 0 carries no traffic. Remembering its path would pin the slot there and leave
            // the held path unprotected.
            st.reset_never_armed();
            return SbfdVerdict::Retry;
        }
        return SbfdVerdict::Latched;
    }
    SbfdVerdict::Install(targets)
}

/// The one line a never-armed verdict logs.
fn log_never_armed(state: &std::sync::Mutex<SbfdSessionState>) {
    let st = state.lock().unwrap_or_else(|e| e.into_inner());
    let hops: Vec<u16> = st.pri_hops.iter().map(|h| h.get()).collect();
    eprintln!("WARN S-BFD to node {} never armed on {hops:?} while slot 1 answers: path recorded as failed", st.peer_id.get());
}

/// Silence after which S-BFD slot 1 counts as down.
fn sbfd_bk_timeout_ns(cfg: &AgentConfig) -> u64 {
    (cfg.fast_probe_interval_ms
        .saturating_mul(5)
        .saturating_mul(3))
    .max(cfg.fast_probe_timeout_ms.saturating_mul(3))
    .saturating_mul(1_000_000)
}

/// H14 negative-cycle node set of the solution `last_graph` was built from.
fn scoped_nodes(sol: &Option<Arc<GaugeSolution>>) -> Option<&BTreeSet<NodeId>> {
    sol.as_deref()
        .and_then(|s| s.scoped_negative_cycle_nodes.as_ref())
}

/// Whether the periodic audit should write a policy's active path back. Not while that path's
/// first hop is down, nor while the S-BFD worker holds the route
/// ([`PolicyRuntime::sbfd_holds_route`]): after a failover whose verify failed, the kernel may
/// already hold the new route, and restoring the dead path would blackhole it again.
fn audit_needs_route_heal(
    sbfd_holds_route: bool,
    first_hop_down: bool,
    in_sync: bool,
    audit_mismatch: bool,
    route_mtu_changed: bool,
) -> bool {
    !sbfd_holds_route && !first_hop_down && (!in_sync || audit_mismatch || route_mtu_changed)
}

/// True when the peer a path leaves this node through is in `down`.
fn first_hop_down(hops: &[NodeId], down: &BTreeSet<NodeId>) -> bool {
    hops.get(1).is_some_and(|hop| down.contains(hop))
}

/// What the route audit asks of the route programmer.
trait AuditRouteWriter {
    /// Why `route` is not in the kernel `dump` as it stands, if it is not.
    fn dump_mismatch(
        &self,
        route: &DesiredRoute,
        dump: &BTreeMap<RouteKey, ObservedRoute>,
    ) -> Option<String>;

    /// Writes `route` and reads it back.
    fn write_verified(&mut self, route: &DesiredRoute) -> bool;
}

impl AuditRouteWriter for NetnsRouteProgrammer {
    fn dump_mismatch(
        &self,
        route: &DesiredRoute,
        dump: &BTreeMap<RouteKey, ObservedRoute>,
    ) -> Option<String> {
        self.verify_route_in_dump(route, dump).err()
    }

    fn write_verified(&mut self, route: &DesiredRoute) -> bool {
        self.install_route(route).is_ok()
            && self
                .verify_routes_batch(std::slice::from_ref(route))
                .into_iter()
                .next()
                .is_some_and(|r| r.is_ok())
    }
}

/// One audit of the path a policy has committed: its MTU is refreshed from `graph`, and its route
/// is written back when [`audit_needs_route_heal`] asks for it, unless `nf_hooks_lwtunnel` has
/// frozen writes. Returns whether there was a route to audit.
#[allow(clippy::too_many_arguments)]
fn audit_active_route(
    writer: &mut impl AuditRouteWriter,
    backend: &dyn DataplaneBackend,
    backend_ctx: &BackendContext,
    p: &mut PolicyRuntime,
    graph: &TopologyGraph,
    down: &BTreeSet<NodeId>,
    dump: Option<&BTreeMap<RouteKey, ObservedRoute>>,
    nf_frozen: bool,
    apply_errors: &mut u64,
) -> bool {
    let Some(ref mut active) = p.sm.active else {
        return false;
    };
    // Opus W4 P1-1: refresh cached active path MTU without disturbing hysteresis baseline RTT.
    if let Some(fresh) = graph.summarize_path(&active.hops) {
        active.min_verified_mtu = fresh.min_verified_mtu;
        active.all_mtu_verified = fresh.all_mtu_verified;
    }
    let active_first_hop_down = first_hop_down(&active.hops, down);
    let desired_res = compile_policy_route(
        backend,
        backend_ctx,
        &p.rule,
        p.rule.table_id,
        p.route_key.dst,
        p.route_key.prefix_len,
        active,
    );
    let desired_opt = match desired_res {
        Ok(d) => Some(d),
        Err(e) => {
            // Gate W5 P2-1: hitless hold when active hops temporarily exceed lowered max_hops
            // (e.g. c=2 -> c=1); audit last_desired and surface degraded state.
            p.degraded = true;
            *apply_errors += 1;
            eprintln!("WARN policy '{}' active path cannot recompile under current caps (holding last_desired): {e}", p.rule.name);
            p.last_desired.clone()
        }
    };
    let Some(desired) = desired_opt else {
        return false;
    };
    let audit_mismatch = dump.and_then(|dump| writer.dump_mismatch(&desired, dump));
    let need_heal = audit_needs_route_heal(
        p.sbfd_holds_route(),
        active_first_hop_down,
        p.audit_in_sync(),
        audit_mismatch.is_some(),
        desired.route_mtu != p.last_route_mtu,
    );
    if need_heal && !nf_frozen {
        if let Some(ref reason) = audit_mismatch {
            eprintln!(
                "AUDIT: self-healing drifted/missing route for policy '{}': {reason}",
                p.rule.name
            );
        }
        if writer.write_verified(&desired) {
            p.note_route_verified();
            p.last_summary = backend.human_summary(&desired);
            p.last_route_mtu = desired.route_mtu;
            p.last_inner_mtu = desired.inner_mtu;
            p.last_desired = Some(desired);
        } else {
            *apply_errors += 1;
            p.in_sync = false;
        }
    }
    true
}

/// Marks for a rewrite the routes of the policies whose first hop just got a transport back. The
/// kernel drops routes through a device that goes down and the audit leaves them alone while the
/// hop is down, so without this they would stay missing until the next kernel dump. `in_sync`
/// stays as it is: an L2 follower of a parent that is out of sync drops its traffic.
pub(crate) fn mark_relinked_policies(
    policies: &mut [PolicyRuntime],
    was_down: &BTreeSet<(NodeId, TransportId)>,
    now_down: &BTreeSet<(NodeId, TransportId)>,
) {
    for &(peer, _) in was_down.difference(now_down) {
        for p in policies.iter_mut() {
            if p.sm.active.as_ref().and_then(|a| a.hops.get(1)) == Some(&peer) {
                p.route_rewrite_due = true;
            }
        }
    }
}

/// Recovers the transport represented by an existing veer-owned nexthop when its interface and
/// gateway still match a configured transport. A mismatched or absent object is ignored so startup
/// can safely fall back to the primary transport.
fn preserved_transport_for_nexthop(
    adj: &veer_common::AdjConfig,
    observed: Option<&(u32, Option<Ipv6Addr>)>,
    ifindex: impl Fn(&str) -> Option<u32>,
) -> Option<TransportId> {
    let &(oif, gateway) = observed?;
    adj.resolved_transports()
        .into_iter()
        .find(|tx| ifindex(&tx.iface) == Some(oif) && transport_nexthop_gateway(tx) == gateway)
        .map(|tx| tx.id)
}

/// Replacement for a downed active path: the precomputed backup if usable, else CSPF on `graph`.
/// While S-BFD remembers a failed path, only a clean backup is taken as is.
fn select_link_down_fallback(
    cfg: &AgentConfig,
    p: &PolicyRuntime,
    graph: &TopologyGraph,
    all_down: &BTreeSet<NodeId>,
    mc_enabled: bool,
    c_nodes: Option<&BTreeSet<NodeId>>,
    caches: &mut SolveCaches,
) -> Option<AbstractPath> {
    let max_h = veer_dataplane::effective_max_hops(
        p.rule.backend.unwrap_or(cfg.default_backend),
        mc_enabled,
    );
    let req_mtu = crate::compute::required_underlay_mtu_for_policy(&p.rule, cfg.default_backend);
    let params = SolveParams::for_rule(cfg.probe.node_id, &p.rule, max_h, req_mtu, true);
    let usable_bk = p
        .backup
        .as_ref()
        .filter(|bk| backup_usable_on_link_down(bk, graph, req_mtu, all_down));
    let now_ns = mono_raw_ns().max(0) as u64;
    if let Some(memory) = p.path_memory(now_ns, sbfd_bk_timeout_ns(cfg)) {
        let view = PathView {
            graph,
            reopt_graph: graph,
            c_nodes,
            params: &params,
            down: all_down,
            active: p.sm.active.as_ref(),
            cur_valid: false,
            cur_cost: None,
            hyst_abs_ms: cfg.hysteresis_abs_ms,
            hyst_rtt_pct: cfg.hysteresis_rtt_pct,
            congested: false,
        };
        return match usable_bk.filter(|bk| backup_is_clean(&memory, &view, &bk.hops)) {
            Some(bk) => Some(bk.clone()),
            None => apply_path_memory(Some(&memory), &view, None, None, p.backup.clone()).cand,
        };
    }
    match usable_bk {
        Some(bk) => Some(bk.clone()),
        None => solve_failover(graph, c_nodes, caches, &params)
            .1
            .map(|s| s.primary),
    }
}

/// Copy of `last_graph` to solve on: local carrier-down and silent peers are not all marked in it.
fn mark_down_first_hops(
    last_graph: &TopologyGraph,
    my_id: NodeId,
    all_down: &BTreeSet<NodeId>,
) -> TopologyGraph {
    let mut g = last_graph.clone();
    for &pid in all_down {
        if let Some(ge) = g.edges.get_mut(&EdgeKey::new(my_id, pid)) {
            ge.link_down = true;
        }
    }
    g
}

fn collect_link_down_plans(
    cfg: &AgentConfig,
    policies: &[PolicyRuntime],
    last_graph: &TopologyGraph,
    c_nodes: Option<&BTreeSet<NodeId>>,
    all_down: &BTreeSet<NodeId>,
    mc_enabled: bool,
) -> Vec<(usize, AbstractPath, AbstractPath)> {
    let pruned_graph = mark_down_first_hops(last_graph, cfg.probe.node_id, all_down);
    let mut plans = Vec::new();
    let mut caches = SolveCaches::default();
    for (pidx, p) in policies.iter().enumerate() {
        if let Some(cur) = p.sm.active.clone() {
            if cur.hops.len() >= 2 && all_down.contains(&cur.hops[1]) {
                let fallback = select_link_down_fallback(
                    cfg,
                    p,
                    &pruned_graph,
                    all_down,
                    mc_enabled,
                    c_nodes,
                    &mut caches,
                );
                if let Some(bk) = fallback {
                    if bk.hops.len() >= 2 && !all_down.contains(&bk.hops[1]) {
                        plans.push((pidx, cur, bk));
                    }
                }
            }
        }
    }
    plans
}

/// Plans for policies whose active path crosses an edge downed by an urgent LSA.
pub(crate) fn collect_urgent_lsa_plans(
    cfg: &AgentConfig,
    policies: &[PolicyRuntime],
    last_graph: &TopologyGraph,
    down_edges: &BTreeSet<EdgeKey>,
    c_nodes: Option<&BTreeSet<NodeId>>,
    all_down: &BTreeSet<NodeId>,
    mc_enabled: bool,
) -> Vec<(usize, AbstractPath, AbstractPath)> {
    let pruned_graph = mark_down_first_hops(last_graph, cfg.probe.node_id, all_down);
    let mut plans = Vec::new();
    let mut caches = SolveCaches::default();
    for (pidx, p) in policies.iter().enumerate() {
        if let Some(cur) = p.sm.active.clone() {
            let hit = cur
                .hops
                .windows(2)
                .any(|w| down_edges.contains(&EdgeKey::new(w[0], w[1])));
            if !hit {
                continue;
            }
            let fallback = select_link_down_fallback(
                cfg,
                p,
                &pruned_graph,
                all_down,
                mc_enabled,
                c_nodes,
                &mut caches,
            );
            if let Some(chosen) = fallback {
                if chosen.hops != cur.hops
                    && chosen.hops.len() >= 2
                    && !all_down.contains(&chosen.hops[1])
                {
                    plans.push((pidx, cur, chosen));
                }
            }
        }
    }
    plans
}

/// Floods `entries` as `EdgeTransport` frames to every peer that understands them.
#[allow(clippy::too_many_arguments)]
async fn flood_edge_transport(
    cfg: &AgentConfig,
    entries: &[veer_common::EdgeTransportEntry],
    edge_tx_db: &mut EdgeTransportDb,
    identity_rt: &IdentityRuntime,
    lsa_db: &LsaDb,
    adj_sockets: &BTreeMap<(NodeId, TransportId), Arc<UdpSocket>>,
    down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
    incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    active_outbound: &BTreeMap<NodeId, TransportId>,
    lsa_ttl_cfg: u8,
    boot_epoch: u64,
    base_lsa_caps: u8,
    my_auth_key: &[u8; 32],
    ctrl_counters: &mut ControlPlaneCounters,
) {
    let tx_pkts = edge_tx_db.build_outbound_packets(
        cfg.probe.node_id,
        lsa_ttl_cfg,
        boot_epoch,
        my_auth_key,
        entries,
    );
    for v2_wire in tx_pkts {
        let wire = identity_rt.wrap_origin_flood_v2(v2_wire, base_lsa_caps);
        for adj in &cfg.probe.adjacencies {
            if peer_supports_multi_transport(lsa_db, adj.peer_id) {
                send_control_to_peer(
                    cfg.probe.node_id,
                    adj,
                    adj_sockets,
                    down_tx_ifaces,
                    incoming,
                    edge_tx_db,
                    active_outbound,
                    &wire,
                    ControlTxPath::Origin,
                    ctrl_counters,
                )
                .await;
            }
        }
    }
}

/// Per-peer exponential damping (1 to 16 s, reset after 30 s of quiet) for event-driven urgent
/// frames. True if any of `peers` may be announced now.
fn urgent_damp_allows(
    damp: &mut BTreeMap<NodeId, UrgentLsaDamp>,
    peers: &[NodeId],
    now_ns: u64,
) -> bool {
    let mut allow = false;
    for &pid in peers {
        let d = damp.entry(pid).or_insert(UrgentLsaDamp {
            last_sent_ns: 0,
            backoff_s: 1,
        });
        let elapsed_s = now_ns.saturating_sub(d.last_sent_ns) / 1_000_000_000;
        if d.last_sent_ns == 0 || elapsed_s >= d.backoff_s {
            if elapsed_s >= 30 {
                d.backoff_s = 1;
            } else if d.last_sent_ns != 0 {
                d.backoff_s = (d.backoff_s * 2).min(16);
            }
            d.last_sent_ns = now_ns;
            allow = true;
        }
    }
    allow
}

/// Sends the local transport state as soon as a transport goes down, so the peer can move its
/// traffic without waiting for the next tick. A damped change still goes out on that tick.
#[allow(clippy::too_many_arguments)]
async fn originate_urgent_edge_transport(
    cfg: &AgentConfig,
    tx_tracker: &TransportMeasurementTracker,
    mtu_states: &BTreeMap<(NodeId, TransportId), MtuState>,
    damp: &mut BTreeMap<NodeId, UrgentLsaDamp>,
    limiter: &mut veer_common::OriginationLimiter,
    orig_counters: &mut OriginationCounters,
    startup_ticks: u64,
    last_edge_tx_sec: &mut u64,
    last_local_tx_entries: &mut Vec<veer_common::EdgeTransportEntry>,
    last_sent_tx_entries: &mut Vec<veer_common::EdgeTransportEntry>,
    edge_tx_db: &mut EdgeTransportDb,
    identity_rt: &IdentityRuntime,
    lsa_db: &LsaDb,
    adj_sockets: &BTreeMap<(NodeId, TransportId), Arc<UdpSocket>>,
    down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
    incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    active_outbound: &BTreeMap<NodeId, TransportId>,
    lsa_ttl_cfg: u8,
    boot_epoch: u64,
    base_lsa_caps: u8,
    my_auth_key: &[u8; 32],
    ctrl_counters: &mut ControlPlaneCounters,
) {
    let now_ns = mono_raw_ns();
    let ttl_ns = (cfg.probe.lsa_ttl_s as i64).saturating_mul(1_000_000_000);
    let entries = tx_tracker.build_local_edge_transport_entries(
        &cfg.probe.adjacencies,
        incoming,
        mtu_states,
        down_tx_ifaces,
        now_ns,
        ttl_ns,
    );
    if EdgeTransportDb::classify_change(last_sent_tx_entries, &entries)
        != EdgeTxChangeClass::UrgentDown
    {
        return;
    }
    let now_u = now_ns.max(0) as u64;
    let peers = newly_down_tx_peers(last_sent_tx_entries, &entries);
    if !urgent_damp_allows(damp, &peers, now_u)
        || !limiter
            .poll(now_u / 1_000_000, veer_common::OriginationTrigger::Exempt)
            .should_send()
    {
        return;
    }
    orig_counters.tx_urgent_down += 1;
    *last_edge_tx_sec = startup_ticks;
    last_local_tx_entries.clone_from(&entries);
    last_sent_tx_entries.clone_from(&entries);
    flood_edge_transport(
        cfg,
        &entries,
        edge_tx_db,
        identity_rt,
        lsa_db,
        adj_sockets,
        down_tx_ifaces,
        incoming,
        active_outbound,
        lsa_ttl_cfg,
        boot_epoch,
        base_lsa_caps,
        my_auth_key,
        ctrl_counters,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
fn evaluate_and_apply_live_transports(
    programmer: &mut NetnsRouteProgrammer,
    cfg: &AgentConfig,
    live_tx_selectors: &mut BTreeMap<NodeId, PeerTransportSelector>,
    live_tx_in_sync: &mut BTreeMap<NodeId, bool>,
    active_outbound: &mut BTreeMap<NodeId, TransportId>,
    edge_tx_db: &EdgeTransportDb,
    tx_tracker: &TransportMeasurementTracker,
    incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    mtu_states: &BTreeMap<(NodeId, TransportId), MtuState>,
    down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
    last_solution: Option<&GaugeSolution>,
    plr_held_peers: &BTreeSet<NodeId>,
    audit_now: bool,
    mono_s: u64,
    events: &mut VecDeque<TeEvent>,
    shipper: &EventShipperHandle,
    apply_errors: &mut u64,
    events_gen: &mut u64,
) -> bool {
    let mut switched = false;
    for adj in &cfg.probe.adjacencies {
        if !adj.has_extra_transports() || adj.transport_mode == TransportMode::PrimaryOnly {
            continue;
        }
        let Some(sel) = live_tx_selectors.get_mut(&adj.peer_id) else {
            continue;
        };
        let cands = build_outbound_candidates(
            cfg.probe.node_id,
            adj,
            edge_tx_db,
            incoming,
            mtu_states,
            down_tx_ifaces,
        );
        let ref_delay_ms = last_solution
            .and_then(|s| s.edges.get(&EdgeKey::new(cfg.probe.node_id, adj.peer_id)))
            .map(|e| e.delay_ms)
            .unwrap_or(20.0);
        let mismatch = tx_tracker.mismatch_peers.contains(&adj.peer_id);
        // Without the peer's report the scores are placeholders: only a failover off a transport
        // that is down may happen, as under a PLR hold. A selector kept across a restart starts
        // with no hold-down, so nothing else would stop it from leaving a working transport.
        let unreported = edge_tx_db
            .feedback_for_outgoing(cfg.probe.node_id, adj.peer_id)
            .is_none();
        let plr_frozen = unreported || plr_held_peers.contains(&adj.peer_id);
        match sel.propose(
            mono_s,
            adj.transport_mode,
            ref_delay_ms,
            mismatch,
            plr_frozen,
            &cands,
        ) {
            TransportProposal::Switch {
                from,
                to,
                reason,
                is_failover,
                improvement_ms,
            } => {
                if let Some(target_tx) = adj.transport_by_id(to) {
                    match apply_peer_transport_2pc(programmer, cfg, adj, &target_tx) {
                        Ok(()) => {
                            sel.commit_switch(mono_s, to, is_failover, reason);
                            switched = true;
                            active_outbound.insert(adj.peer_id, to);
                            live_tx_in_sync.insert(adj.peer_id, true);
                            let from_iface = adj
                                .transport_by_id(from)
                                .map(|t| t.iface)
                                .unwrap_or_else(|| adj.iface.clone());
                            let ev = TeEvent {
                                ts_unix_ms: now_unix_ms(),
                                node: cfg.probe.node_name.clone(),
                                policy: format!("peer:{}", adj.peer_name),
                                color: 0,
                                backend: cfg.default_backend.as_str().to_string(),
                                reason: reason.to_string(),
                                old_hops: vec![cfg.probe.node_id.get(), adj.peer_id.get()],
                                new_hops: vec![cfg.probe.node_id.get(), adj.peer_id.get()],
                                old_summary: format!("tx={from} ({from_iface})"),
                                new_summary: format!(
                                    "tx={to} ({}) gain={improvement_ms:.2}ms",
                                    target_tx.iface
                                ),
                                old_cost_ms: Some(ref_delay_ms),
                                new_cost_ms: (ref_delay_ms - improvement_ms).max(0.0),
                                proof_age_ms: None,
                                evidence_wait_ms: None,
                                install_ms: None,
                                detection_ms: None,
                                primary_replies_during_evidence_wait: None,
                            };
                            eprintln!(
                                "TRANSPORT_SWITCH peer={}({}) [{reason}]: tx {from} ({from_iface}) -> tx {to} ({}) gain={improvement_ms:.2}ms",
                                adj.peer_name, adj.peer_id, target_tx.iface
                            );
                            shipper.try_ship(ev.clone());
                            events.push_back(ev);
                            while events.len() > 64 {
                                events.pop_front();
                            }
                            *events_gen = events_gen.wrapping_add(1);
                        }
                        Err(e) => {
                            *apply_errors += 1;
                            live_tx_in_sync.insert(adj.peer_id, false);
                            eprintln!(
                                "WARN transport 2PC switch peer={}({}) tx {from}->{to} failed (not committed): {e}",
                                adj.peer_name, adj.peer_id
                            );
                        }
                    }
                }
            }
            TransportProposal::NoChange => {
                let in_sync = live_tx_in_sync.get(&adj.peer_id).copied().unwrap_or(false);
                if audit_now || !in_sync {
                    let cur_id = sel.committed;
                    if let Some(cur_tx) = adj.transport_by_id(cur_id) {
                        match apply_peer_transport_2pc(programmer, cfg, adj, &cur_tx) {
                            Ok(()) => {
                                live_tx_in_sync.insert(adj.peer_id, true);
                            }
                            Err(e) => {
                                *apply_errors += 1;
                                live_tx_in_sync.insert(adj.peer_id, false);
                                eprintln!(
                                    "WARN transport audit self-heal peer={}({}) tx={cur_id} failed: {e}",
                                    adj.peer_name, adj.peer_id
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    switched
}

/// One Flex-Algo plan and apply pass, shared by `sec_tick` and the local loss detections.
/// Updates `flex_ok_algos` and returns the plans and their status.
#[allow(clippy::too_many_arguments)]
fn run_flex_cycle(
    flex_rt: &mut FlexAlgoRuntime,
    programmer: &mut NetnsRouteProgrammer,
    cfg: &AgentConfig,
    identity_rt: &mut IdentityRuntime,
    lsa_db: &LsaDb,
    inputs: &FlexTickInputs,
    iface_down: &BTreeSet<NodeId>,
    sets: FlexLinkSets<'_>,
    active_outbound: &BTreeMap<NodeId, TransportId>,
    down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
    incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    allow_writes: bool,
    nf_frozen: bool,
    startup_mono_s: u64,
    startup_ticks: u64,
    long_silent_thr_ns: i64,
    mono_s: u64,
    flex_ok_algos: &mut BTreeSet<u8>,
) -> (Vec<Arc<FlexDataplanePlan>>, Vec<FlexAlgoStatusSnapshot>) {
    let ua_table_opt = if cfg
        .flex_algos
        .iter()
        .any(|fa| fa.ua_alloc == Some(veer_common::UaAlloc::LocalIndex))
    {
        Some(identity_rt.build_ua_table(cfg, mono_s))
    } else {
        None
    };
    let all_down = sets.all_down;
    let (flex_plans, flex_snaps) = flex_rt.plan_current_view(
        cfg,
        lsa_db,
        inputs,
        iface_down,
        sets,
        active_outbound,
        mono_s,
        ua_table_opt.as_ref(),
    );
    if allow_writes && !nf_frozen && !flex_plans.is_empty() {
        let restart_grace = mono_s < startup_mono_s.saturating_add(FLEX_RESTART_GRACE_S);
        let retain = restart_grace.then(|| {
            // Counted from the first tick: a neighbor silent since then for
            // the long-silent timeout is down.
            let listen_ticks = long_silent_thr_ns as u64 / 1_000_000_000 + 1;
            let known = RetainInputs {
                lsa_db,
                down_peers: all_down,
                down_tx: down_tx_ifaces,
                incoming,
                listening: startup_ticks <= listen_ticks,
                members: identity_rt.active_registry_nodes(),
            };
            flex_rt.restart_retain_hops(cfg, &known, |name| programmer.ifindex(name).ok())
        });
        let (errs, ok_algos) = apply_flex_plans(programmer, &flex_plans, retain.as_ref());
        flex_rt.dataplane_errors += errs;
        *flex_ok_algos = ok_algos;
    } else if flex_plans.is_empty() {
        flex_ok_algos.clear();
    }
    (flex_plans, flex_snaps)
}

/// Whether `peer` currently advertises that it hears `me` without loss. Local receive statistics
/// only cover the incoming direction; without this an outage of the outgoing one would look like a
/// path-MTU drop to the fast MTU retry.
fn peer_hears_us_cleanly(lsa_db: &LsaDb, peer: NodeId, me: NodeId) -> bool {
    let down_mask = veer_common::LSA_FLAG_LINK_DOWN | veer_common::LSA_FLAG_IFACE_DOWN;
    lsa_db
        .latest_entry(peer, me)
        .is_some_and(|e| e.flags & down_mask == 0 && e.loss_short_ppm == 0)
}

/// Scans every transport interface. A socket whose interface was deleted and re-created is bound to
/// the new one here; that transport is reported down for this one scan unless it already was, so the
/// regular down -> up handling (locator routes, filters, LSAs) also runs when the outage was too
/// short to be seen.
fn scan_down_interfaces(
    adjs: &[AdjConfig],
    adj_sockets: &BTreeMap<(NodeId, TransportId), Arc<UdpSocket>>,
    prev_down_txs: &BTreeSet<(NodeId, TransportId)>,
) -> (BTreeSet<NodeId>, BTreeSet<(NodeId, TransportId)>) {
    let mut down_peers = BTreeSet::new();
    let mut down_txs = BTreeSet::new();
    for adj in adjs {
        let resolved = adj.resolved_transports();
        let mut down_cnt = 0usize;
        for tx in &resolved {
            if let Some(sock) = adj_sockets.get(&(adj.peer_id, tx.id)) {
                let key = (adj.peer_id, tx.id);
                let missed_outage =
                    rebind_recreated_iface(sock, &tx.iface) && !prev_down_txs.contains(&key);
                if missed_outage || check_iface_up(sock, &tx.iface) == Some(false) {
                    down_txs.insert(key);
                    down_cnt += 1;
                }
            }
        }
        if !resolved.is_empty() && down_cnt == resolved.len() {
            down_peers.insert(adj.peer_id);
        }
    }
    (down_peers, down_txs)
}

#[allow(clippy::too_many_arguments)]
async fn send_wg_nudges(
    peers: impl IntoIterator<Item = NodeId>,
    adj_map: &BTreeMap<NodeId, veer_common::AdjConfig>,
    adj_sockets: &BTreeMap<(NodeId, TransportId), Arc<UdpSocket>>,
    active_outbound: &BTreeMap<NodeId, TransportId>,
    tx_seq: &mut BTreeMap<(NodeId, TransportId), u64>,
    my_id: NodeId,
    boot_epoch: u64,
    my_auth_key: &[u8; 32],
    identity_rt: &IdentityRuntime,
    base_lsa_caps: u8,
    ctrl_counters: &mut ControlPlaneCounters,
    adaptive_ladders: &mut BTreeMap<(NodeId, TransportId), AdaptiveProbeLadder>,
    ladder_epoch: &mut u64,
    incoming: &mut BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
) {
    for peer_id in peers {
        if let Some(adj) = adj_map.get(&peer_id) {
            let has_extra = adj.has_extra_transports();
            let act_id = active_outbound
                .get(&peer_id)
                .copied()
                .unwrap_or(TransportId::PRIMARY)
                .get();
            for tx in adj.resolved_transports() {
                let key = (peer_id, tx.id);
                let seq = tx_seq.entry(key).or_insert(0);
                *seq += 1;
                let (active_tx_id, probe_tx_id) = if has_extra {
                    (act_id, tx.id.get())
                } else {
                    (0, 0)
                };
                let (probe_k, flags) = nudge_advert(
                    adaptive_ladders,
                    ladder_epoch,
                    boot_epoch,
                    key,
                    incoming.get_mut(&key),
                    mono_raw_ns(),
                );
                let pkt = ProbePacket {
                    flags,
                    src: my_id,
                    dst: adj.peer_id,
                    active_tx_id,
                    probe_tx_id,
                    boot_epoch,
                    seq: *seq,
                    tx_mono_raw_ns: mono_raw_ns(),
                    echo_peer_epoch: 0,
                    echo_seq: 0,
                    echo_dwell_ns: 0,
                };
                if let Ok(v2_wire) = encode_probe_with_key(&pkt, my_auth_key) {
                    let wire = identity_rt.wrap_origin_probe_v2(
                        adj.peer_id,
                        &v2_wire,
                        base_lsa_caps,
                        probe_k,
                    );
                    if let Some(sock) = adj_sockets.get(&key) {
                        if let Ok(sent) = sock
                            .send_to(&wire, SocketAddrV4::new(tx.remote_addr, tx.remote_port))
                            .await
                        {
                            ctrl_counters.record_tx(
                                ControlFrameKind::Probe,
                                ControlTxPath::Origin,
                                sent,
                            );
                        }
                    }
                }
            }
        }
    }
}

/// The cadence step and probe flags of a NAT nudge, the same as a regular probe sent now would
/// carry. A nudge that claimed the base cadence while the ladder is stretched would leave the peer
/// with a silence threshold shorter than the gap to our next probe. A boot epoch raised since the
/// last probe tick first puts every ladder back at the base, as that tick would: the nudge must
/// not carry the step from before the raise.
fn nudge_advert(
    ladders: &mut BTreeMap<(NodeId, TransportId), AdaptiveProbeLadder>,
    ladder_epoch: &mut u64,
    boot_epoch: u64,
    key: (NodeId, TransportId),
    st: Option<&mut IncomingEdgeStats>,
    now_ns: i64,
) -> (u8, u8) {
    hold_on_new_epoch(
        ladders.values_mut(),
        ladder_epoch,
        boot_epoch,
        now_ns.max(0) as u64 / 1_000_000,
    );
    let pin_req = st.is_none_or(|st| {
        let trigger = st.link_down || st.has_short_loss() || st.is_h17_excursion_pinned(now_ns);
        st.should_request_peer_pin(now_ns, trigger)
    });
    let flags = if pin_req {
        veer_common::PROBE_FLAG_PIN_REQ
    } else {
        0
    };
    (ladders.get(&key).map_or(0, AdaptiveProbeLadder::k), flags)
}

/// Least time between two event-driven compute requests.
const FAST_COMPUTE_MIN_GAP_NS: u64 = 250_000_000;

/// Remembers that an urgent compute is still owed, so a throttled, rejected or discarded one is
/// sent shortly afterwards instead of waiting for the next 1 s tick.
#[derive(Debug, Default)]
struct ComputeRetry {
    wanted: bool,
    not_before_ns: u64,
}

impl ComputeRetry {
    fn request(&mut self) {
        self.wanted = true;
    }

    /// The worker's queue was full; wait a gap before trying again, so this cannot spin.
    fn queue_full(&mut self, now_ns: u64) {
        self.wanted = true;
        self.not_before_ns = now_ns.saturating_add(FAST_COMPUTE_MIN_GAP_NS);
    }

    /// Any accepted compute request covers everything asked for before it.
    fn sent(&mut self) {
        *self = Self::default();
    }

    /// Time to sleep before the owed request may be sent, if one is owed. Without offload there
    /// is nothing to send to, so the request is forgotten.
    fn wait_ns(&mut self, now_ns: u64, last_sent_ns: u64, offload_active: bool) -> Option<u64> {
        if !offload_active {
            self.sent();
            return None;
        }
        self.wanted.then(|| {
            self.not_before_ns
                .max(last_sent_ns.saturating_add(FAST_COMPUTE_MIN_GAP_NS))
                .saturating_sub(now_ns)
        })
    }
}

/// Hands one event-driven compute request to the worker; shared by the RX triggers and the retry.
#[allow(clippy::too_many_arguments)]
fn send_fast_compute(
    observations: BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts: BTreeMap<EdgeKey, i64>,
    now_ns: i64,
    cfg: &AgentConfig,
    edge_tx_db: &EdgeTransportDb,
    last_local_tx_entries: &[veer_common::EdgeTransportEntry],
    active_outbound: &BTreeMap<NodeId, TransportId>,
    lsa_db: &LsaDb,
    prev_down_peers: &BTreeSet<NodeId>,
    silent_down_peers: &BTreeSet<NodeId>,
    last_local_out_util: &BTreeMap<NodeId, f64>,
    policies: &[PolicyRuntime],
    shadow_planner: &ShadowPlanner,
    effective_mode: ExecutionMode,
    mc_enabled: bool,
    topology_gen: u64,
    stats_tick_gen: u64,
    pending_reset_nodes: &mut Vec<NodeId>,
    compute_tx_opt: &mut Option<std::sync::mpsc::SyncSender<ComputeReq>>,
    compute_rx_opt: &mut Option<tokio::sync::mpsc::Receiver<ComputeResp>>,
    compute_offload_drops: &mut u64,
    last_fast_compute_ns: &mut u64,
    compute_retry: &mut ComputeRetry,
) {
    let Some(ref ctx_tx) = *compute_tx_opt else {
        return;
    };
    let now_u = now_ns.max(0) as u64;
    let policy_specs: Vec<_> = if effective_mode == ExecutionMode::Observe {
        Vec::new()
    } else {
        policies
            .iter()
            .enumerate()
            .map(|(pidx, p)| {
                let mh = veer_dataplane::effective_max_hops(
                    p.rule.backend.unwrap_or(cfg.default_backend),
                    mc_enabled,
                );
                let req_mtu =
                    crate::compute::required_underlay_mtu_for_policy(&p.rule, cfg.default_backend);
                let active_h = if effective_mode == ExecutionMode::Simulate {
                    shadow_planner.active_hops(pidx)
                } else {
                    p.sm.active.as_ref().map(|a| a.hops.clone())
                };
                (
                    pidx,
                    p.rule.endpoint,
                    p.rule.objective,
                    mh,
                    p.rule.max_loss_ratio,
                    p.rule.min_capacity_mbps,
                    p.rule.low_capacity_penalty_ms,
                    p.rule.use_residual_bw,
                    req_mtu,
                    active_h,
                    p.backup.as_ref().map(|b| b.hops.clone()),
                )
            })
            .collect()
    };
    let transport_adjustments = edge_tx_db.build_cspf_adjustments(
        cfg.probe.node_id,
        last_local_tx_entries,
        active_outbound,
    );
    let hard_down = crate::compute::collect_hard_down_peers(
        cfg.probe.node_id,
        &cfg.probe.adjacencies,
        lsa_db,
        prev_down_peers,
        &BTreeMap::new(),
        now_ns,
        i64::MAX,
    );
    let req = ComputeReq {
        topology_gen,
        stats_tick_gen,
        now_ns,
        my_id: cfg.probe.node_id,
        reset_nodes: std::mem::take(pending_reset_nodes),
        admin_down: hard_down,
        silent_down: silent_down_peers.clone(),
        observations: Arc::new(observations),
        indep_rtts: Arc::new(indep_rtts),
        transport_adjustments,
        local_out_util: last_local_out_util.clone(),
        policy_specs,
        hyst_abs_ms: cfg.hysteresis_abs_ms,
        hyst_rtt_pct: cfg.hysteresis_rtt_pct,
    };
    match ctx_tx.try_send(req) {
        Ok(()) => {
            *last_fast_compute_ns = now_u;
            compute_retry.sent();
        }
        Err(std::sync::mpsc::TrySendError::Full(r)) => {
            *pending_reset_nodes = r.reset_nodes;
            *compute_offload_drops += 1;
            compute_retry.queue_full(now_u);
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(r)) => {
            *pending_reset_nodes = r.reset_nodes;
            eprintln!("WARN veer-compute worker disconnected; falling back to inline compute");
            *compute_tx_opt = None;
            *compute_rx_opt = None;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_fast_delay_triggers(
    fast_attack_triggered: bool,
    urgent_delay_lsa_rx: bool,
    cfg: &AgentConfig,
    incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    mtu_states: &BTreeMap<(NodeId, TransportId), MtuState>,
    tx_tracker: &mut TransportMeasurementTracker,
    active_outbound: &BTreeMap<NodeId, TransportId>,
    prev_down_peers: &BTreeSet<NodeId>,
    silent_down_peers: &BTreeSet<NodeId>,
    advertised_silent: &BTreeSet<NodeId>,
    down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
    last_iface_rx_mbps: &BTreeMap<String, f64>,
    last_local_out_util: &BTreeMap<NodeId, f64>,
    lsa_db: &LsaDb,
    edge_tx_db: &EdgeTransportDb,
    attr_gen16: u16,
    lsa_ttl_cfg: u8,
    boot_epoch: u64,
    base_lsa_caps: u8,
    lsa_caps: u8,
    my_auth_key: &[u8; 32],
    identity_rt: &mut IdentityRuntime,
    adj_sockets: &BTreeMap<(NodeId, TransportId), Arc<UdpSocket>>,
    policies: &[PolicyRuntime],
    shadow_planner: &ShadowPlanner,
    effective_mode: ExecutionMode,
    topology_gen: u64,
    stats_tick_gen: u64,
    pending_reset_nodes: &mut Vec<NodeId>,
    compute_tx_opt: &mut Option<std::sync::mpsc::SyncSender<ComputeReq>>,
    compute_rx_opt: &mut Option<tokio::sync::mpsc::Receiver<ComputeResp>>,
    compute_offload_drops: &mut u64,
    last_delay_lsa_ns: &mut u64,
    last_fast_compute_ns: &mut u64,
    compute_retry: &mut ComputeRetry,
    last_local_entries: &mut Vec<EdgeLsaEntry>,
    last_sent_entries: &mut Vec<EdgeLsaEntry>,
    last_local_tx_entries: &[veer_common::EdgeTransportEntry],
    lsa_seq: &mut u64,
    lsa_encode_errors: &mut u64,
    ctrl_counters: &mut ControlPlaneCounters,
    lsa_limiter: &mut veer_common::OriginationLimiter,
    orig_counters: &mut OriginationCounters,
    mc_enabled: bool,
) {
    if !fast_attack_triggered && !urgent_delay_lsa_rx {
        return;
    }
    let now_fi = mono_raw_ns();
    let now_fu = now_fi.max(0) as u64;
    let ttl_ns_f = (cfg.probe.lsa_ttl_s as i64).saturating_mul(1_000_000_000);
    let send_lsa =
        fast_attack_triggered && now_fu.saturating_sub(*last_delay_lsa_ns) >= 250_000_000;
    let send_cmp = compute_tx_opt.is_some()
        && now_fu.saturating_sub(*last_fast_compute_ns) >= FAST_COMPUTE_MIN_GAP_NS;
    if compute_tx_opt.is_some() && !send_cmp {
        compute_retry.request();
    }
    if !send_lsa && !send_cmp {
        return;
    }
    let (fe, fobs, frtts) = build_snapshot_maps(
        cfg,
        incoming,
        mtu_states,
        tx_tracker,
        prev_down_peers,
        silent_down_peers,
        advertised_silent,
        down_tx_ifaces,
        last_iface_rx_mbps,
        lsa_db,
        attr_gen16,
        now_fi,
        ttl_ns_f,
    );
    if send_lsa && !fe.is_empty() {
        *last_delay_lsa_ns = now_fu;
        *last_local_entries = fe.clone();
        *last_sent_entries = fe.clone();
        *lsa_seq += 1;
        let _ = lsa_limiter.poll(now_fu / 1_000_000, veer_common::OriginationTrigger::Exempt);
        orig_counters.lsa_urgent_delay = orig_counters.lsa_urgent_delay.saturating_add(1);
        let mut all_d = prev_down_peers.clone();
        for pid in silent_down_peers {
            all_d.insert(*pid);
        }
        match encode_edge_lsa_fragments_with_caps(
            cfg.probe.node_id,
            lsa_ttl_cfg,
            boot_epoch,
            *lsa_seq,
            lsa_caps,
            &fe,
            my_auth_key,
        ) {
            Ok(frags) => {
                for v2_wire in frags {
                    let wire = identity_rt.wrap_origin_flood_v2(v2_wire, base_lsa_caps);
                    for adj in &cfg.probe.adjacencies {
                        if !all_d.contains(&adj.peer_id) {
                            send_control_to_peer(
                                cfg.probe.node_id,
                                adj,
                                adj_sockets,
                                down_tx_ifaces,
                                incoming,
                                edge_tx_db,
                                active_outbound,
                                &wire,
                                ControlTxPath::Origin,
                                ctrl_counters,
                            )
                            .await;
                        }
                    }
                }
                if identity_rt.active_epoch() == veer_common::ActiveWireEpoch::V3 {
                    identity_rt.record_exempt_metric_anchor(&fe, now_fu / 1_000_000_000);
                }
            }
            Err(_) => *lsa_encode_errors += 1,
        }
    }
    if send_cmp {
        send_fast_compute(
            fobs,
            frtts,
            now_fi,
            cfg,
            edge_tx_db,
            last_local_tx_entries,
            active_outbound,
            lsa_db,
            prev_down_peers,
            silent_down_peers,
            last_local_out_util,
            policies,
            shadow_planner,
            effective_mode,
            mc_enabled,
            topology_gen,
            stats_tick_gen,
            pending_reset_nodes,
            compute_tx_opt,
            compute_rx_opt,
            compute_offload_drops,
            last_fast_compute_ns,
            compute_retry,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot_maps(
    cfg: &AgentConfig,
    incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    mtu_states: &BTreeMap<(NodeId, TransportId), MtuState>,
    tx_tracker: &mut TransportMeasurementTracker,
    prev_down_peers: &BTreeSet<NodeId>,
    silent_down_peers: &BTreeSet<NodeId>,
    advertised_silent: &BTreeSet<NodeId>,
    down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
    last_iface_rx_mbps: &BTreeMap<String, f64>,
    lsa_db: &LsaDb,
    attr_gen16: u16,
    now_ns: i64,
    ttl_ns: i64,
) -> (
    Vec<EdgeLsaEntry>,
    BTreeMap<EdgeKey, DirectedObservation>,
    BTreeMap<EdgeKey, i64>,
) {
    let mut local_entries = Vec::new();
    let mut observations = BTreeMap::new();
    let mut indep_rtts = BTreeMap::new();
    for adj in &cfg.probe.adjacencies {
        // Non-mutating read on fast path so the 1 s loop never loses splice_event (Opus P2).
        let Some(ref_obs) =
            tx_tracker.peek_reference_snapshot(adj, incoming, down_tx_ifaces, now_ns, ttl_ns)
        else {
            continue;
        };
        let sn = ref_obs.snapshot;
        if let Some(irtt) = sn.indep_rtt_ns {
            indep_rtts.insert(EdgeKey::new(adj.peer_id, cfg.probe.node_id), irtt);
        }
        // Incoming edge peer -> me is carried on the peer's chosen outbound transport (Opus P1-4).
        let incoming_tx = tx_tracker.peer_incoming_active_tx(adj.peer_id);
        let residual = residual_capacity_mbps(adj, incoming_tx, last_iface_rx_mbps);
        let (eff_mtu, mtu_ver) = tx_tracker.effective_logical_mtu(adj, mtu_states);
        let mut flags = 0u16;
        if prev_down_peers.contains(&adj.peer_id) {
            flags |= LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;
        } else if silent_down_peers.contains(&adj.peer_id)
            && advertised_silent.contains(&adj.peer_id)
        {
            flags |= LSA_FLAG_LINK_DOWN;
        }
        if mtu_ver {
            flags |= LSA_FLAG_MTU_VERIFIED;
        }
        observations.insert(
            EdgeKey::new(adj.peer_id, cfg.probe.node_id),
            DirectedObservation {
                raw_offset_ns: sn.raw_offset_ns,
                baseline_offset_ns: sn.baseline_offset_ns,
                p95_offset_ns: sn.p95_offset_ns,
                jitter_ms: sn.jitter_ms,
                loss_short: sn.loss_short,
                loss_long: sn.loss_long,
                capacity_mbps: adj.capacity_mbps,
                residual_mbps: residual,
                effective_mtu: eff_mtu,
                mtu_verified: mtu_ver,
                // Local truth, not the originated flag: the congestion guard needs to see the silence.
                link_down: silent_down_peers.contains(&adj.peer_id)
                    || prev_down_peers.contains(&adj.peer_id),
            },
        );
        local_entries.push(EdgeLsaEntry {
            peer_id: adj.peer_id,
            flags,
            peer_epoch: sn.peer_epoch,
            raw_offset_ns: sn.raw_offset_ns,
            baseline_offset_ns: sn.baseline_offset_ns,
            p95_offset_ns: sn.p95_offset_ns,
            jitter_us: (sn.jitter_ms * 1000.0).round().clamp(0.0, u32::MAX as f64) as u32,
            loss_long_ppm: (sn.loss_long * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32,
            loss_short_ppm: (sn.loss_short * 1_000_000.0)
                .round()
                .clamp(0.0, 1_000_000.0) as u32,
            capacity_mbps_x10: (adj.capacity_mbps * 10.0)
                .round()
                .clamp(0.0, u16::MAX as f64) as u16,
            residual_mbps_x10: (residual * 10.0).round().clamp(0.0, u16::MAX as f64) as u16,
            effective_mtu: eff_mtu,
            attr_gen16,
            indep_rtt_us: sn
                .indep_rtt_ns
                .map(|ns| (ns / 1000).clamp(0, u32::MAX as i64) as u32)
                .unwrap_or(0),
        });
    }
    for (origin, e, ext) in lsa_db.all_entries_extrapolated(now_ns) {
        let key = EdgeKey::new(e.peer_id, origin);
        if key.dst == cfg.probe.node_id {
            continue;
        }
        if let Some(known_ep) = lsa_db.current_epoch(e.peer_id) {
            if e.peer_epoch < known_ep {
                continue;
            }
        }
        if e.indep_rtt_us > 0 {
            indep_rtts
                .entry(key)
                .or_insert((e.indep_rtt_us as i64).saturating_mul(1000));
        }
        observations.entry(key).or_insert(DirectedObservation {
            raw_offset_ns: ext.raw_offset_ns,
            baseline_offset_ns: ext.baseline_offset_ns,
            p95_offset_ns: ext.p95_offset_ns,
            jitter_ms: e.jitter_us as f64 / 1000.0,
            loss_short: e.loss_short_ppm as f64 / 1_000_000.0,
            loss_long: e.loss_long_ppm as f64 / 1_000_000.0,
            capacity_mbps: e.capacity_mbps_x10 as f64 / 10.0,
            residual_mbps: e.residual_mbps_x10 as f64 / 10.0,
            effective_mtu: e.effective_mtu,
            mtu_verified: (e.flags & LSA_FLAG_MTU_VERIFIED) != 0,
            link_down: (e.flags & LSA_FLAG_LINK_DOWN) != 0,
        });
    }
    (local_entries, observations, indep_rtts)
}

#[allow(clippy::too_many_arguments)]
fn run_sbfd_worker(
    mut sessions: Vec<SbfdWorkerSession>,
    mut programmer: NetnsRouteProgrammer,
    key: SbfdKey,
    my_id: NodeId,
    fast_probe_port: u16,
    interval_ms: u64,
    pri_timeout_ns: u64,
    bk_timeout_ns: u64,
    stall_skips: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    ev_tx: tokio::sync::mpsc::UnboundedSender<SbfdFailoverNotice>,
) {
    let mut ticker = SbfdTicker::new(mono_raw_ns().max(0) as u64, interval_ms);
    let mut dbuf = [0u8; 128];
    #[cfg(feature = "fault-inject")]
    let fi_legacy_mode = std::env::var("VEER_FI_SBFD_LEGACY_MODE").ok().as_deref() == Some("1");
    #[cfg(not(feature = "fault-inject"))]
    let fi_legacy_mode = false;
    // Restores the busy poll of PR 3b, as the red half of test case S8.
    #[cfg(feature = "fault-inject")]
    let fi_no_latch = std::env::var("VEER_FI_SBFD_NO_LATCH").ok().as_deref() == Some("1");
    // Drops the legacy-leg proof of the never-armed verdict, as the red half of test case N1.
    #[cfg(feature = "fault-inject")]
    let need_return_proof = std::env::var("VEER_FI_SBFD_NEVER_ARM_NO_PROOF")
        .ok()
        .as_deref()
        != Some("1");
    #[cfg(not(feature = "fault-inject"))]
    let need_return_proof = true;

    #[cfg(target_os = "linux")]
    let (mut poll_fds, poll_slots): (Vec<libc::pollfd>, Vec<(usize, u8)>) = {
        use std::os::unix::io::AsRawFd;
        let mut fds = Vec::with_capacity(sessions.len() * 3);
        let mut slots = Vec::with_capacity(sessions.len() * 3);
        for (si, s) in sessions.iter().enumerate() {
            fds.push(libc::pollfd {
                fd: s.tx_pri_std.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            slots.push((si, 0));
            fds.push(libc::pollfd {
                fd: s.tx_bk_std.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            slots.push((si, 1));
            if let Some(ref sh) = s.shared_tx_std {
                fds.push(libc::pollfd {
                    fd: sh.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                slots.push((si, 2));
            }
        }
        (fds, slots)
    };

    while !stop.load(Ordering::Relaxed) {
        let now_u = mono_raw_ns().max(0) as u64;
        let mut wake_ns = ticker.next_tx_ns;
        for s in &sessions {
            if !s.plan.lock().unwrap_or_else(|e| e.into_inner()).ready {
                continue;
            }
            let st = s.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(w) = st.next_eval_wake_ns(
                now_u,
                pri_timeout_ns,
                bk_timeout_ns,
                s.last_eval_deadline_ns,
                ticker.stall_grace_until_ns,
                s.backoff_until_ns,
            ) {
                wake_ns = wake_ns.min(w);
            }
        }
        let wait_ms = wake_ns.saturating_sub(now_u).div_ceil(1_000_000).min(250) as i32;
        #[cfg(target_os = "linux")]
        let poll_rc = if !poll_fds.is_empty() {
            unsafe { libc::poll(poll_fds.as_mut_ptr(), poll_fds.len() as _, wait_ms.max(0)) }
        } else {
            if wait_ms > 0 {
                std::thread::sleep(Duration::from_millis((wait_ms as u64).min(5)));
            }
            0
        };
        #[cfg(not(target_os = "linux"))]
        if wait_ms > 0 {
            std::thread::sleep(Duration::from_millis((wait_ms as u64).min(5)));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }

        let now_u = mono_raw_ns().max(0) as u64;
        // Sync path-change generation resets BEFORE draining RX replies so in-flight probes
        // from a slower previous path cannot falsely arm the new path or increment replay_drops.
        for s in &mut sessions {
            sync_sbfd_slots(
                &s.plan,
                &s.state,
                &mut s.was_ready,
                &mut s.last_pri_gen,
                &mut s.last_bk_gen,
                now_u,
                s.seq,
            );
        }
        #[cfg(target_os = "linux")]
        if poll_rc > 0 {
            for (pfd, &(si, slot)) in poll_fds.iter_mut().zip(poll_slots.iter()) {
                if (pfd.revents & (libc::POLLIN | libc::POLLERR)) != 0 {
                    let s = &sessions[si];
                    let resumed = match slot {
                        0 => drain_sbfd_sock(&s.tx_pri_std, &key, &s.state, &mut dbuf),
                        1 => drain_sbfd_sock(&s.tx_bk_std, &key, &s.state, &mut dbuf),
                        _ => {
                            if let Some(ref sh) = s.shared_tx_std {
                                drain_sbfd_sock(sh, &key, &s.state, &mut dbuf)
                            } else {
                                false
                            }
                        }
                    };
                    if resumed {
                        eprintln!(
                            "INFO S-BFD peer {} heard again after silence",
                            s.dst_id.get()
                        );
                    }
                    pfd.revents = 0;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        for s in &sessions {
            let mut resumed = drain_sbfd_sock(&s.tx_pri_std, &key, &s.state, &mut dbuf);
            resumed |= drain_sbfd_sock(&s.tx_bk_std, &key, &s.state, &mut dbuf);
            if let Some(ref sh) = s.shared_tx_std {
                resumed |= drain_sbfd_sock(sh, &key, &s.state, &mut dbuf);
            }
            if resumed {
                eprintln!(
                    "INFO S-BFD peer {} heard again after silence",
                    s.dst_id.get()
                );
            }
        }

        let mut stalled = false;
        let tick = ticker.tick(now_u, pri_timeout_ns, sessions.iter().map(|s| &*s.state));
        if let Some((periodic, is_stall)) = tick {
            stalled = is_stall;
            if stalled {
                stall_skips.fetch_add(1, Ordering::Relaxed);
            }
            #[cfg(feature = "fault-inject")]
            let fi_reset_bk = std::env::var("VEER_FI_SBFD_RESET_BACKUP_FILE")
                .ok()
                .filter(|p| !p.is_empty() && std::path::Path::new(p).exists())
                .map(|p| {
                    let _ = std::fs::remove_file(&p);
                    true
                })
                .unwrap_or(false);
            for s in &mut sessions {
                if !sync_sbfd_slots(
                    &s.plan,
                    &s.state,
                    &mut s.was_ready,
                    &mut s.last_pri_gen,
                    &mut s.last_bk_gen,
                    now_u,
                    s.seq,
                ) {
                    continue;
                }
                let (send_primary, send_backup) = {
                    #[cfg_attr(not(feature = "fault-inject"), allow(unused_mut))]
                    let mut st = s.state.lock().unwrap_or_else(|e| e.into_inner());
                    #[cfg(feature = "fault-inject")]
                    if fi_reset_bk {
                        st.on_backup_path_changed_at(now_u, s.seq);
                    }
                    (
                        st.primary_due(periodic, now_u, fi_legacy_mode),
                        st.backup_due(
                            periodic,
                            now_u,
                            ticker.expected_ns,
                            pri_timeout_ns,
                            bk_timeout_ns,
                            fi_legacy_mode,
                        ),
                    )
                };
                s.seq += 1;
                let target_addr = SocketAddrV4::new(s.dst_ip, fast_probe_port);
                let p_wire = encode_sbfd(
                    &SbfdPacket {
                        is_reply: false,
                        multi_ok: true,
                        path_slot: 0,
                        return_leg: SBFD_LEG_LEGACY,
                        src: my_id,
                        dst: s.dst_id,
                        seq: s.seq,
                        tx_mono_raw_ns: now_u as i64,
                    },
                    &key,
                );
                let b_wire = send_backup.then(|| {
                    encode_sbfd(
                        &SbfdPacket {
                            is_reply: false,
                            multi_ok: true,
                            path_slot: 1,
                            return_leg: SBFD_LEG_LEGACY,
                            src: my_id,
                            dst: s.dst_id,
                            seq: s.seq,
                            tx_mono_raw_ns: now_u as i64,
                        },
                        &key,
                    )
                });
                // How slot 0's probe fared, or `None` if this tick did not send one.
                let pri_sent = match (send_primary, b_wire) {
                    (true, Some(b_wire)) => {
                        let send_apart = || {
                            let pri = s.tx_pri_std.send_to(&p_wire, target_addr);
                            let _ = s.tx_bk_std.send_to(&b_wire, target_addr);
                            pri.map(drop)
                        };
                        #[cfg(target_os = "linux")]
                        let sent = if let Some(ref sh) = s.shared_tx_std {
                            use std::os::unix::io::AsRawFd;
                            let batch = [
                                (p_wire, target_addr, s.pri_mark),
                                (b_wire, target_addr, s.bk_mark),
                            ];
                            crate::sbfd::send_sbfd_batch_marked(sh.as_raw_fd(), &batch)
                        } else {
                            send_apart()
                        };
                        #[cfg(not(target_os = "linux"))]
                        let sent = send_apart();
                        Some(sent)
                    }
                    (true, None) => Some(s.tx_pri_std.send_to(&p_wire, target_addr).map(drop)),
                    (false, Some(b_wire)) => {
                        // A shared socket carries both slots and tells them apart by the mark.
                        #[cfg(target_os = "linux")]
                        let _ = if let Some(ref sh) = s.shared_tx_std {
                            use std::os::unix::io::AsRawFd;
                            let batch = [(b_wire, target_addr, s.bk_mark)];
                            crate::sbfd::send_sbfd_batch_marked(sh.as_raw_fd(), &batch)
                        } else {
                            s.tx_bk_std.send_to(&b_wire, target_addr).map(drop)
                        };
                        #[cfg(not(target_os = "linux"))]
                        let _ = s.tx_bk_std.send_to(&b_wire, target_addr);
                        None
                    }
                    (false, None) => None,
                };
                let mut st = s.state.lock().unwrap_or_else(|e| e.into_inner());
                match pri_sent {
                    Some(res) => st.record_tick(s.seq, now_u, send_backup, &res),
                    None => st.note_tick(s.seq, now_u, send_backup),
                }
            }
        }

        if stalled || now_u < ticker.stall_grace_until_ns {
            continue;
        }
        for s in &mut sessions {
            let slot_gens = (s.last_pri_gen, s.last_bk_gen);
            // The plan lock is released before the state lock is taken.
            let (ready, gate) = {
                let pl = s.plan.lock().unwrap_or_else(|e| e.into_inner());
                (pl.ready, sbfd_gate(&pl, slot_gens))
            };
            if !ready {
                s.was_ready = false;
                continue;
            }
            let (eval_dl, due) = {
                // One lock for the back-off and the evaluation: every reply wakes this loop.
                let mut st = s.state.lock().unwrap_or_else(|e| e.into_inner());
                if s.install_retry.backing_off(
                    &mut s.backoff_until_ns,
                    slot_gens,
                    st.pri.last_seq,
                    now_u,
                ) {
                    continue;
                }
                let evaluated = st.evaluate(
                    now_u,
                    pri_timeout_ns,
                    bk_timeout_ns,
                    &mut s.last_eval_deadline_ns,
                    fi_legacy_mode,
                    need_return_proof,
                    gate,
                );
                #[cfg(feature = "fault-inject")]
                if fi_no_latch {
                    s.last_eval_deadline_ns = 0;
                }
                s.install_retry
                    .lapse_if_given_up(&st, evaluated.1.is_some());
                evaluated
            };
            if let Some((is_late_arm, never_armed)) = due {
                let targets = match gate_sbfd_verdict(
                    &s.plan,
                    &s.state,
                    slot_gens,
                    now_u,
                    is_late_arm,
                    never_armed,
                ) {
                    SbfdVerdict::Retry => {
                        s.backoff_until_ns = now_u.saturating_add(pri_timeout_ns);
                        continue;
                    }
                    SbfdVerdict::Latched => {
                        if never_armed {
                            log_never_armed(&s.state);
                        }
                        s.last_eval_deadline_ns = eval_dl;
                        continue;
                    }
                    SbfdVerdict::Install(targets) => targets,
                };
                let (proof_age_ms, evidence_wait_ms) = s
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .evidence_timing_ns(now_u)
                    .map(|(proof, wait)| (proof as f64 / 1_000_000.0, wait as f64 / 1_000_000.0))
                    .unzip();
                let (detection_before_install_ms, primary_replies_during_evidence_wait) = {
                    let st = s.state.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        st.detection_elapsed_ns(now_u)
                            .map(|ns| ns as f64 / 1_000_000.0),
                        st.primary_replies_during_evidence_wait(),
                    )
                };
                let routes: Vec<DesiredRoute> = targets.iter().map(|t| t.4.clone()).collect();
                let install_start_ns = mono_raw_ns().max(0) as u64;
                s.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .begin_install();
                let install_res = programmer.install_routes_batch(&routes);
                let mut v_idx = Vec::new();
                let mut v_routes = Vec::new();
                let mut apply_err = 0u64;
                let mut verify_err = 0u64;
                for (i, r) in install_res.iter().enumerate() {
                    if r.is_ok() {
                        v_idx.push(i);
                        v_routes.push(routes[i].clone());
                    } else {
                        apply_err += 1;
                    }
                }
                let verify_res = if !v_routes.is_empty() {
                    programmer.verify_routes_batch(&v_routes)
                } else {
                    Vec::new()
                };
                let mut committed = Vec::new();
                for (vi, &ti) in v_idx.iter().enumerate() {
                    if verify_res.get(vi).is_some_and(Result::is_ok) {
                        committed.push(targets[ti].clone());
                    } else {
                        verify_err += 1;
                    }
                }
                let install_ms_value = mono_raw_ns().max(0).saturating_sub(install_start_ns as i64)
                    as f64
                    / 1_000_000.0;
                let install_ms = Some(install_ms_value);
                let detection_ms = detection_before_install_ms.map(|ms| ms + install_ms_value);
                if !committed.is_empty() {
                    s.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .mark_failed_over_with_late(is_late_arm);
                    if never_armed {
                        log_never_armed(&s.state);
                    }
                    s.last_eval_deadline_ns = eval_dl;
                    s.install_retry.succeeded();
                } else {
                    let (until_ns, warn) = sbfd_install_failed(
                        &s.state,
                        &mut s.install_retry,
                        slot_gens,
                        now_u,
                        pri_timeout_ns,
                    );
                    s.backoff_until_ns = until_ns;
                    if warn {
                        eprintln!(
                            "WARN S-BFD failover to node {} failed to install: apply errors {apply_err}, verify errors {verify_err}; retrying",
                            s.dst_id.get()
                        );
                    }
                }
                let _ = ev_tx.send(SbfdFailoverNotice {
                    session: Arc::clone(&s.state),
                    mono_s: now_u / 1_000_000_000,
                    reason: if never_armed {
                        "sbfd_never_armed_failover"
                    } else {
                        "fast_e2e_sbfd_failover"
                    },
                    committed,
                    apply_errors: apply_err,
                    verify_errors: verify_err,
                    proof_age_ms,
                    evidence_wait_ms,
                    install_ms,
                    detection_ms,
                    primary_replies_during_evidence_wait,
                });
            }
        }
    }
}

/// The `--rollback` failures besides the routes. Any of them makes the run exit non-zero, after
/// every other step has still been attempted.
fn rollback_side_errors(wg: Option<String>, l2: Option<String>) -> Option<String> {
    match (wg, l2) {
        (Some(w), Some(l)) => Some(format!("{w}; {l}")),
        (w, l) => w.or(l),
    }
}

/// Advice for a flood DB capacity warning. An `LsaDb` already at its origin cap cannot be raised,
/// so its rejects mean this node's topology is incomplete.
fn flood_cap_reject_hint(db: FloodDbKind, lsa_origins: usize) -> &'static str {
    if db == FloodDbKind::EdgeLsa && lsa_origins >= veer_common::scale::DEFAULT_MAX_LSA_ORIGINS {
        "LSA database full (256 remote origins): topology on this node is incomplete. The mesh is larger than veerd supports (or NodeIds have churned)."
    } else {
        "consider raising probe.max_nodes (max 256)"
    }
}

const SID_SYNC_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(2);

/// The SID blocks the tenant filter has to drop: every locator block this node's config names.
fn configured_sid_prefixes(cfg: &AgentConfig) -> Result<Vec<(std::net::Ipv6Addr, u8)>, String> {
    let mut prefixes = Vec::with_capacity(2 + cfg.flex_algos.len());
    prefixes.push(veer_dataplane::format_v6_block_32(&cfg.usid_prefix)?);
    prefixes.push(veer_dataplane::format_v6_block_32(&cfg.full_prefix)?);
    for fa in &cfg.flex_algos {
        prefixes.push(veer_dataplane::format_v6_block_32(&fa.ula_prefix)?);
    }
    Ok(prefixes)
}

/// Compares the tenant filter with the config and, where writes are allowed, makes it match.
/// Run at start and on every eBPF tick: the comparison only reads, so it also finds what no pin
/// inode change announces (a classifier reloaded before the reader first looked, a map rewritten
/// by `veerctl ebpf sid-sync` or the attach script without this node's Flex-Algo prefixes, a ready
/// bit cleared by an older `veerctl`). Observe and Simulate mode report the difference and leave
/// the map alone. `problem` is why the filter does not hold the configured prefixes (`None`: it
/// does), exported as `te_ebpf_sid_filter_degraded` and logged when it changes.
///
/// The policy for tenant tunnel packets is compared the same way. `programmer` reads the local
/// addresses for `tenant_tunnels = "drop-local"`; without it (at start, before it exists) that
/// policy is left as it is, and a new classifier drops every tunnel packet until the first tick.
fn reconcile_sid_filter(
    cfg: &AgentConfig,
    allow_writes: bool,
    programmer: Option<&mut NetnsRouteProgrammer>,
    problem: &mut Option<String>,
) {
    let Some(pin_dir) = cfg.ebpf_pin_dir.as_deref() else {
        return;
    };
    // Both run: a problem with one must not keep the other from being repaired.
    let found: Vec<String> = [
        check_sid_filter(cfg, pin_dir, allow_writes),
        check_tunnel_policy(cfg, pin_dir, allow_writes, programmer),
    ]
    .into_iter()
    .filter_map(Result::err)
    .collect();
    let now = (!found.is_empty()).then(|| found.join("; "));
    if now != *problem {
        match &now {
            Some(why) => {
                eprintln!("ERROR eBPF SRv6 tenant filter (degraded, checked every 5 s): {why}")
            }
            None => eprintln!("eBPF SRv6 tenant filter matches the configuration"),
        }
        *problem = now;
    }
}

/// Where a tenant's tunnel packet would be taken apart: every address this namespace delivers
/// locally, and the neighbors' ends of the configured transports (not their other addresses, which
/// this node does not know).
fn tunnel_ends(
    cfg: &AgentConfig,
    local: veer_dataplane::netlink::LocalPrefixes,
) -> veer_ebpf::TunnelEnds {
    let mut ends = veer_ebpf::TunnelEnds {
        v4: local.v4,
        v6: local.v6,
    };
    for adj in &cfg.probe.adjacencies {
        for tx in adj.resolved_transports() {
            ends.v4.push((tx.remote_addr, 32));
            ends.v6.extend(tx.remote_addr6.map(|a| (a, 128)));
        }
    }
    // The ends of MPLS carrier tunnels, which need not be those of the adjacencies.
    ends.v4
        .extend(cfg.mpls_neighbors.values().map(|m| (m.gateway, 32)));
    ends
}

fn check_tunnel_policy(
    cfg: &AgentConfig,
    pin_dir: &str,
    allow_writes: bool,
    programmer: Option<&mut NetnsRouteProgrammer>,
) -> Result<(), String> {
    let ends = match (cfg.tenant_tunnels, programmer) {
        (TenantTunnels::DropAll, _) => None,
        (TenantTunnels::DropLocal, None) => return Ok(()),
        // Routes that change during a dump interrupt it, so it is tried twice. If it fails, the
        // policy stays as it is: the last complete list, or dropping all if there was none yet.
        (TenantTunnels::DropLocal, Some(p)) => Some(tunnel_ends(
            cfg,
            p.dump_local_prefixes()
                .or_else(|_| p.dump_local_prefixes())
                .and_then(|l| {
                    if l.v4.is_empty() && l.v6.is_empty() {
                        return Err("the kernel reports no local address".to_string());
                    }
                    Ok(l)
                })
                .map_err(|e| {
                    format!("tenant_tunnels: the list of local addresses is not updated: {e}")
                })?,
        )),
    };
    let in_sync = veer_ebpf::tunnel_policy_in_sync(pin_dir, ends.as_ref()).map_err(|e| {
        format!("cannot read the tunnel policy, reload te_tc_classifier.bpf.o: {e}")
    })?;
    if !in_sync {
        if !allow_writes {
            return Err(
                "it does not apply tenant_tunnels, which Observe and Simulate mode do not write"
                    .to_string(),
            );
        }
        veer_ebpf::sync_tunnel_policy_within(pin_dir, ends.as_ref(), SID_SYNC_LOCK_WAIT)
            .map_err(|e| format!("tunnel policy: {e}"))?;
    }
    Ok(())
}

fn check_sid_filter(cfg: &AgentConfig, pin_dir: &str, allow_writes: bool) -> Result<(), String> {
    let prefixes = configured_sid_prefixes(cfg)?;
    let in_sync = veer_ebpf::sid_filter_in_sync(pin_dir, &prefixes).map_err(|e| {
        format!("cannot read it, reload te_tc_classifier.bpf.o if its pins are missing: {e}")
    })?;
    if in_sync {
        return Ok(());
    }
    if !allow_writes {
        return Err(
            "it does not hold the configured prefixes, and Observe and Simulate mode do \
                    not write it: seed it with veerctl ebpf sid-sync"
                .to_string(),
        );
    }
    // The wait for the map lock sleeps on the runtime thread. A holder (`veerctl ebpf`, the attach
    // script) needs well under a millisecond, and the attach script's own sync is the likely one
    // right after a reload, so giving up at once would leave the new filter on its defaults until
    // the next tick. 2 ms is a fifth of the shortest probe interval the config accepts.
    let count = veer_ebpf::sync_sid_prefixes_within(pin_dir, &prefixes, SID_SYNC_LOCK_WAIT)
        .map_err(|e| format!("sync failed: {e}"))?;
    eprintln!("eBPF SRv6 tenant filter synchronized ({count} prefix blocks)");
    Ok(())
}

pub(crate) fn run_agent(
    cfg_path: PathBuf,
    rollback_mode: bool,
    cli_mode: Option<ExecutionMode>,
) -> Result<(), String> {
    let mut cfg = AgentConfig::from_file(&cfg_path)?;
    match check_nf_hooks_guardrail(cfg.probe.allow_nonzero_nf_hooks) {
        Ok(()) => {}
        Err(e) if rollback_mode => {
            eprintln!("WARN proceeding with --rollback despite guardrail: {e}");
        }
        Err(e) => return Err(e),
    }
    let mut identity_rt = if rollback_mode {
        IdentityRuntime::disabled(cfg.probe.node_id)
    } else {
        IdentityRuntime::load_from_config(&cfg)?
    };

    // Effective mode is immutable for process lifetime; CLI --mode can only downgrade privilege.
    let effective_mode = ExecutionMode::effective(cli_mode, cfg.execution_mode);
    let allow_writes = effective_mode.allows_dataplane_writes();
    if !allow_writes {
        cfg.block_wg_writes();
        cfg.agent_write_enabled = false;
    }

    // Security gate: synchronize every configured SRv6 locator block before opening control
    // sockets. Until this commits, the TC classifier drops the two default SID blocks only, so
    // custom and Flex-Algo blocks are not protected. A missing map leaves the daemon running in a
    // loud degraded state so a boot-time eBPF ordering issue does not create a crash loop.
    let mut sid_filter_problem: Option<String> = None;
    if !rollback_mode {
        reconcile_sid_filter(&cfg, allow_writes, None, &mut sid_filter_problem);
    }
    let write_blocked_total = Arc::new(AtomicU64::new(0));

    // Pin the isolated network namespace descriptor ONCE at startup (verifying NSFS_MAGIC and
    // non-init/non-self identity) so subsequent sockets and netlink reconnects have zero TOCTOU.
    let ns_handle = veer_common::NetnsHandle::open_checked(&cfg.probe.netns)?;

    // Build list of all interfaces we need indices for (sr0 + all transport ifaces + mpls carrier ifaces).
    let mut nl_ifaces: Vec<String> = vec![cfg.sr_dev.clone()];
    for adj in &cfg.probe.adjacencies {
        for tx in adj.resolved_transports() {
            if !nl_ifaces.contains(&tx.iface) {
                nl_ifaces.push(tx.iface);
            }
        }
    }
    for m in cfg.mpls_neighbors.values() {
        if !nl_ifaces.contains(&m.iface) {
            nl_ifaces.push(m.iface.clone());
        }
    }
    for svc in &cfg.l2_services {
        if !nl_ifaces.contains(&svc.ac_iface) {
            nl_ifaces.push(svc.ac_iface.clone());
        }
    }
    let mut allowed_write_protos = vec![cfg.route_proto];
    for fa in &cfg.flex_algos {
        if !allowed_write_protos.contains(&fa.route_proto) {
            allowed_write_protos.push(fa.route_proto);
        }
    }
    let mut programmer = if rollback_mode || allow_writes {
        let mut p = NetnsRouteProgrammer::open_with_handle(
            ns_handle.clone(),
            cfg.route_proto,
            &cfg.sr_dev,
            &nl_ifaces,
        )?;
        p.set_write_mode(
            WriteMode::apply_scoped(allowed_write_protos.clone(), cfg.manage_locator_routes),
            Arc::clone(&write_blocked_total),
        );
        p
    } else {
        NetnsRouteProgrammer::open_readonly_with_handle(
            ns_handle.clone(),
            cfg.route_proto,
            &nl_ifaces,
            Arc::clone(&write_blocked_total),
        )?
    };

    if rollback_mode {
        let mut wg_err = None;
        if let Some(ref state_path) = cfg.wg_state_path {
            match WgNatRuntime::rollback_saved_endpoints(&ns_handle, state_path) {
                Ok(n) if n > 0 => {
                    println!("rollback complete: restored {n} WireGuard peer endpoints from {state_path}");
                }
                Ok(_) => {}
                Err(e) => wg_err = Some(format!("WireGuard endpoint rollback failed: {e}")),
            }
        }
        let mut protos = vec![cfg.route_proto];
        for fa in &cfg.flex_algos {
            if !protos.contains(&fa.route_proto) {
                protos.push(fa.route_proto);
            }
        }
        // Gate W4 P2-4: Clear te_l2_pw_map BEFORE removing End.DX2 routes so ACs revert to
        // pass-through cleanly; attempt both steps; stay silent only when pin path is absent.
        let l2_pin_dir = cfg.effective_l2_pw_pin_dir();
        let l2_map_path = std::path::Path::new(l2_pin_dir).join("te_l2_pw_map");
        let (l2_removed, l2_err): (Option<usize>, Option<String>) = if l2_map_path.exists() {
            match veer_ebpf::L2PwMap::open_checked(l2_pin_dir, false) {
                Ok(mut m) => match rollback_l2_map_entries(&mut m) {
                    Ok(n) => (Some(n), None),
                    Err(e) => (None, Some(format!("L2 te_l2_pw_map rollback failed: {e}"))),
                },
                Err(e) => (
                    None,
                    Some(format!(
                        "L2 te_l2_pw_map open_checked({l2_pin_dir}) failed: {e}"
                    )),
                ),
            }
        } else {
            (None, None)
        };
        // Nobody keeps the list of tunnel ends after this: go back to dropping every tenant tunnel,
        // whatever the setting is now (it has to be removed before a downgrade).
        let tunnel_err = cfg
            .ebpf_pin_dir
            .as_deref()
            .filter(|dir| std::path::Path::new(dir).join("tunnel_ends_v4").exists())
            .and_then(|dir| {
                let wait = std::time::Duration::from_secs(2);
                veer_ebpf::sync_tunnel_policy_within(dir, None, wait).err()
            })
            .map(|e| format!("tenant tunnel policy not reset to drop-all: {e}"));
        let l2_err = rollback_side_errors(l2_err, tunnel_err);
        let route_res = programmer.rollback_protos(&protos);
        let side_err = rollback_side_errors(wg_err, l2_err);
        if let Some(ref e) = side_err {
            eprintln!("ERROR {e}");
        }
        match (route_res, side_err) {
            (Ok(removed), None) => {
                if let Some(n) = l2_removed {
                    println!(
                        "rollback complete: removed {removed} proto {protos:?} routes/rules/nexthops and {n} te_l2_pw_map entries from netns {}",
                        cfg.probe.netns
                    );
                } else {
                    println!(
                        "rollback complete: removed {removed} proto {protos:?} routes/rules/nexthops from netns {}",
                        cfg.probe.netns
                    );
                }
                return Ok(());
            }
            (Ok(removed), Some(se)) => {
                eprintln!(
                    "WARN partial rollback: removed {removed} proto {protos:?} routes/rules/nexthops, but {se}"
                );
                return Err(se);
            }
            (Err(re), Some(se)) => {
                return Err(format!("route rollback failed ({re}) AND {se}"));
            }
            (Err(re), None) => {
                return Err(re);
            }
        }
    }

    let start_time_unix_s = now_unix_ms() / 1000;
    let psk = cfg.probe.psk_bytes()?;
    let mut boot_epoch = generate_boot_epoch()?;
    // Simulates a restart with the wall clock set back (dead RTC battery, no NTP yet).
    #[cfg(feature = "fault-inject")]
    if let Some(back_s) = std::env::var("VEER_FI_BOOT_EPOCH_BACK_S")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        boot_epoch = boot_epoch.saturating_sub(back_s << 20).max(1);
    }
    let (std_sockets, nl_stats) = open_agent_netns_sockets(
        &ns_handle,
        &cfg.probe.adjacencies,
        cfg.probe.probe_port,
        cfg.probe.probe_dscp,
    )?;
    let async_nl_stats = AsyncNetnsLinkStats::spawn(nl_stats);
    async_nl_stats.trigger();

    // Protect SID blocks from skb->mark hijacking + blackhole guard (Apply mode only).
    let usid_block = veer_dataplane::format_v6_block_32(&cfg.usid_prefix)?.0;
    let full_block = veer_dataplane::format_v6_block_32(&cfg.full_prefix)?.0;
    let mut locator_repair_errors = 0u64;
    if allow_writes {
        programmer.ensure_v6_main_rule(100, usid_block, 32)?;
        programmer.ensure_v6_main_rule(101, full_block, 32)?;
        programmer.ensure_v6_blackhole(usid_block, 32)?;
        programmer.ensure_v6_blackhole(full_block, 32)?;

        // Ensure static neighbor IPv6 locator routes exist (prevents wipe on link flap).
        locator_repair_errors = ensure_neighbor_locators(&mut programmer, &cfg);
    }

    // Pre-derive S-BFD BLAKE3 key ONCE at startup (Mythos M3).
    let sbfd_key = SbfdKey::from_psk(&psk);

    // Optional automatic fwmark -> policy table rules (proto-owned for clean rollback; Apply mode only).
    // S-BFD probe rules occupy dedicated band 500..=798 (higher priority than color rules at 800+).
    let mut sbfd_init_specs: Vec<(
        usize,
        NodeId,
        std::net::Ipv4Addr,
        std::net::Ipv4Addr,
        u32,
        u32,
    )> = Vec::new();
    let mut sbfd_refl_returns: Vec<ReflReturn> = Vec::new();
    let mut desired_v4_rules: BTreeSet<(u32, u32, u32)> = BTreeSet::new();
    if allow_writes && cfg.manage_fwmark_rules {
        let mut seen_color_table = BTreeSet::new();
        let mut seen_sbfd_tables = BTreeSet::new();
        let mut pref = 800u32;
        let mut sbfd_pref = 500u32;
        for (idx, p) in cfg.policies.iter().enumerate() {
            if seen_color_table.insert((p.color.0, p.table_id)) {
                if let Err(e) = programmer.ensure_v4_fwmark_rule(pref, p.color.0 as u32, p.table_id)
                {
                    eprintln!("WARN fwmark rule pref={pref} failed: {e}");
                }
                desired_v4_rules.insert((pref, p.color.0 as u32, p.table_id));
                pref += 1;
            }
            if p.objective == ObjectiveKind::DisjointPair {
                if let (Some(pt), Some(bt), Some(dst_ip), Some(src_ip)) = (
                    p.primary_probe_table,
                    p.backup_probe_table,
                    p.fast_probe_dst,
                    p.fast_probe_src,
                ) {
                    let need_pt = !seen_sbfd_tables.contains(&pt);
                    let need_bt = !seen_sbfd_tables.contains(&bt) && bt != pt;
                    let needed = (u32::from(need_pt)) + (u32::from(need_bt));
                    if sbfd_pref.saturating_add(needed) > 799 {
                        eprintln!(
                            "WARN S-BFD fwmark band 500..=798 exhausted (pref={sbfd_pref}); skipping S-BFD session for policy '{}'",
                            p.name
                        );
                        continue;
                    }
                    if seen_sbfd_tables.insert(pt) {
                        if let Err(e) = programmer.ensure_v4_fwmark_rule(sbfd_pref, pt, pt) {
                            eprintln!(
                                "WARN sbfd fwmark rule pref={sbfd_pref} table={pt} failed: {e}"
                            );
                        }
                        desired_v4_rules.insert((sbfd_pref, pt, pt));
                        sbfd_pref += 1;
                    }
                    if seen_sbfd_tables.insert(bt) {
                        if let Err(e) = programmer.ensure_v4_fwmark_rule(sbfd_pref, bt, bt) {
                            eprintln!(
                                "WARN sbfd fwmark rule pref={sbfd_pref} table={bt} failed: {e}"
                            );
                        }
                        desired_v4_rules.insert((sbfd_pref, bt, bt));
                        sbfd_pref += 1;
                    }
                    sbfd_init_specs.push((idx, p.endpoint, dst_ip, src_ip, pt, bt));
                    if let Ok((net_ip, plen)) = parse_ipv4_cidr(&p.dst_prefix) {
                        sbfd_refl_returns
                            .push(ReflReturn::from_cidr(p.endpoint, net_ip, plen, pt, bt));
                    }
                }
            }
        }
    }

    // Graceful degradation (Mythos M4): keep S-BFD reflector running even in Observe/Simulate so
    // remote Color 30 headends never false-failover. S-BFD TX sessions are Apply-mode only.
    let refl_ip = cfg
        .fast_probe_reflector_ip
        .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
    let sbfd_refl_std = match open_sbfd_reflector_in_netns(
        &ns_handle,
        &cfg.vrf_name,
        refl_ip,
        cfg.fast_probe_port,
        cfg.probe.probe_dscp,
    ) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("WARN S-BFD reflector disabled: {e}");
            None
        }
    };
    let mut sbfd_tx_pairs = Vec::new();
    if allow_writes {
        for spec in &sbfd_init_specs {
            match open_sbfd_tx_pair_in_netns(
                &ns_handle,
                &cfg.vrf_name,
                spec.3,
                spec.4,
                spec.5,
                cfg.probe.probe_dscp,
            ) {
                Ok((sp, sb)) => sbfd_tx_pairs.push((*spec, sp, sb)),
                Err(e) => eprintln!("WARN S-BFD session for policy idx={} disabled: {e}", spec.0),
            }
        }
    }

    // Startup reconciliation: record existing routes/rules/nexthops (DO NOT flush before convergence!).
    let boot_snap = BootDataplaneSnapshot::capture(&mut programmer, &cfg)?;
    let mut desired_keys = BTreeSet::new();
    for p in &cfg.policies {
        let (dst, prefix_len) = parse_ipv4_cidr(&p.dst_prefix)?;
        desired_keys.insert(RouteKey {
            table_id: p.table_id,
            dst,
            prefix_len,
        });
        if p.fast_probe_dst.is_some() {
            if let Some(pt) = p.primary_probe_table {
                desired_keys.insert(RouteKey {
                    table_id: pt,
                    dst,
                    prefix_len,
                });
            }
            if let Some(bt) = p.backup_probe_table {
                desired_keys.insert(RouteKey {
                    table_id: bt,
                    dst,
                    prefix_len,
                });
            }
        }
    }
    let mut desired_v6_main_routes = BTreeSet::new();
    desired_v6_main_routes.insert(RouteKeyV6 {
        table_id: 254,
        dst: usid_block,
        prefix_len: 32,
    });
    desired_v6_main_routes.insert(RouteKeyV6 {
        table_id: 254,
        dst: full_block,
        prefix_len: 32,
    });
    let mut desired_v6_main_rules = BTreeSet::new();
    desired_v6_main_rules.insert((100, 254, usid_block, 32));
    desired_v6_main_rules.insert((101, 254, full_block, 32));
    let mut startup_desired = StartupDesiredSpec {
        route_proto: cfg.route_proto,
        manage_fwmark_rules: cfg.manage_fwmark_rules,
        v4_routes: desired_keys,
        v6_main_routes: desired_v6_main_routes,
        v4_rules: desired_v4_rules,
        v6_main_rules: desired_v6_main_rules,
        v6_flex_rules: build_flex_desired_rules(&cfg),
        nexthops: BTreeSet::new(),
        v6_local_sids: BTreeSet::new(),
    };
    populate_multi_transport_desired_spec(&cfg, &mut startup_desired);
    register_dx2_in_startup_spec(&cfg, &mut startup_desired);
    let mut l2_rt = L2Runtime::new(&cfg, effective_mode, identity_rt.stage0_end_dx2_verified);
    let l2_static_meta = build_l2_static_meta(&cfg);
    let l2_pin_dir_arc: Arc<str> = Arc::from(cfg.effective_l2_pw_pin_dir());
    let mut l2_pw_map: Option<veer_ebpf::L2PwMap> = None;
    let mut l2_pw_map_id: (u64, u64) = (0, 0);
    let mut l2_mc_enabled: bool = false;
    let mut flex_ok_algos: BTreeSet<u8> = BTreeSet::new();
    let mut last_flex_min_mtu_by_algo: BTreeMap<u8, u16> = BTreeMap::new();
    let init_min_adj_mtu = cfg
        .probe
        .adjacencies
        .iter()
        .map(|a| a.configured_mtu)
        .min()
        .unwrap_or(1420);
    for fa in &cfg.flex_algos {
        last_flex_min_mtu_by_algo.insert(fa.algo, fa.min_link_mtu.unwrap_or(init_min_adj_mtu));
    }
    let startup_mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
    if l2_rt.is_authorized() {
        let dx2_out = sync_local_dx2_routes(&mut programmer, &cfg, false);
        let ready = l2_rt.record_dx2_sync_outcome(&dx2_out);
        identity_rt.set_local_end_dx2_ready(ready);
        if ready {
            eprintln!(
                "L2 E-Line: verified {} local End.DX2 route(s) (installed={}, missing_acs={})",
                dx2_out.verified_routes,
                dx2_out.installed_routes,
                dx2_out.missing_acs.len()
            );
        } else {
            eprintln!(
                "WARN L2 E-Line initial End.DX2 verify incomplete (CAP16_END_DX2 withheld): verified={} failed={} missing_acs={:?}",
                dx2_out.verified_routes, dx2_out.failed_routes, dx2_out.missing_acs
            );
        }
        // Gate W4 P1-1 + P1-2: Seed committed state from existing pinned map for hitless restart
        // hold and prune stale keys belonging to removed/reconfigured services.
        refresh_l2_pw_map_handle(
            cfg.effective_l2_pw_pin_dir(),
            &mut l2_pw_map,
            &mut l2_pw_map_id,
        );
        if let Some(ref mut m) = l2_pw_map {
            let seeded = l2_rt.seed_from_pinned_map(
                &cfg,
                |name| programmer.ifindex(name).ok(),
                m,
                startup_mono_s,
            );
            if seeded > 0 {
                eprintln!(
                    "L2 E-Line: hitless restart seeded {seeded} existing PW carrier(s) from pinned map"
                );
            }
        }
    } else if l2_empty_prune_authorized(&cfg, effective_mode, identity_rt.stage0_end_dx2_verified) {
        // Gate W4 P1-2: When all [[l2_services]] were removed while l2_write_enabled=true in Apply
        // mode, purge leftover entries from the pinned map so removed ACs stop encapsulating.
        let pdir = cfg.effective_l2_pw_pin_dir();
        if std::path::Path::new(pdir).join("te_l2_pw_map").exists() {
            if let Ok(mut m) = veer_ebpf::L2PwMap::open_checked(pdir, false) {
                if let Ok(removed) = rollback_l2_map_entries(&mut m) {
                    if removed > 0 {
                        eprintln!(
                            "L2 E-Line: pruned {removed} stale te_l2_pw_map entry(ies) after service removal"
                        );
                    }
                }
            }
        }
    }
    eprintln!(
        "veerd startup reconciliation: {} existing proto {} v4 routes, {} configured route keys",
        boot_snap.v4_routes.len(),
        cfg.route_proto,
        startup_desired.v4_routes.len()
    );

    // Explicit MPLS neighbor/label context (Mythos M5).
    let mut mpls_neighbors = BTreeMap::new();
    for (k, v) in &cfg.mpls_neighbors {
        if let Ok(id) = k.parse::<u16>() {
            if let Ok(nid) = NodeId::new(id) {
                mpls_neighbors.insert(nid, (v.iface.clone(), v.gateway, v.mtu));
            }
        }
    }
    let mut mpls_adj_labels = BTreeMap::new();
    for (k, &v) in &cfg.mpls_adj_labels {
        if let Some((a, b)) = k.split_once("->") {
            if let (Ok(u), Ok(w)) = (a.parse::<u16>(), b.parse::<u16>()) {
                if let (Ok(nu), Ok(nw)) = (NodeId::new(u), NodeId::new(w)) {
                    mpls_adj_labels.insert(EdgeKey::new(nu, nw), v);
                }
            }
        }
    }
    let mut mpls_node_labels = BTreeMap::new();
    for (k, &v) in &cfg.mpls_node_labels {
        if let Ok(id) = k.parse::<u16>() {
            if let Ok(nid) = NodeId::new(id) {
                mpls_node_labels.insert(nid, v);
            }
        }
    }
    let mut backend_ctx = BackendContext {
        route_proto: cfg.route_proto,
        sr_dev: cfg.sr_dev.clone(),
        usid_prefix: cfg.usid_prefix.clone(),
        full_prefix: cfg.full_prefix.clone(),
        service_func: cfg.service_func,
        mpls_neighbors,
        mpls_adj_labels,
        mpls_node_labels,
        max_usid_containers: 1,
    };
    if cfg.pic_nexthops && allow_writes {
        if let Ok(probe_sid) = veer_dataplane::encode_usid_carrier(
            &cfg.usid_prefix,
            &[cfg.probe.node_id],
            cfg.service_func,
        ) {
            let pic_ok =
                programmer.probe_pic_seg6_nexthop_support(&cfg.sr_dev, cfg.route_proto, probe_sid);
            eprintln!("PIC_NEXTHOPS_PROBE supported={pic_ok}");
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .max_blocking_threads(2)
        .build()
        .map_err(|e| format!("tokio init failed: {e}"))?;

    rt.block_on(async move {
        // Gate W1 P2-6: install SIGHUP handler immediately on runtime entry so early reloads never kill veerd.
        let mut sighup = SighupWatcher::new();
        let mut adj_sockets: BTreeMap<(NodeId, TransportId), Arc<UdpSocket>> = BTreeMap::new();
        for (key, std_s) in std_sockets {
            adj_sockets.insert(key, Arc::new(UdpSocket::from_std(std_s).map_err(|e| e.to_string())?));
        }
        let http_listener = TcpListener::bind(&cfg.probe.metrics_bind)
            .await
            .map_err(|e| format!("failed to bind API {}: {e}", cfg.probe.metrics_bind))?;

        let mut initial_tune_snaps = BTreeMap::new();
        for p in &cfg.policies {
            initial_tune_snaps.insert(
                p.name.clone(),
                PolicyTuneSnapshot {
                    hysteresis_abs_ms: cfg.hysteresis_abs_ms,
                    hysteresis_rtt_pct: cfg.hysteresis_rtt_pct,
                    confirm_ticks: cfg.confirm_ticks,
                    min_hold_s: cfg.min_hold_s,
                    max_hold_s: cfg.max_hold_s,
                    max_loss_ratio: p.max_loss_ratio,
                },
            );
        }
        let policy_guard = Arc::new(PolicyGuard::new(
            cfg.agent_write_enabled,
            cfg.api_write_token.clone(),
            cfg.write_min_interval_s,
            initial_tune_snaps,
        ));
        let (tune_tx, mut tune_rx) = tokio::sync::mpsc::channel::<TuneCommand>(16);

        let api_cache = Arc::new(RwLock::new(LazyApiCache::default()));
        let http_cache = Arc::clone(&api_cache);
        let http_guard = Arc::clone(&policy_guard);
        tokio::spawn(async move {
            let _ = serve_agent_http(http_listener, http_cache, http_guard, tune_tx).await;
        });

        let shipper = spawn_event_shipper(cfg.victorialogs_url.clone(), cfg.event_log_path.clone());

        let rx_drops = Arc::new(AtomicU64::new(0));
        let total_transports = adj_sockets.len();
        let probe_rx_cap = total_transports.saturating_mul(16).clamp(512, 4096);
        let flood_rx_cap = cfg
            .probe
            .adjacencies
            .len()
            .saturating_add(1)
            .saturating_mul(128)
            .clamp(1024, 8192);
        let (probe_rx_tx, mut probe_rx_ch) =
            tokio::sync::mpsc::channel::<(NodeId, TransportId, Vec<u8>, i64)>(probe_rx_cap);
        let (flood_rx_tx, mut flood_rx_ch) =
            tokio::sync::mpsc::channel::<(NodeId, TransportId, Vec<u8>, i64)>(flood_rx_cap);
        for adj in &cfg.probe.adjacencies {
            for tx_cfg in adj.resolved_transports() {
                let sock = Arc::clone(&adj_sockets[&(adj.peer_id, tx_cfg.id)]);
                let p_tx = probe_rx_tx.clone();
                let f_tx = flood_rx_tx.clone();
                let drops = Arc::clone(&rx_drops);
                let peer_id = adj.peer_id;
                let tx_id = tx_cfg.id;
                let expected_ip = tx_cfg.remote_addr;
                let rx_buf_len = (tx_cfg.configured_mtu as usize).saturating_add(64).max(1500);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; rx_buf_len];
                    loop {
                        match recv_udp_with_kernel_ts(&sock, &mut buf).await {
                            Ok((n, src, rx_ns)) => {
                                if src.ip() != expected_ip { continue; }
                                // Keepalive probes & MTU probes use a dedicated priority channel so
                                // dense-mesh LSA/flood bursts can never starve probes or trigger
                                // false silent-down cascades.
                                let is_probe = match buf.get(..n) {
                                    Some([veer_common::PROTOCOL_VERSION_V3, _, mt, ..]) => {
                                        matches!(*mt, 1 | 3)
                                    }
                                    Some([b, ..]) => matches!(b & 0x0F, 1 | 3),
                                    _ => false,
                                };
                                let dst = if is_probe { &p_tx } else { &f_tx };
                                if dst.try_send((peer_id, tx_id, buf[..n].to_vec(), rx_ns)).is_err() {
                                    drops.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                });
            }
        }
        drop(probe_rx_tx);
        drop(flood_rx_tx);

        let mut node_names = BTreeMap::new();
        node_names.insert(cfg.probe.node_id, cfg.probe.node_name.clone());
        let mut adj_map = BTreeMap::new();
        let mut mtu_states: BTreeMap<(NodeId, TransportId), MtuState> = BTreeMap::new();
        let mut adaptive_ladders: BTreeMap<(NodeId, TransportId), AdaptiveProbeLadder> = BTreeMap::new();
        // The boot epoch the ladders last sent under.
        let mut ladder_epoch = boot_epoch;
        // Links that carry data stay at the base probe cadence.
        let mut carry = CarryMap::new(carry_ifaces(&cfg.probe.adjacencies));
        let mut counters = Counters::default();
        let mut ctrl_counters = ControlPlaneCounters::default();
        let mut orig_counters = OriginationCounters::default();
        let mut relay_counters = RelayCounters::default();
        let relay_policy = RelayPolicy {
            mode: cfg.relay_mode,
            rho: cfg.relay_rho,
        };
        let mut relay_view = RelayView::default();
        let effective_lsa_refresh_ms = cfg
            .lsa_full_refresh_s
            .min((cfg.probe.lsa_ttl_s / 2).max(1))
            .saturating_mul(1000);
        let mut lsa_limiter = veer_common::OriginationLimiter::new(
            cfg.effective_lsa_min_interval_ms(),
            effective_lsa_refresh_ms,
        );
        let mut edge_tx_limiter = veer_common::OriginationLimiter::new(
            cfg.effective_lsa_min_interval_ms(),
            effective_lsa_refresh_ms,
        );
        for adj in &cfg.probe.adjacencies {
            node_names.insert(adj.peer_id, adj.peer_name.clone());
            adj_map.insert(adj.peer_id, adj.clone());
            for tx_cfg in adj.resolved_transports() {
                mtu_states.insert((adj.peer_id, tx_cfg.id), MtuState::new(tx_cfg.configured_mtu));
                adaptive_ladders.insert(
                    (adj.peer_id, tx_cfg.id),
                    AdaptiveProbeLadder::new(cfg.probe.probe_interval_ms),
                );
                counters.adj_configured_mtu.insert((adj.peer_id, tx_cfg.iface.clone()), tx_cfg.configured_mtu);
                counters.adj_effective_mtu.insert((adj.peer_id, tx_cfg.iface.clone()), 1280);
                counters.adj_mtu_verified.insert((adj.peer_id, tx_cfg.iface), false);
            }
        }

        let mut policies: Vec<PolicyRuntime> = cfg
            .policies
            .iter()
            .map(|r| {
                let (dst, prefix_len) = parse_ipv4_cidr(&r.dst_prefix).unwrap();
                let key = RouteKey { table_id: r.table_id, dst, prefix_len };
                PolicyRuntime {
                    rule: r.clone(),
                    route_key: key,
                    sm: AntiFlapState::new(AntiFlapConfig {
                        abs_hysteresis_ms: cfg.hysteresis_abs_ms,
                        rtt_pct_hysteresis: cfg.hysteresis_rtt_pct,
                        confirm_ticks: cfg.confirm_ticks,
                        min_hold_s: cfg.min_hold_s,
                        max_hold_s: cfg.max_hold_s,
                        decay_s: cfg.decay_s,
                        severe_hold_override: cfg.severe_hold_override,
                        use_residual_bw: r.use_residual_bw,
                    }),
                    backup: None,
                    primary_slot_path: None,
                    pri_path_gen: 0,
                    bk_path_gen: 0,
                    pri_probe_dirty: false,
                    bk_probe_dirty: false,
                    using_backup: false,
                    last_desired: None,
                    last_summary: String::new(),
                    last_route_mtu: 0,
                    last_inner_mtu: 0,
                    runtime_switches: 0,
                    frozen: false,
                    degraded: false,
                    in_sync: false,
                    route_rewrite_due: false,
                    mtu_infeasible: false,
                    route_mtu_below_v6_min: false,
                    sbfd: None,
                }
            })
            .collect();

        let mut incoming: BTreeMap<(NodeId, TransportId), IncomingEdgeStats> = BTreeMap::new();
        let mut tx_seq: BTreeMap<(NodeId, TransportId), u64> = BTreeMap::new();
        let mut down_tx_ifaces: BTreeSet<(NodeId, TransportId)> = BTreeSet::new();
        let mut tx_tracker = TransportMeasurementTracker::default();
        let mut active_outbound: BTreeMap<NodeId, TransportId> = cfg
            .probe
            .adjacencies
            .iter()
            .map(|a| (a.peer_id, TransportId::PRIMARY))
            .collect();
        let sel_cfg = TransportSelectorConfig::from_agent_config(&cfg);
        let mut live_tx_selectors: BTreeMap<NodeId, PeerTransportSelector> = BTreeMap::new();
        let mut live_tx_in_sync: BTreeMap<NodeId, bool> = BTreeMap::new();
        for adj in &cfg.probe.adjacencies {
            if adj.has_extra_transports() && adj.transport_mode != TransportMode::PrimaryOnly {
                let preserved_tx = preserved_transport_for_nexthop(
                    adj,
                    boot_snap
                        .main_nexthop_details
                        .get(&peer_nexthop_id(cfg.route_proto, adj.peer_id)),
                    |name| programmer.ifindex(name).ok(),
                );
                let initial_tx = preserved_tx.unwrap_or(TransportId::PRIMARY);
                let mut selector = PeerTransportSelector::new(sel_cfg.clone());
                selector.committed = initial_tx;
                live_tx_selectors.insert(adj.peer_id, selector);
                active_outbound.insert(adj.peer_id, initial_tx);
                if allow_writes {
                    let ok = if preserved_tx.is_some() {
                        true
                    } else {
                        adj.transport_by_id(TransportId::PRIMARY)
                            .and_then(|tx| {
                                apply_peer_transport_2pc(&mut programmer, &cfg, adj, &tx).ok()
                            })
                            .is_some()
                    };
                    live_tx_in_sync.insert(adj.peer_id, ok);
                } else {
                    live_tx_in_sync.insert(adj.peer_id, false);
                }
            }
        }
        let mut rate_trackers: BTreeMap<String, IfaceRateTracker> = BTreeMap::new();
        let mut tx_rate_trackers: BTreeMap<String, IfaceRateTracker> = BTreeMap::new();
        let mut prev_ebpf_oif_bytes: BTreeMap<String, (u64, i64)> = BTreeMap::new();
        let mut ebpf_oif_tx_mbps: BTreeMap<String, f64> = BTreeMap::new();
        let mut last_local_out_util: BTreeMap<NodeId, f64> = BTreeMap::new();
        let mut last_self_load_compensated_edges: u64 = 0;
        let mut prev_remote_raw: BTreeMap<EdgeKey, i64> = BTreeMap::new();
        if let Some(w) = veer_common::scale::max_nodes_over_lsa_cap_warning(cfg.probe.max_nodes) {
            eprintln!("WARN {w}");
        }
        let flood_caps = veer_common::scale::FloodCapacities::derive(cfg.probe.max_nodes);
        let mut lsa_db = LsaDb::with_limits(
            cfg.probe.lsa_ttl_s,
            flood_caps.lsa_origins,
            cfg.probe.flood_evict_after_s,
        );
        let mut edge_tx_db = EdgeTransportDb::with_caps(
            cfg.probe.lsa_ttl_s,
            &flood_caps,
            cfg.probe.flood_evict_after_s,
        );
        let mut last_cap_reject_logged_s = [0u64; FloodDbKind::COUNT];
        let mut last_cap_reject_counts = [0u64; FloodDbKind::COUNT];
        let mut flex_rt = FlexAlgoRuntime::new(&cfg);
        let mut last_flex_snaps: Vec<FlexAlgoStatusSnapshot> = Vec::new();
        let mut flex_inputs: Option<FlexTickInputs> = None;
        let mut wg_nat = WgNatRuntime::new(&cfg);
        let mut wg_nudge_peers: Vec<NodeId> = Vec::new();
        let mut shadow_planner = ShadowPlanner::new(&cfg);
        let mut pqk_rt = PqkRuntime::new(&cfg, boot_epoch, allow_writes);
        let mut wg_client: Option<veer_dataplane::WgNetlinkClient> =
            if cfg.nat_role != NatRole::Disabled || cfg.wg_pq_psk_enabled {
                match veer_dataplane::WgNetlinkClient::open_with_handle(&ns_handle) {
                    Ok(mut c) => {
                        c.set_write_scopes(cfg.wg_endpoint_writes(), cfg.wg_psk_writes());
                        if !allow_writes {
                            c.set_write_mode(WriteMode::Blocked, Arc::clone(&write_blocked_total));
                        }
                        Some(c)
                    }
                    Err(e) => {
                        eprintln!("WARN WireGuard genl unavailable (NAT/PQK disabled): {e}");
                        None
                    }
                }
            } else {
                None
            };
        let (pqk_sock_v4, pqk_sock_v6): (Option<UdpSocket>, Option<UdpSocket>) =
            if pqk_rt.is_enabled() && wg_client.is_some() {
                let need_v6 = cfg
                    .probe
                    .adjacencies
                    .iter()
                    .any(|a| a.remote_addr6.is_some());
                match open_pqk_sockets_in_netns(
                    &ns_handle,
                    cfg.wg_pq_port,
                    cfg.probe.probe_dscp,
                    true,
                    need_v6,
                ) {
                    Ok((s4, s6)) => {
                        let u4 = s4.and_then(|s| UdpSocket::from_std(s).ok());
                        let u6 = s6.and_then(|s| UdpSocket::from_std(s).ok());
                        if u4.is_none() && u6.is_none() {
                            eprintln!("WARN veer-pqk/1 Tokio UDP wrap failed (PQK disabled)");
                            pqk_rt.disable();
                        }
                        (u4, u6)
                    }
                    Err(e) => {
                        eprintln!("WARN veer-pqk/1 UDP socket bind failed (PQK disabled): {e}");
                        pqk_rt.disable();
                        (None, None)
                    }
                }
            } else {
                if pqk_rt.is_enabled() {
                    pqk_rt.disable();
                }
                (None, None)
            };
        let mut pqk_buf_v4 = [0u8; 1500];
        let mut pqk_buf_v6 = [0u8; 1500];
        let allow_full_wg_ip = cfg
            .probe
            .metrics_bind
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|sa| sa.ip().is_loopback());
        // Advertise MsgType 5..=9 relay/multi-transport capabilities in LSA header buf[7],
        // plus LSA_CAP_V3_READY (bit 3) when local identity & registry are ready for E3 upgrade.
        let base_lsa_caps: u8 = LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT | LSA_CAP_MULTI_TRANSPORT;
        let lsa_caps: u8 = identity_rt.effective_lsa_caps(base_lsa_caps);
        let mut lsa_seq: u64 = 0;
        let mut mtu_seq: u32 = 0;
        let mut startup_ticks: u64 = 0;
        let mut last_lsa_sec: u64 = 0;
        let mut last_sent_entries: Vec<EdgeLsaEntry> = Vec::new();
        let mut reconciled_orphans = false;
        let mut events: VecDeque<TeEvent> = VecDeque::with_capacity(64);
        let mut events_gen: u64 = 0;
        let mut cached_events_arc: (u64, Arc<[TeEvent]>) = (0, Arc::from([]));
        let coords_arc = Arc::new(cfg.node_coords.clone());
        let mut verify_errors: u64 = 0;
        let mut apply_errors: u64 = 0;
        let mut lsa_encode_errors: u64 = 0;
        let sbfd_stall_skips = Arc::new(AtomicU64::new(0));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let mut compute_offload_drops: u64 = 0;
        let mut topology_gen: u64 = 0;
        let mut stats_tick_gen: u64 = 0;
        let mut pending_reset_nodes: Vec<NodeId> = Vec::new();
        let mut last_iface_rx_mbps: BTreeMap<String, f64> = BTreeMap::new();
        let mut last_delay_lsa_ns: u64 = 0;
        let mut last_fast_compute_ns: u64 = 0;
        let mut compute_retry = ComputeRetry::default();
        let mut prev_down_peers: BTreeSet<NodeId> = BTreeSet::new();
        let mut silent_down_peers: BTreeSet<NodeId> = BTreeSet::new();
        let mut silent_since_ns: BTreeMap<NodeId, i64> = BTreeMap::new();
        let mut plr_notified_silent: BTreeSet<NodeId> = BTreeSet::new();
        // Subset of `silent_down_peers` that this node originates as LINK_DOWN.
        let mut advertised_silent: BTreeSet<NodeId> = BTreeSet::new();
        let mut silent_recheck_ns: Option<i64> = None;
        let mut data_liveness = crate::data_liveness::DataLiveness::default();
        let mut probe_stall_grace_until_ns: i64 = 0;
        let mut nf_frozen = false;

        // P0-6: Pre-derive local & neighbor BLAKE3 keys once at startup.
        let mut key_cache = NodeKeyCache::new();
        let my_auth_key = key_cache.get_or_derive(&psk, cfg.probe.node_id);
        for adj in &cfg.probe.adjacencies {
            let _ = key_cache.get_or_derive(&psk, adj.peer_id);
        }

        // P0-7 + H18: Cached eBPF map reader + deterministic `oif_slot_by_ifindex` writer (Apply mode).
        let mut ebpf_reader: Option<veer_ebpf::EbpfReader> = cfg
            .ebpf_pin_dir
            .as_ref()
            .map(|dir| veer_ebpf::EbpfReader::new(dir.clone(), cfg.end_bpf_pin_path.clone()));
        let mut ebpf_oif_slots_assigned: u64 = 0;
        let sync_oif_slots = |programmer: &mut NetnsRouteProgrammer,
                              cfg: &AgentConfig,
                              allow_writes: bool,
                              assigned_out: &mut u64| {
            if !allow_writes {
                return;
            }
            let Some(ref pin_dir) = cfg.ebpf_pin_dir else {
                return;
            };
            // Gate W3 P1-3: Refresh kernel ifindex map via RTM_GETLINK before reading ifindices so
            // re-created interfaces (new ifindex) update `oif_slot_by_ifindex` immediately.
            if let Err(e) = programmer.refresh_if_indices() {
                eprintln!("WARN eBPF oif_slot_by_ifindex refresh_if_indices failed: {e}");
                return;
            }
            let mut live_tx: Vec<(String, u32)> = Vec::new();
            for adj in &cfg.probe.adjacencies {
                for tx in adj.resolved_transports() {
                    if let Ok(idx) = programmer.ifindex(&tx.iface) {
                        live_tx.push((tx.iface, idx));
                    }
                }
            }
            match veer_ebpf::OifSlotWriter::sync_slots(pin_dir, &live_tx) {
                Ok(Some(n)) => *assigned_out = n as u64,
                Ok(None) => {} // Legacy 160-entry pinned layout (no oif_slot_by_ifindex map)
                Err(e) => eprintln!("WARN eBPF oif_slot_by_ifindex sync failed: {e}"),
            }
        };
        sync_oif_slots(&mut programmer, &cfg, allow_writes, &mut ebpf_oif_slots_assigned);
        let mut cached_ebpf_snap: Option<EbpfMetricsSnapshot> = None;

        // P0-8: Per-phase timings & sliding 60 s max stall tracking.
        let mut timings_us = SecTickTimingsUs::default();
        let mut tick_max_window: VecDeque<(u64, u64)> = VecDeque::with_capacity(64);
        let mut stall_max_window: VecDeque<(u64, u64)> = VecDeque::with_capacity(64);
        let mut last_probe_tick_ns: u64 = mono_raw_ns().max(0) as u64;
        let pri_timeout_ns = cfg.fast_probe_timeout_ms.saturating_mul(1_000_000);
        let bk_timeout_ns = sbfd_bk_timeout_ns(&cfg);
        let restart_hold_end_ns = sbfd_restart_hold_end_ns(startup_mono_s);
        // Disables the restart hold, as the red half of test case S15.
        #[cfg(feature = "fault-inject")]
        let fi_no_restart_hold = std::env::var("VEER_FI_SBFD_NO_RESTART_HOLD").ok().as_deref() == Some("1");
        #[cfg(not(feature = "fault-inject"))]
        let fi_no_restart_hold = false;
        let probe_silent_thr_ns = compute_probe_silent_thr_ns(cfg.probe.probe_interval_ms);
        let lsa_ttl_cfg = cfg.lsa_flood_ttl.clamp(1, 16);

        // P2-5: Optional off-thread compute worker (`veer-compute`) keeping gauge/CSPF off the reactor.
        let mut inline_warm = GaugeWarmState::default();
        let mut compute_tx_opt: Option<std::sync::mpsc::SyncSender<ComputeReq>> = None;
        let mut compute_rx_opt: Option<tokio::sync::mpsc::Receiver<ComputeResp>> = None;
        if cfg.offload_compute_thread {
            let (creq_tx, creq_rx) = std::sync::mpsc::sync_channel::<ComputeReq>(1);
            let (cresp_tx, cresp_rx) = tokio::sync::mpsc::channel::<ComputeResp>(1);
            match std::thread::Builder::new()
                .name("veer-compute".to_string())
                .spawn(move || {
                    let mut warm = GaugeWarmState::default();
                    while let Ok(req) = creq_rx.recv() {
                        let resp = run_compute_job(req, &mut warm);
                        if cresp_tx.blocking_send(resp).is_err() {
                            break;
                        }
                    }
                }) {
                Ok(_) => {
                    compute_tx_opt = Some(creq_tx);
                    compute_rx_opt = Some(cresp_rx);
                }
                Err(e) => {
                    eprintln!("WARN veer-compute thread spawn failed (using inline compute): {e}");
                }
            }
        }

        // P0-2: Non-blocking `RTMGRP_LINK` AsyncFd for sub-5ms local interface down/up events.
        #[cfg(target_os = "linux")]
        let link_ev_async: Option<tokio::io::unix::AsyncFd<std::os::unix::io::OwnedFd>> = {
            use std::os::unix::io::FromRawFd;
            match veer_dataplane::netlink::open_link_events_with_handle(&ns_handle) {
                Ok(raw_fd) => {
                    let owned = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(raw_fd) };
                    match unsafe {
                        tokio::io::unix::AsyncFd::register_with_interest(
                            owned,
                            tokio::io::Interest::READABLE,
                        )
                    } {
                        Ok(afd) => Some(afd),
                        Err(e) => {
                            eprintln!("WARN RTMGRP_LINK disabled (AsyncFd register failed): {e}");
                            None
                        }
                    }
                }
                Err(e) => {
                    eprintln!("WARN RTMGRP_LINK disabled: {e}");
                    None
                }
            }
        };

        let mut probe_tick = tokio::time::interval(Duration::from_millis(cfg.probe.probe_interval_ms));
        probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let sbfd_refl_multi_replies = Arc::new(AtomicU64::new(0));
        let sbfd_refl_batches = Arc::new(AtomicU64::new(0));
        if let Some(refl_std) = sbfd_refl_std {
            let _ = refl_std.set_nonblocking(false);
            let _ = refl_std.set_read_timeout(Some(Duration::from_millis(250)));
            let key_r = sbfd_key;
            let my_id = cfg.probe.node_id;
            let stop_r = Arc::clone(&shutdown_flag);
            let multi_cnt = Arc::clone(&sbfd_refl_multi_replies);
            let batches_cnt = Arc::clone(&sbfd_refl_batches);
            let refl_returns = sbfd_refl_returns;
            let refl_iv_ms = cfg.fast_probe_interval_ms;
            let _ = std::thread::Builder::new()
                .name("veer-sbfd-refl".to_string())
                .stack_size(64 * 1024)
                .spawn(move || {
                    let mut limiter = ReflMultiLimiter::new(refl_returns.len(), refl_iv_ms);
                    // Gate W1 P2-1: latch SO_MARK off for 60 s on marked-copy EPERM, log on transition only.
                    let mut marks_latched_until_ns: u64 = 0;
                    let mut marks_warned = false;
                    #[cfg(feature = "fault-inject")]
                    let fi_legacy_only = std::env::var("VEER_FI_SBFD_LEGACY_REPLY")
                        .ok()
                        .as_deref()
                        == Some("1")
                        || std::env::var("VEER_FI_SBFD_LEGACY_MODE")
                            .ok()
                            .as_deref()
                            == Some("1");
                    #[cfg(not(feature = "fault-inject"))]
                    let fi_legacy_only = false;

                    #[cfg(target_os = "linux")]
                    {
                        // H16: Heap-allocated `recvmmsg(MSG_WAITFORONE)` / `sendmmsg` batcher (32 probes).
                        let mut batcher = SbfdReflectorBatcher::new();
                        while !stop_r.load(Ordering::Relaxed) {
                            match batcher.recv_batch(&refl_std) {
                                Ok(0) => {}
                                Ok(n_rx) => {
                                    batches_cnt.fetch_add(1, Ordering::Relaxed);
                                    batcher.clear_tx();
                                    let now_r = mono_raw_ns().max(0) as u64;
                                    if marks_warned && now_r >= marks_latched_until_ns {
                                        marks_warned = false;
                                    }
                                    for i in 0..n_rx {
                                        let (payload, src, local_ip) = batcher.rx_item(i);
                                        if let Some(pkt) = decode_sbfd(payload, &key_r) {
                                            if !pkt.is_reply && pkt.dst == my_id {
                                                // Invariant SB1: index 0 is ALWAYS the legacy unmarked reply.
                                                let legacy_wire = encode_sbfd(
                                                    &SbfdPacket {
                                                        is_reply: true,
                                                        multi_ok: false,
                                                        path_slot: pkt.path_slot,
                                                        return_leg: SBFD_LEG_LEGACY,
                                                        src: my_id,
                                                        dst: pkt.src,
                                                        seq: pkt.seq,
                                                        tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                                                    },
                                                    &key_r,
                                                );
                                                let mut copies = [([0u8; 48], None); 3];
                                                copies[0] = (legacy_wire, None);
                                                let mut count = 1usize;
                                                if pkt.path_slot == 1
                                                    && pkt.multi_ok
                                                    && now_r >= marks_latched_until_ns
                                                    && !fi_legacy_only
                                                {
                                                    if let Some((eidx, rr)) = match_refl_return(
                                                        &refl_returns,
                                                        pkt.src,
                                                        *src.ip(),
                                                    ) {
                                                        if limiter.allow(eidx, now_r) {
                                                            let pri_wire = encode_sbfd(
                                                                &SbfdPacket {
                                                                    is_reply: true,
                                                                    multi_ok: false,
                                                                    path_slot: pkt.path_slot,
                                                                    return_leg: SBFD_LEG_PRIMARY,
                                                                    src: my_id,
                                                                    dst: pkt.src,
                                                                    seq: pkt.seq,
                                                                    tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                                                                },
                                                                &key_r,
                                                            );
                                                            let bk_wire = encode_sbfd(
                                                                &SbfdPacket {
                                                                    is_reply: true,
                                                                    multi_ok: false,
                                                                    path_slot: pkt.path_slot,
                                                                    return_leg: SBFD_LEG_BACKUP,
                                                                    src: my_id,
                                                                    dst: pkt.src,
                                                                    seq: pkt.seq,
                                                                    tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                                                                },
                                                                &key_r,
                                                            );
                                                            copies[1] = (pri_wire, Some(rr.pri_mark));
                                                            copies[2] = (bk_wire, Some(rr.bk_mark));
                                                            count = 3;
                                                        }
                                                    }
                                                }
                                                batcher.push_tx_replies(
                                                    i as u16,
                                                    src,
                                                    local_ip,
                                                    &copies[..count],
                                                );
                                            }
                                        }
                                    }
                                    let (_sent, multi_sent, saw_eperm) = batcher.flush_tx(&refl_std);
                                    if saw_eperm {
                                        marks_latched_until_ns =
                                            now_r.saturating_add(60_000_000_000);
                                        if !marks_warned {
                                            marks_warned = true;
                                            eprintln!("WARN S-BFD reflector SO_MARK EPERM; latching legacy-only replies for 60 s");
                                        }
                                    }
                                    if multi_sent > 0 {
                                        multi_cnt.fetch_add(multi_sent as u64, Ordering::Relaxed);
                                    }
                                }
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut
                                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                                Err(_) => std::thread::sleep(Duration::from_millis(10)),
                            }
                        }
                    }

                    #[cfg(not(target_os = "linux"))]
                    {
                        let mut buf = [0u8; 128];
                        while !stop_r.load(Ordering::Relaxed) {
                            match recv_sbfd_with_pktinfo(&refl_std, &mut buf) {
                                Ok((n, src, local_ip)) => {
                                    batches_cnt.fetch_add(1, Ordering::Relaxed);
                                    if let Some(pkt) = decode_sbfd(&buf[..n], &key_r) {
                                        if !pkt.is_reply && pkt.dst == my_id {
                                            let legacy_wire = encode_sbfd(
                                                &SbfdPacket {
                                                    is_reply: true,
                                                    multi_ok: false,
                                                    path_slot: pkt.path_slot,
                                                    return_leg: SBFD_LEG_LEGACY,
                                                    src: my_id,
                                                    dst: pkt.src,
                                                    seq: pkt.seq,
                                                    tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                                                },
                                                &key_r,
                                            );
                                            let mut copies = [([0u8; 48], None); 3];
                                            copies[0] = (legacy_wire, None);
                                            let mut count = 1usize;
                                            let now_r = mono_raw_ns().max(0) as u64;
                                            if marks_warned && now_r >= marks_latched_until_ns {
                                                marks_warned = false;
                                            }
                                            if pkt.path_slot == 1
                                                && pkt.multi_ok
                                                && now_r >= marks_latched_until_ns
                                                && !fi_legacy_only
                                            {
                                                if let Some((eidx, rr)) =
                                                    match_refl_return(&refl_returns, pkt.src, *src.ip())
                                                {
                                                    if limiter.allow(eidx, now_r) {
                                                        let pri_wire = encode_sbfd(
                                                            &SbfdPacket {
                                                                is_reply: true,
                                                                multi_ok: false,
                                                                path_slot: pkt.path_slot,
                                                                return_leg: SBFD_LEG_PRIMARY,
                                                                src: my_id,
                                                                dst: pkt.src,
                                                                seq: pkt.seq,
                                                                tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                                                            },
                                                            &key_r,
                                                        );
                                                        let bk_wire = encode_sbfd(
                                                            &SbfdPacket {
                                                                is_reply: true,
                                                                multi_ok: false,
                                                                path_slot: pkt.path_slot,
                                                                return_leg: SBFD_LEG_BACKUP,
                                                                src: my_id,
                                                                dst: pkt.src,
                                                                seq: pkt.seq,
                                                                tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                                                            },
                                                            &key_r,
                                                        );
                                                        copies[1] = (pri_wire, Some(rr.pri_mark));
                                                        copies[2] = (bk_wire, Some(rr.bk_mark));
                                                        count = 3;
                                                    }
                                                }
                                            }
                                            let (sent, saw_eperm) = send_sbfd_reflector_replies(
                                                &refl_std,
                                                src,
                                                local_ip,
                                                &copies[..count],
                                            );
                                            if saw_eperm {
                                                marks_latched_until_ns =
                                                    now_r.saturating_add(60_000_000_000);
                                                if !marks_warned {
                                                    marks_warned = true;
                                                    eprintln!("WARN S-BFD reflector SO_MARK EPERM; latching legacy-only replies for 60 s");
                                                }
                                            }
                                            if count > 1 && sent > 1 {
                                                multi_cnt.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut
                                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                                Err(_) => std::thread::sleep(Duration::from_millis(10)),
                            }
                        }
                    }
                });
        }

        // P2-4 + T2-4: Deduplicate S-BFD sessions and run them on a dedicated blocking OS thread.
        let mut sbfd_handles: Vec<SbfdSessionHandle> = Vec::new();
        let mut worker_sessions: Vec<SbfdWorkerSession> = Vec::new();
        let mut sbfd_dedup: BTreeMap<(NodeId, std::net::Ipv4Addr, u32, u32), usize> = BTreeMap::new();
        let now_boot_u = mono_raw_ns().max(0) as u64;
        for ((pidx, dst_id, dst_ip, src_ip, pt, bt), sp_std, sb_std) in sbfd_tx_pairs {
            let dkey = (dst_id, dst_ip, pt, bt);
            if let Some(&existing_idx) = sbfd_dedup.get(&dkey) {
                sbfd_handles[existing_idx].policy_indices.push(pidx);
                drop(sp_std);
                drop(sb_std);
                continue;
            }
            let session = SbfdSessionState::new(cfg.probe.node_id, dst_id, now_boot_u)
                .with_probe_interval(cfg.fast_probe_interval_ms);
            let state = Arc::new(std::sync::Mutex::new(session));
            let plan = Arc::new(std::sync::Mutex::new(SbfdSessionPlan::default()));
            let shared_tx_std = if cfg.sbfd_shared_socket {
                match open_sbfd_shared_tx_in_netns(
                    &ns_handle,
                    &cfg.vrf_name,
                    src_ip,
                    cfg.probe.probe_dscp,
                ) {
                    Ok(s_std) => Some(s_std),
                    Err(e) => {
                        eprintln!("WARN sbfd_shared_socket disabled: {e}");
                        None
                    }
                }
            } else {
                None
            };
            sbfd_dedup.insert(dkey, sbfd_handles.len());
            sbfd_handles.push(SbfdSessionHandle {
                policy_indices: vec![pidx],
                state: Arc::clone(&state),
                plan: Arc::clone(&plan),
            });
            worker_sessions.push(SbfdWorkerSession {
                dst_id,
                dst_ip,
                tx_pri_std: sp_std,
                tx_bk_std: sb_std,
                shared_tx_std,
                pri_mark: pt,
                bk_mark: bt,
                state,
                plan,
                seq: 0,
                last_pri_gen: 0,
                last_bk_gen: 0,
                was_ready: false,
                last_eval_deadline_ns: 0,
                backoff_until_ns: 0,
                install_retry: Default::default(),
            });
        }
        let (sbfd_ev_tx, mut sbfd_ev_rx) = tokio::sync::mpsc::unbounded_channel::<SbfdFailoverNotice>();
        if !worker_sessions.is_empty() {
            match NetnsRouteProgrammer::open_with_handle(
                ns_handle.clone(),
                cfg.route_proto,
                &cfg.sr_dev,
                &nl_ifaces,
            ) {
                Ok(sbfd_programmer) => {
                    let stop_s = Arc::clone(&shutdown_flag);
                    let skips_s = Arc::clone(&sbfd_stall_skips);
                    let my_id = cfg.probe.node_id;
                    let port = cfg.fast_probe_port;
                    let iv_ms = cfg.fast_probe_interval_ms;
                    if let Err(e) = std::thread::Builder::new()
                        .name("veer-sbfd".to_string())
                        .stack_size(128 * 1024)
                        .spawn(move || {
                            run_sbfd_worker(
                                worker_sessions, sbfd_programmer, sbfd_key, my_id, port,
                                iv_ms, pri_timeout_ns, bk_timeout_ns, skips_s, stop_s, sbfd_ev_tx,
                            );
                        })
                    {
                        eprintln!("WARN S-BFD worker disabled (thread spawn failed): {e}");
                        sbfd_handles.clear();
                    }
                }
                Err(e) => {
                    eprintln!("WARN S-BFD worker disabled (netlink open failed): {e}");
                    sbfd_handles.clear();
                }
            }
        }

        // Only sessions whose worker runs remain: a policy reads its failed-path memory live.
        for h in &sbfd_handles {
            for &pidx in &h.policy_indices {
                policies[pidx].sbfd = Some(Arc::clone(&h.state));
            }
        }

        let mut ebpf_read_errors: u64 = 0;
        let mut urgent_lsa_damp: BTreeMap<NodeId, UrgentLsaDamp> = BTreeMap::new();
        // Separate from the LSA damping: the two report different failures of one peer.
        let mut urgent_tx_damp: BTreeMap<NodeId, UrgentLsaDamp> = BTreeMap::new();
        // Peers flagged down by urgent frames since the last periodic EdgeLsa.
        let mut urgent_flagged: BTreeSet<NodeId> = BTreeSet::new();

        let mut last_local_entries: Vec<EdgeLsaEntry> = Vec::new();
        let mut last_local_tx_entries: Vec<veer_common::EdgeTransportEntry> = Vec::new();
        let mut last_sent_tx_entries: Vec<veer_common::EdgeTransportEntry> = Vec::new();
        let mut last_edge_tx_sec: u64 = 0;
        let mut last_graph = TopologyGraph::new();
        let mut last_solution: Option<Arc<GaugeSolution>> = None;
        // P0-2: Demote ioctl polling to 1000 ms safety net (RTMGRP_LINK drives sub-5ms detection).
        let mut link_watch_tick = tokio::time::interval(Duration::from_millis(1000));
        link_watch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sec_tick = tokio::time::interval(Duration::from_secs(1));
        sec_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut mtu_tick = tokio::time::interval(Duration::from_secs(cfg.probe.mtu_interval_s.max(10)));
        mtu_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        eprintln!(
            "veerd {} started: mode={} node={}({}) backend={} proto={} policies={} epoch={}",
            env!("CARGO_PKG_VERSION"), effective_mode.as_str(), cfg.probe.node_name, cfg.probe.node_id, cfg.default_backend.as_str(), cfg.route_proto, policies.len(), boot_epoch
        );

        let shutdown = wait_shutdown_signal();
        tokio::pin!(shutdown);

        // Installs the Flex-Algo repair for a neighbor loss just detected, instead of leaving it
        // to the next `sec_tick`. Callers run it after the unicast failover and the urgent LSA,
        // which it must not delay. A macro because it borrows most of the loop state.
        macro_rules! repair_flex_now {
            (sync_l2: $sync_l2:expr) => {
                if let Some(inputs) = flex_inputs
                    .as_ref()
                    .filter(|_| allow_writes && !nf_frozen)
                {
                    let t_repair = Instant::now();
                    let now_r_ns = mono_raw_ns();
                    let mono_s = (now_r_ns / 1_000_000_000).max(0) as u64;
                    let long_silent_thr_ns =
                        probe_silent_thr_ns.saturating_mul(2).max(2_000_000_000);
                    let hard_down = crate::compute::collect_hard_down_peers(
                        cfg.probe.node_id,
                        &cfg.probe.adjacencies,
                        &lsa_db,
                        &prev_down_peers,
                        &silent_since_ns,
                        now_r_ns,
                        long_silent_thr_ns,
                    );
                    let all_down: BTreeSet<NodeId> =
                        hard_down.union(&silent_down_peers).copied().collect();
                    let (_, flex_snaps) = run_flex_cycle(
                        &mut flex_rt,
                        &mut programmer,
                        &cfg,
                        &mut identity_rt,
                        &lsa_db,
                        inputs,
                        &prev_down_peers,
                        FlexLinkSets {
                            silent_down: &silent_down_peers,
                            advertised_silent: &advertised_silent,
                            hard_down: &hard_down,
                            all_down: &all_down,
                        },
                        &active_outbound,
                        &down_tx_ifaces,
                        &incoming,
                        allow_writes,
                        nf_frozen,
                        startup_mono_s,
                        startup_ticks,
                        long_silent_thr_ns,
                        mono_s,
                        &mut flex_ok_algos,
                    );
                    last_flex_snaps = flex_snaps;
                    // Flex-bound pseudowires follow their algo's routes.
                    if $sync_l2
                        && l2_rt.is_authorized()
                        && cfg.l2_services.iter().any(|svc| svc.color >= 128)
                    {
                        if refresh_l2_pw_map_handle(
                            cfg.effective_l2_pw_pin_dir(),
                            &mut l2_pw_map,
                            &mut l2_pw_map_id,
                        ) {
                            l2_rt.on_map_reloaded();
                        }
                        let l2_ctx = L2SyncCtx {
                            cfg: &cfg,
                            policies: &policies,
                            flex_snaps: &last_flex_snaps,
                            flex_min_mtu_by_algo: &last_flex_min_mtu_by_algo,
                            flex_ok_algos: &flex_ok_algos,
                            mc_enabled_now: l2_mc_enabled,
                            nf_frozen,
                            mono_s,
                            filter_parents: None,
                            force_audit: false,
                        };
                        l2_rt.sync_services(
                            &l2_ctx,
                            |eg| identity_rt.node_supports_caps16(eg, base_lsa_caps, veer_common::CAP16_END_DX2),
                            |n| identity_rt.node_supports_caps16(n, base_lsa_caps, veer_common::CAP16_MULTI_CONTAINER),
                            |algo, eg| flex_rt.has_route_to(algo, cfg.probe.node_id, eg),
                            |name| programmer.ifindex(name).ok(),
                            |_| None,
                            l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                        );
                    }
                    eprintln!(
                        "FLEX_LOCAL_REPAIR algos_ok={} took_ms={:.1}",
                        flex_ok_algos.len(),
                        t_repair.elapsed().as_secs_f64() * 1000.0
                    );
                }
            };
        }
        loop {
            // P0-3 + Gate W5 P0-1: Compute nearest sub-second silent probe deadline using each
            // edge's H17-scaled silent threshold so k >= 2 never spins on sleep(0).
            let now_loop_ns = mono_raw_ns().max(0) as u64;
            let mut next_silent_dl: Option<i64> = None;
            for st in incoming.values() {
                let eff_thr = compute_probe_silent_thr_ns(st.effective_probe_interval_ms());
                if let Some(d) = st.silent_deadline_ns(eff_thr) {
                    let d = d.max(probe_stall_grace_until_ns);
                    next_silent_dl = Some(next_silent_dl.map_or(d, |cur| cur.min(d)));
                }
            }
            if let Some(d) = silent_recheck_ns {
                let d = d.max(probe_stall_grace_until_ns);
                next_silent_dl = Some(next_silent_dl.map_or(d, |cur| cur.min(d)));
            }
            let silent_wait_dur = next_silent_dl.map(|d| Duration::from_nanos((d - now_loop_ns as i64).max(0) as u64));

            let rx_sample_wait_dur = data_liveness
                .next_request_ns(&incoming, &silent_down_peers)
                .map(|d| Duration::from_nanos((d - now_loop_ns as i64).max(0) as u64));
            let compute_retry_wait_dur = compute_retry
                .wait_ns(
                    now_loop_ns,
                    last_fast_compute_ns,
                    compute_tx_opt.is_some() && effective_mode != ExecutionMode::Observe,
                )
                .map(Duration::from_nanos);

            tokio::select! {
                _ = async {
                    match rx_sample_wait_dur {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let now_s = mono_raw_ns();
                    data_liveness.sample(
                        &cfg.probe.adjacencies,
                        &incoming,
                        &silent_down_peers,
                        || async_nl_stats.latest_with_ts(),
                        || async_nl_stats.trigger(),
                        now_s,
                    );
                }
                _ = async {
                    match compute_retry_wait_dur {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let now_cr = mono_raw_ns();
                    let ttl_ns_cr = (cfg.probe.lsa_ttl_s as i64).saturating_mul(1_000_000_000);
                    // Only the compute request: the delay LSA has its own trigger and limit.
                    let (_, observations, indep_rtts) = build_snapshot_maps(
                        &cfg, &incoming, &mtu_states, &mut tx_tracker, &prev_down_peers,
                        &silent_down_peers, &advertised_silent, &down_tx_ifaces,
                        &last_iface_rx_mbps, &lsa_db, flex_rt.local_attr_gen16(&cfg), now_cr,
                        ttl_ns_cr,
                    );
                    send_fast_compute(
                        observations, indep_rtts, now_cr, &cfg, &edge_tx_db, &last_local_tx_entries,
                        &active_outbound, &lsa_db, &prev_down_peers, &silent_down_peers,
                        &last_local_out_util, &policies, &shadow_planner, effective_mode,
                        l2_mc_enabled, topology_gen, stats_tick_gen, &mut pending_reset_nodes,
                        &mut compute_tx_opt, &mut compute_rx_opt, &mut compute_offload_drops,
                        &mut last_fast_compute_ns, &mut compute_retry,
                    );
                }
                _ = &mut shutdown => {
                    shutdown_flag.store(true, Ordering::Relaxed);
                    eprintln!("veerd shutting down cleanly (installed proto {} routes stay intact)", cfg.route_proto);
                    break;
                }
                _ = sighup.recv() => {
                    match identity_rt.reload_registry() {
                        Ok(res) if res.changed => {
                            let purged = res.purged_nodes();
                            for nid in &purged {
                                lsa_db.purge_origin(*nid);
                                flex_rt.purge_origin(*nid);
                                edge_tx_db.purge_origin(*nid);
                                wg_nat.purge_origin(*nid);
                                pqk_rt.purge_peer(*nid);
                            }
                            if !purged.is_empty() {
                                relay_view.rebuild_if_changed(cfg.probe.node_id, &last_sent_entries, &lsa_db);
                                topology_gen = topology_gen.wrapping_add(1);
                            }
                            eprintln!(
                                "SIGHUP registry reloaded: generation={} revoked={:?} rotated={:?}",
                                res.generation,
                                res.newly_revoked.iter().map(|n| n.get()).collect::<Vec<_>>(),
                                res.key_rotated.iter().map(|n| n.get()).collect::<Vec<_>>()
                            );
                        }
                        Ok(res) => {
                            eprintln!("SIGHUP registry unchanged: generation={}", res.generation);
                        }
                        Err(e) => {
                            eprintln!("WARN SIGHUP registry reload rejected: {e}");
                        }
                    }
                }
                Ok((n, src_addr)) = async {
                    match pqk_sock_v4.as_ref() {
                        Some(s) => s.recv_from(&mut pqk_buf_v4).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let (Some(id), Some(reg), Some(client)) = (
                        identity_rt.node_identity.as_ref(),
                        identity_rt.registry.as_ref(),
                        wg_client.as_mut(),
                    ) {
                        let now_p = mono_raw_ns().max(0) as u64;
                        pqk_rt.set_boot_epoch(boot_epoch);
                        let out_pkts = pqk_rt.handle_rx(src_addr, &pqk_buf_v4[..n], now_p, id, reg, client);
                        send_pqk_batch(&out_pkts, pqk_sock_v4.as_ref(), pqk_sock_v6.as_ref()).await;
                    }
                    identity_rt.sync_pq_pair_mac(&pqk_rt, mono_raw_ns());
                }
                Ok((n, src_addr)) = async {
                    match pqk_sock_v6.as_ref() {
                        Some(s) => s.recv_from(&mut pqk_buf_v6).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let (Some(id), Some(reg), Some(client)) = (
                        identity_rt.node_identity.as_ref(),
                        identity_rt.registry.as_ref(),
                        wg_client.as_mut(),
                    ) {
                        let now_p = mono_raw_ns().max(0) as u64;
                        pqk_rt.set_boot_epoch(boot_epoch);
                        let out_pkts = pqk_rt.handle_rx(src_addr, &pqk_buf_v6[..n], now_p, id, reg, client);
                        send_pqk_batch(&out_pkts, pqk_sock_v4.as_ref(), pqk_sock_v6.as_ref()).await;
                    }
                    identity_rt.sync_pq_pair_mac(&pqk_rt, mono_raw_ns());
                }
                Some(notice) = sbfd_ev_rx.recv() => {
                    apply_errors += notice.apply_errors;
                    verify_errors += notice.verify_errors;
                    let mut any_committed = false;
                    let mut sbfd_committed_pidxs: Vec<usize> = Vec::new();
                    for (pidx, old_hops, old_cost_ms, bk_path, desired, new_summary) in notice.committed {
                        let p = &mut policies[pidx];
                        if p.sm.active.as_ref().is_none_or(|a| a.hops != old_hops) {
                            // Main thread already switched this policy while veer-sbfd installed backup.
                            // Mark out-of-sync so the next sec_tick self-heals the kernel route.
                            p.in_sync = false;
                            continue;
                        }
                        any_committed = true;
                        sbfd_committed_pidxs.push(pidx);
                        let kind = p.rule.backend.unwrap_or(cfg.default_backend);
                        let old_summary = p.last_summary.clone();
                        p.sm.commit_install(notice.mono_s, bk_path.clone(), true);
                        p.refresh_using_backup();
                        p.note_route_verified();
                        p.last_summary = new_summary.clone();
                        p.last_route_mtu = desired.route_mtu;
                        p.last_inner_mtu = desired.inner_mtu;
                        p.last_desired = Some(desired);
                        p.runtime_switches += 1;
                        eprintln!("POLICY '{}' ({}) [{}]: {}", p.rule.name, kind.as_str(), notice.reason, p.last_summary);
                        let ev = TeEvent {
                            ts_unix_ms: now_unix_ms(),
                            node: cfg.probe.node_name.clone(),
                            policy: p.rule.name.clone(),
                            color: p.rule.color.0,
                            backend: kind.as_str().to_string(),
                            reason: notice.reason.to_string(),
                            old_hops: old_hops.iter().map(|h| h.get()).collect(),
                            new_hops: bk_path.hops.iter().map(|h| h.get()).collect(),
                            old_summary,
                            new_summary,
                            old_cost_ms: Some(old_cost_ms),
                            new_cost_ms: bk_path.cost_ms,
                            proof_age_ms: notice.proof_age_ms,
                            evidence_wait_ms: notice.evidence_wait_ms,
                            install_ms: notice.install_ms,
                            detection_ms: notice.detection_ms,
                            primary_replies_during_evidence_wait: notice
                                .primary_replies_during_evidence_wait,
                        };
                        shipper.try_ship(ev.clone());
                        events.push_back(ev);
                        while events.len() > 64 { events.pop_front(); }
                        events_gen = events_gen.wrapping_add(1);
                    }
                    if any_committed {
                        topology_gen = topology_gen.wrapping_add(1);
                        let now_l2_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        if refresh_l2_pw_map_handle(
                            cfg.effective_l2_pw_pin_dir(),
                            &mut l2_pw_map,
                            &mut l2_pw_map_id,
                        ) {
                            l2_rt.on_map_reloaded();
                            let l2_ctx = L2SyncCtx {
                                cfg: &cfg,
                                policies: &policies,
                                flex_snaps: &last_flex_snaps,
                                flex_min_mtu_by_algo: &last_flex_min_mtu_by_algo,
                                flex_ok_algos: &flex_ok_algos,
                                mc_enabled_now: l2_mc_enabled,
                                nf_frozen,
                                mono_s: now_l2_s,
                                filter_parents: None,
                                force_audit: true,
                            };
                            l2_rt.sync_services(
                                &l2_ctx,
                                |eg| identity_rt.node_supports_caps16(eg, base_lsa_caps, veer_common::CAP16_END_DX2),
                                |n| identity_rt.node_supports_caps16(n, base_lsa_caps, veer_common::CAP16_MULTI_CONTAINER),
                                |algo, eg| flex_rt.has_route_to(algo, cfg.probe.node_id, eg),
                                |name| programmer.ifindex(name).ok(),
                                |_| None,
                                l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                            );
                        } else {
                            l2_rt.sync_after_parent_commits(
                                &cfg,
                                &policies,
                                &sbfd_committed_pidxs,
                                &identity_rt,
                                base_lsa_caps,
                                &programmer,
                                l2_mc_enabled,
                                nf_frozen,
                                now_l2_s,
                                l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                            );
                        }
                    }
                    notice.session.lock().unwrap_or_else(|e| e.into_inner()).ack_install();
                    sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                }
                _ = async {
                    match silent_wait_dur {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // P0-3 + P1-3 + N1 + T2-1: Drain queued frames through shared handler & guard against reactor stalls.
                    let mut fast_attack_triggered = false;
                    let mut urgent_delay_lsa_rx = false;
                    let mut peer_tx_down_rx = false;
                    let mut failover_committed = false;
                    let mut flex_repair_due = false;
                    let prev_ev_gen = events_gen;
                    for _ in 0..512 {
                        let Ok((from_peer, from_tx, data, rx_ns)) =
                            probe_rx_ch.try_recv().or_else(|_| flood_rx_ch.try_recv())
                        else {
                            break;
                        };
                        let mut rctx = RxFrameCtx {
                            cfg: &cfg,
                            psk: &psk,
                            boot_epoch: &mut boot_epoch,
                            base_lsa_caps,
                            key_cache: &mut key_cache,
                            identity_rt: &mut identity_rt,
                            counters: &mut counters,
                            ctrl_counters: &mut ctrl_counters,
                            relay_policy,
                            relay_view: &mut relay_view,
                            relay_counters: &mut relay_counters,
                            last_sent_entries: &last_sent_entries,
                            incoming: &mut incoming,
                            silent_down_peers: &mut silent_down_peers,
                            silent_since_ns: &mut silent_since_ns,
                            plr_notified_silent: &mut plr_notified_silent,
                            advertised_silent: &mut advertised_silent,
                            long_silent_thr_ns: probe_silent_thr_ns.saturating_mul(2).max(2_000_000_000),
                            prev_down_peers: &prev_down_peers,
                            down_tx_ifaces: &down_tx_ifaces,
                            active_outbound: &active_outbound,
                            mtu_states: &mut mtu_states,
                            tx_tracker: &mut tx_tracker,
                            edge_tx_db: &mut edge_tx_db,
                            adj_map: &adj_map,
                            adj_sockets: &adj_sockets,
                            lsa_db: &mut lsa_db,
                            flex_rt: &mut flex_rt,
                            wg_nat: &mut wg_nat,
                            wg_client: wg_client.as_mut(),
                            wg_nudge_peers: &mut wg_nudge_peers,
                            topology_gen: &mut topology_gen,
                            last_graph: &mut last_graph,
                            c_nodes: scoped_nodes(&last_solution),
                            policies: &mut policies,
                            programmer: &mut programmer,
                            backend_ctx: &backend_ctx,
                            events: &mut events,
                            shipper: &shipper,
                            verify_errors: &mut verify_errors,
                            apply_errors: &mut apply_errors,
                            events_gen: &mut events_gen,
                            pending_reset_nodes: &mut pending_reset_nodes,
                            fast_attack_triggered: &mut fast_attack_triggered,
                            urgent_delay_lsa_rx: &mut urgent_delay_lsa_rx,
                            peer_tx_down_rx: &mut peer_tx_down_rx,
                            failover_committed: &mut failover_committed,
                            allow_writes,
                        };
                        handle_rx_frame(from_peer, from_tx, data, rx_ns, &mut rctx).await;
                    }
                    if peer_tx_down_rx && allow_writes && !nf_frozen && !live_tx_selectors.is_empty() {
                        let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        let plr_held = flex_rt.plr_held_neighbors(mono_s);
                        flex_repair_due |= evaluate_and_apply_live_transports(
                            &mut programmer, &cfg, &mut live_tx_selectors, &mut live_tx_in_sync,
                            &mut active_outbound, &edge_tx_db, &tx_tracker, &incoming, &mtu_states,
                            &down_tx_ifaces, last_solution.as_deref(), &plr_held, false, mono_s,
                            &mut events, &shipper, &mut apply_errors, &mut events_gen,
                        );
                    }
                    if events_gen != prev_ev_gen {
                        if l2_rt.is_authorized() {
                            let now_l2_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                            if refresh_l2_pw_map_handle(
                                cfg.effective_l2_pw_pin_dir(),
                                &mut l2_pw_map,
                                &mut l2_pw_map_id,
                            ) {
                                l2_rt.on_map_reloaded();
                            }
                            let all_pidxs: Vec<usize> = (0..policies.len()).collect();
                            l2_rt.sync_after_parent_commits(
                                &cfg,
                                &policies,
                                &all_pidxs,
                                &identity_rt,
                                base_lsa_caps,
                                &programmer,
                                l2_mc_enabled,
                                nf_frozen,
                                now_l2_s,
                                l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                            );
                        }
                        sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                    }
                    if failover_committed {
                        compute_retry.request();
                    }
                    handle_fast_delay_triggers(
                        fast_attack_triggered, urgent_delay_lsa_rx, &cfg, &incoming, &mtu_states,
                        &mut tx_tracker, &active_outbound,
                        &prev_down_peers, &silent_down_peers, &advertised_silent,
                        &down_tx_ifaces, &last_iface_rx_mbps,
                        &last_local_out_util, &lsa_db, &edge_tx_db,
                        flex_rt.local_attr_gen16(&cfg), lsa_ttl_cfg, boot_epoch, base_lsa_caps, lsa_caps,
                        &my_auth_key, &mut identity_rt, &adj_sockets, &policies, &shadow_planner, effective_mode, topology_gen,
                        stats_tick_gen, &mut pending_reset_nodes, &mut compute_tx_opt,
                        &mut compute_rx_opt, &mut compute_offload_drops, &mut last_delay_lsa_ns,
                        &mut last_fast_compute_ns, &mut compute_retry, &mut last_local_entries, &mut last_sent_entries,
                        &last_local_tx_entries, &mut lsa_seq, &mut lsa_encode_errors, &mut ctrl_counters,
                        &mut lsa_limiter, &mut orig_counters, l2_mc_enabled,
                    ).await;
                    send_wg_nudges(
                        wg_nudge_peers.drain(..), &adj_map, &adj_sockets, &active_outbound, &mut tx_seq,
                        cfg.probe.node_id, boot_epoch, &my_auth_key, &identity_rt, base_lsa_caps, &mut ctrl_counters, &mut adaptive_ladders, &mut ladder_epoch, &mut incoming,
                    ).await;
                    let now_i = mono_raw_ns();
                    let probe_gap_ns = now_i.saturating_sub(last_probe_tick_ns as i64);
                    let probe_exp_ns = (cfg.probe.probe_interval_ms as i64).saturating_mul(1_000_000);
                    if probe_gap_ns > probe_exp_ns.saturating_mul(2) {
                        probe_stall_grace_until_ns = now_i.saturating_add(probe_silent_thr_ns);
                        last_probe_tick_ns = now_i.max(0) as u64;
                        continue;
                    }
                    if now_i < probe_stall_grace_until_ns {
                        continue;
                    }
                    let prev_silent = silent_down_peers.clone();
                    let mut any_tx_newly_silent = false;
                    for adj in &cfg.probe.adjacencies {
                        for tx_cfg in adj.resolved_transports() {
                            if let Some(st) = incoming.get_mut(&(adj.peer_id, tx_cfg.id)) {
                                let eff_thr_ns =
                                    compute_probe_silent_thr_ns(st.effective_probe_interval_ms());
                                if st.check_silent_timeout(now_i, eff_thr_ns) {
                                    any_tx_newly_silent = true;
                                }
                            }
                        }
                    }
                    if any_tx_newly_silent && allow_writes && !nf_frozen && !live_tx_selectors.is_empty() {
                        let mono_s = (now_i / 1_000_000_000).max(0) as u64;
                        let plr_held = flex_rt.plr_held_neighbors(mono_s);
                        flex_repair_due |= evaluate_and_apply_live_transports(
                            &mut programmer, &cfg, &mut live_tx_selectors, &mut live_tx_in_sync,
                            &mut active_outbound, &edge_tx_db, &tx_tracker, &incoming, &mtu_states,
                            &down_tx_ifaces, last_solution.as_deref(), &plr_held, false, mono_s,
                            &mut events, &shipper, &mut apply_errors, &mut events_gen,
                        );
                    }
                    // Sent after the local switch so it leaves on the surviving transport.
                    if any_tx_newly_silent {
                        originate_urgent_edge_transport(
                            &cfg, &tx_tracker, &mtu_states, &mut urgent_tx_damp, &mut edge_tx_limiter,
                            &mut orig_counters, startup_ticks, &mut last_edge_tx_sec,
                            &mut last_local_tx_entries, &mut last_sent_tx_entries, &mut edge_tx_db,
                            &identity_rt, &lsa_db, &adj_sockets, &down_tx_ifaces, &incoming,
                            &active_outbound, lsa_ttl_cfg, boot_epoch, base_lsa_caps, &my_auth_key,
                            &mut ctrl_counters,
                        )
                        .await;
                    }
                    data_liveness.judge(
                        &cfg.probe.adjacencies,
                        &incoming,
                        |pid| tx_tracker.active_ref_tx(pid),
                        || async_nl_stats.latest_with_ts(),
                        &mut silent_since_ns,
                        &mut silent_down_peers,
                        &prev_down_peers,
                        now_i,
                    );
                    plr_notified_silent.retain(|pid| silent_down_peers.contains(pid));
                    let long_silent_thr_ns = probe_silent_thr_ns.saturating_mul(2).max(2_000_000_000);
                    let hard_down = crate::compute::collect_hard_down_peers(
                        cfg.probe.node_id,
                        &cfg.probe.adjacencies,
                        &lsa_db,
                        &prev_down_peers,
                        &silent_since_ns,
                        now_i,
                        long_silent_thr_ns,
                    );
                    let uplink_evidence = crate::compute::local_uplink_evidence(
                        cfg.probe.node_id,
                        &cfg.probe.adjacencies,
                        &lsa_db,
                        &incoming,
                        |pid| tx_tracker.active_ref_tx(pid),
                        &hard_down,
                        &silent_down_peers,
                        None,
                    );
                    let uplink_congested = uplink_evidence.congested();
                    crate::compute::update_advertised_silent(
                        &mut advertised_silent,
                        &silent_down_peers,
                        &hard_down,
                        uplink_evidence,
                    );
                    let newly_silent: Vec<NodeId> = silent_down_peers
                        .iter()
                        .copied()
                        .filter(|pid| !prev_silent.contains(pid))
                        .collect();
                    // Opus W3 P1-3: Any silent peer that was deferred during congestion gets PLR
                    // failover once congestion lifts OR once it crosses `long_silent_thr_ns`.
                    let action_silent: Vec<NodeId> = silent_down_peers
                        .iter()
                        .copied()
                        .filter(|pid| {
                            !plr_notified_silent.contains(pid)
                                && (!uplink_congested || hard_down.contains(pid))
                        })
                        .collect();
                    plr_notified_silent.extend(action_silent.iter().copied());
                    silent_recheck_ns =
                        crate::compute::silent_recheck_deadline(&silent_since_ns, &plr_notified_silent, now_i);
                    if !newly_silent.is_empty() && uplink_congested && action_silent.is_empty() {
                        eprintln!(
                            "INFO suppressing fast_silent_probe_failover for {:?}: shared-fate local uplink congestion",
                            newly_silent
                        );
                    } else if !action_silent.is_empty() {
                        topology_gen = topology_gen.wrapping_add(1);
                        let mut all_down = hard_down.clone();
                        for pid in &silent_down_peers { all_down.insert(*pid); }
                        for &pid in &action_silent {
                            if let Some(ge) = last_graph.edges.get_mut(&EdgeKey::new(cfg.probe.node_id, pid)) {
                                ge.link_down = true;
                            }
                        }
                        let mono_s = (now_i / 1_000_000_000).max(0) as u64;
                        if !cfg.flex_algos.is_empty() {
                            for &pid in &action_silent {
                                flex_repair_due |= flex_rt.on_neighbor_down(&cfg, pid, mono_s);
                            }
                        }
                        if allow_writes {
                            let plans = collect_link_down_plans(&cfg, &policies, &last_graph, scoped_nodes(&last_solution), &all_down, l2_mc_enabled);
                            let committed = apply_failovers_batch_2pc(
                                &mut programmer, &backend_ctx, &cfg, &mut policies, plans,
                                "fast_silent_probe_failover", mono_s, &mut events, &shipper,
                                &mut verify_errors, &mut apply_errors, &mut events_gen,
                            );
                            if !committed.is_empty() {
                                compute_retry.request();
                            }
                            if !committed.is_empty() && l2_rt.is_authorized() {
                                if refresh_l2_pw_map_handle(
                                    cfg.effective_l2_pw_pin_dir(),
                                    &mut l2_pw_map,
                                    &mut l2_pw_map_id,
                                ) {
                                    l2_rt.on_map_reloaded();
                                }
                                l2_rt.sync_after_parent_commits(
                                    &cfg,
                                    &policies,
                                    &committed,
                                    &identity_rt,
                                    base_lsa_caps,
                                    &programmer,
                                    l2_mc_enabled,
                                    nf_frozen,
                                    mono_s,
                                    l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                                );
                            }
                            sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                        }
                        // Urgent LSA: damped, set ONLY LSA_FLAG_LINK_DOWN (never LSA_FLAG_IFACE_DOWN on probe silence!).
                        if !last_local_entries.is_empty() {
                            // Stamp the stored entries, so the next urgent frame keeps these flags.
                            let mut link_down: BTreeSet<NodeId> =
                                advertised_silent.intersection(&silent_down_peers).copied().collect();
                            link_down.extend(action_silent.iter().copied());
                            stamp_down_flags(&mut last_local_entries, &prev_down_peers, &link_down);
                            let now_u = now_i.max(0) as u64;
                            let mut should_send = false;
                            for &pid in &action_silent {
                                let d = urgent_lsa_damp.entry(pid).or_insert(UrgentLsaDamp { last_sent_ns: 0, backoff_s: 1 });
                                let elapsed_s = now_u.saturating_sub(d.last_sent_ns) / 1_000_000_000;
                                if d.last_sent_ns == 0 || elapsed_s >= d.backoff_s {
                                    if elapsed_s >= 30 { d.backoff_s = 1; } else if d.last_sent_ns != 0 { d.backoff_s = (d.backoff_s * 2).min(16); }
                                    d.last_sent_ns = now_u;
                                    should_send = true;
                                }
                            }
                            if should_send {
                                lsa_seq += 1;
                                let _ = lsa_limiter.poll(now_u / 1_000_000, veer_common::OriginationTrigger::Exempt);
                                orig_counters.lsa_urgent_down = orig_counters.lsa_urgent_down.saturating_add(1);
                                match encode_edge_lsa_fragments_with_caps(cfg.probe.node_id, lsa_ttl_cfg, boot_epoch, lsa_seq, lsa_caps, &last_local_entries, &my_auth_key) {
                                    Ok(frags) => {
                                        urgent_flagged.extend(down_flagged_peers(&last_local_entries));
                                        for v2_wire in frags {
                                            let wire = identity_rt.wrap_origin_flood_v2(v2_wire, base_lsa_caps);
                                            for adj in &cfg.probe.adjacencies {
                                                if !all_down.contains(&adj.peer_id) {
                                                    send_control_to_peer(cfg.probe.node_id, adj, &adj_sockets, &down_tx_ifaces, &incoming, &edge_tx_db, &active_outbound, &wire, ControlTxPath::Origin, &mut ctrl_counters).await;
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => lsa_encode_errors += 1,
                                }
                            }
                        }
                    }
                    if flex_repair_due {
                        repair_flex_now!(sync_l2: true);
                    }
                }
                Some(resp) = async {
                    match compute_rx_opt.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<ComputeResp>>().await,
                    }
                } => {
                    // P2-5: Drop stale compute responses whose topology_gen predates an urgent prune.
                    if resp.topology_gen < topology_gen {
                        compute_retry.request();
                        continue;
                    }
                    // P2-5: Apply off-thread compute result after re-checking against live down peers.
                    timings_us.gauge = resp.gauge_us;
                    timings_us.cspf = resp.cspf_us;
                    if let Some(ref sol) = resp.solution {
                        if sol.negative_cycle_detected { counters.cycle_inconsistencies += 1; }
                        if sol.negative_cycle_raw_detected { counters.cycle_inconsistencies_raw += 1; }
                    }
                    let resp_reopt_graph = resp.reopt_graph;
                    last_graph = resp.graph;
                    let last_reopt_graph = resp_reopt_graph.as_ref().unwrap_or(&last_graph);
                    last_self_load_compensated_edges = resp.self_load_compensated_edges as u64;
                    last_solution = resp.solution;
                    let any_first_hop_busy = last_local_out_util
                        .values()
                        .any(|&u| u >= SELF_LOAD_UTIL_JITTER_THR);
                    let now_resp_ns = mono_raw_ns();
                    let long_silent_thr_ns = probe_silent_thr_ns.saturating_mul(2).max(2_000_000_000);
                    let hard_down_resp = crate::compute::collect_hard_down_peers(
                        cfg.probe.node_id,
                        &cfg.probe.adjacencies,
                        &lsa_db,
                        &prev_down_peers,
                        &silent_since_ns,
                        now_resp_ns,
                        long_silent_thr_ns,
                    );
                    let effective_down = if resp.local_uplink_congested {
                        hard_down_resp
                    } else {
                        let mut d = hard_down_resp;
                        for pid in &silent_down_peers { d.insert(*pid); }
                        d
                    };
                    let mono_s = (now_resp_ns / 1_000_000_000).max(0) as u64;
                    let all_mtus_verified = cfg
                        .probe
                        .adjacencies
                        .iter()
                        .all(|a| mtu_states[&(a.peer_id, TransportId::PRIMARY)].verified);
                    let converged = all_mtus_verified || startup_ticks >= 8;
                    if effective_mode == ExecutionMode::Observe {
                        continue;
                    }
                    if effective_mode == ExecutionMode::Simulate {
                        for (pidx, (cand, _, _, degraded, _)) in resp.candidates.into_iter().enumerate() {
                            if pidx >= policies.len() { break; }
                            if policies[pidx].rule.objective == ObjectiveKind::FlexAlgo {
                                continue;
                            }
                            let jitter_bit = confirm_jitter_bit(
                                cfg.probe.node_id,
                                pidx,
                                resp.stats_tick_gen,
                                any_first_hop_busy,
                            );
                            shadow_planner.step_policy_scoped(
                                pidx,
                                &cfg,
                                &backend_ctx,
                                mono_s,
                                resp.stats_tick_gen,
                                &last_graph,
                                last_reopt_graph,
                                last_solution.as_deref(),
                                &effective_down,
                                cand,
                                degraded,
                                nf_frozen,
                                resp.local_uplink_congested,
                                jitter_bit,
                            );
                        }
                        continue;
                    }
                    struct StagedComputeInstall {
                        pidx: usize,
                        old_hops: Vec<u16>,
                        chosen: AbstractPath,
                        desired: DesiredRoute,
                        summary: String,
                        reason: String,
                        is_failover: bool,
                        live_old_cost_ms: Option<f64>,
                    }
                    let mut staged: Vec<StagedComputeInstall> = Vec::new();
                    let mut routes: Vec<DesiredRoute> = Vec::new();
                    for (pidx, (cand, new_pri_slot, new_backup, degraded, mtu_infeasible_only)) in resp.candidates.into_iter().enumerate() {
                        if pidx >= policies.len() { break; }
                        let p = &mut policies[pidx];
                        if p.rule.objective == ObjectiveKind::FlexAlgo {
                            continue;
                        }
                        if !converged && p.sm.active.is_none() && boot_snap.v4_routes.contains_key(&p.route_key) {
                            p.frozen = true;
                            continue;
                        }
                        let req_mtu = crate::compute::required_underlay_mtu_for_policy(
                            &p.rule,
                            cfg.default_backend,
                        );
                        let cap_pen = soft_cap_penalty_for_objective(
                            p.rule.objective,
                            p.rule.min_capacity_mbps,
                            p.rule.low_capacity_penalty_ms,
                        );
                        let (cur_valid, cur_cost, cur_bw) = match &p.sm.active {
                            Some(cur) => match eval_path_in_graph_pen(cur, &last_graph, &effective_down, p.rule.use_residual_bw, req_mtu, cap_pen) {
                                Some((base_c, base_bw)) => {
                                    let (c, bw) = eval_path_in_graph_pen(
                                        cur,
                                        last_reopt_graph,
                                        &effective_down,
                                        p.rule.use_residual_bw,
                                        req_mtu,
                                        cap_pen,
                                    )
                                    .unwrap_or((base_c, base_bw));
                                    (true, Some(c), Some(bw))
                                }
                                None => (false, None, None),
                            },
                            None => (true, None, None),
                        };
                        let cand_found = cand.is_some();
                        let max_h = veer_dataplane::effective_max_hops(
                            p.rule.backend.unwrap_or(cfg.default_backend),
                            l2_mc_enabled,
                        );
                        let params = SolveParams::for_rule(cfg.probe.node_id, &p.rule, max_h, req_mtu, true);
                        let PathChoice { cand, pri_slot: new_pri_slot, bk_slot: new_backup, leave } = steer_color30(
                            p,
                            &PathView {
                                graph: &last_graph,
                                reopt_graph: last_reopt_graph,
                                c_nodes: scoped_nodes(&last_solution),
                                params: &params,
                                down: &effective_down,
                                active: p.sm.active.as_ref(),
                                cur_valid,
                                cur_cost,
                                hyst_abs_ms: cfg.hysteresis_abs_ms,
                                hyst_rtt_pct: cfg.hysteresis_rtt_pct,
                                congested: resp.local_uplink_congested,
                            },
                            now_resp_ns.max(0) as u64,
                            sbfd_bk_timeout_ns(&cfg),
                            cand,
                            new_pri_slot,
                            new_backup,
                        );
                        // P1-6 + Gate W1 P1-2: Compare ONLY `.hops` so cost/RTT jitter never churns
                        // S-BFD path_gen, and install probe tables BEFORE publishing path_gen!
                        let pri_changed =
                            new_pri_slot.as_ref().map(|x| &x.hops) != p.primary_slot_path.as_ref().map(|x| &x.hops);
                        let bk_changed =
                            new_backup.as_ref().map(|x| &x.hops) != p.backup.as_ref().map(|x| &x.hops);
                        p.primary_slot_path = new_pri_slot;
                        p.backup = new_backup;
                        if pri_changed || bk_changed || p.pri_probe_dirty || p.bk_probe_dirty {
                            let kind = p.rule.backend.unwrap_or(cfg.default_backend);
                            let backend = create_backend(kind);
                            let (pri_ok, bk_ok) = if !nf_frozen {
                                sync_probe_tables(&mut programmer, backend.as_ref(), &backend_ctx, p, nf_frozen)
                            } else {
                                (false, false)
                            };
                            if pri_changed || p.pri_probe_dirty {
                                if pri_ok {
                                    p.pri_path_gen = p.pri_path_gen.wrapping_add(1);
                                    p.pri_probe_dirty = false;
                                } else {
                                    p.pri_probe_dirty = true;
                                }
                            }
                            if bk_changed || p.bk_probe_dirty {
                                if bk_ok {
                                    p.bk_path_gen = p.bk_path_gen.wrapping_add(1);
                                    p.bk_probe_dirty = false;
                                } else {
                                    p.bk_probe_dirty = true;
                                }
                            }
                        }
                        p.degraded = degraded;
                        p.refresh_using_backup();
                        sync_policy_mtu_infeasible(
                            p,
                            &cfg.probe.node_name,
                            p.rule.backend.unwrap_or(cfg.default_backend),
                            req_mtu,
                            mtu_infeasible_only,
                            cand_found,
                            &shipper,
                            &mut events,
                            &mut events_gen,
                        );
                        let cur_exc_ms = p.sm.active.as_ref().and_then(|cur| eval_path_excursion_ms(cur, last_solution.as_deref()));
                        let safe_cand = cand.filter(|c| c.hops.len() >= 2 && !effective_down.contains(&c.hops[1]));
                        let neg_frozen = is_policy_neg_frozen(
                            last_solution.as_deref(),
                            last_graph.negative_cycle,
                            p.sm.active.as_ref().map(|a| a.hops.as_slice()),
                        );
                        let jitter_bit = confirm_jitter_bit(
                            cfg.probe.node_id,
                            pidx,
                            resp.stats_tick_gen,
                            any_first_hop_busy,
                        );
                        let held = !fi_no_restart_hold
                            && sbfd_restart_hold(
                                p, safe_cand.as_ref(), &boot_snap.v4_routes, &backend_ctx,
                                cfg.default_backend, |dev| programmer.ifindex(dev).ok(),
                                now_resp_ns.max(0) as u64, pri_timeout_ns, sbfd_bk_timeout_ns(&cfg),
                                restart_hold_end_ns,
                            );
                        p.sm.set_loss_escape(crate::compute::loss_escape_due(
                            &last_graph, p.sm.active.as_ref(), cur_valid, safe_cand.as_ref(),
                            p.rule.max_loss_ratio,
                        ));
                        let proposal = propose_steered(
                            &mut p.sm, held, leave, mono_s, p.rule.objective, safe_cand, cur_valid,
                            cur_cost, cur_bw,
                            neg_frozen || nf_frozen || resp.local_uplink_congested,
                            cur_exc_ms, Some(resp.stats_tick_gen), jitter_bit,
                        );
                        match proposal {
                            Proposal::Install { path: chosen, reason, is_failover, live_old_cost_ms } => {
                                if nf_frozen {
                                    p.frozen = true;
                                } else {
                                    let kind = p.rule.backend.unwrap_or(cfg.default_backend);
                                    let backend = create_backend(kind);
                                    match compile_policy_route(
                                        backend.as_ref(), &backend_ctx, &p.rule, p.rule.table_id,
                                        p.route_key.dst, p.route_key.prefix_len, &chosen,
                                    ) {
                                        Ok(desired) => {
                                            let old_hops = p.sm.active.as_ref().map(|a| a.hops.iter().map(|h| h.get()).collect()).unwrap_or_default();
                                            let summary = backend.human_summary(&desired);
                                            routes.push(desired.clone());
                                            staged.push(StagedComputeInstall {
                                                pidx, old_hops, chosen, desired, summary, reason, is_failover, live_old_cost_ms,
                                            });
                                        }
                                        Err(e) => {
                                            apply_errors += 1;
                                            p.in_sync = false;
                                            eprintln!("ERROR compile '{}': {e}", p.rule.name);
                                        }
                                    }
                                }
                            }
                            Proposal::Frozen(_) => { p.frozen = true; }
                            Proposal::NoChange => { p.frozen = false; }
                        }
                    }
                    if !routes.is_empty() {
                        let install_start_ns = mono_raw_ns().max(0) as u64;
                        let install_res = programmer.install_routes_batch(&routes);
                        let mut verify_indices = Vec::new();
                        let mut verify_routes = Vec::new();
                        for (i, r) in install_res.iter().enumerate() {
                            if r.is_ok() {
                                verify_indices.push(i);
                                verify_routes.push(routes[i].clone());
                            } else {
                                apply_errors += 1;
                                policies[staged[i].pidx].in_sync = false;
                            }
                        }
                        let verify_res = if !verify_routes.is_empty() {
                            programmer.verify_routes_batch(&verify_routes)
                        } else {
                            Vec::new()
                        };
                        let install_ms = Some(
                            mono_raw_ns()
                                .max(0)
                                .saturating_sub(install_start_ns as i64) as f64
                                / 1_000_000.0,
                        );
                        let mut deferred_logs: Vec<(String, String, String, String, TeEvent)> = Vec::new();
                        let mut batch_committed_pidxs: Vec<usize> = Vec::new();
                        for (vi, &si) in verify_indices.iter().enumerate() {
                            let s = &staged[si];
                            if verify_res.get(vi).is_some_and(Result::is_ok) {
                                let p = &mut policies[s.pidx];
                                let kind = p.rule.backend.unwrap_or(cfg.default_backend);
                                let backend = create_backend(kind);
                                sync_probe_tables(&mut programmer, backend.as_ref(), &backend_ctx, p, nf_frozen);
                                let old_summary = p.last_summary.clone();
                                p.sm.commit_install(mono_s, s.chosen.clone(), s.is_failover);
                                p.last_summary = s.summary.clone();
                                p.last_route_mtu = s.desired.route_mtu;
                                p.last_inner_mtu = s.desired.inner_mtu;
                                p.last_desired = Some(s.desired.clone());
                                p.refresh_using_backup();
                                p.frozen = false;
                                p.note_route_verified();
                                batch_committed_pidxs.push(s.pidx);
                                if s.reason != "initial" {
                                    p.runtime_switches += 1;
                                }
                                let ev = TeEvent {
                                    ts_unix_ms: now_unix_ms(),
                                    node: cfg.probe.node_name.clone(),
                                    policy: p.rule.name.clone(),
                                    color: p.rule.color.0,
                                    backend: kind.as_str().to_string(),
                                    reason: s.reason.clone(),
                                    old_hops: s.old_hops.clone(),
                                    new_hops: s.chosen.hops.iter().map(|h| h.get()).collect(),
                                    old_summary,
                                    new_summary: s.summary.clone(),
                                    old_cost_ms: s.live_old_cost_ms,
                                    new_cost_ms: s.chosen.cost_ms,
                                    proof_age_ms: None,
                                    evidence_wait_ms: None,
                                    install_ms,
                                    detection_ms: None,
                                    primary_replies_during_evidence_wait: None,
                                };
                                deferred_logs.push((p.rule.name.clone(), kind.as_str().to_string(), s.reason.clone(), s.summary.clone(), ev));
                            } else {
                                verify_errors += 1;
                                policies[s.pidx].in_sync = false;
                            }
                        }
                        // The slots were solved against the old active path; another compute
                        // rotates them so S-BFD has a failover target again.
                        if batch_committed_pidxs
                            .iter()
                            .any(|&pidx| policies[pidx].rule.fast_probe_dst.is_some())
                        {
                            compute_retry.request();
                        }
                        if !batch_committed_pidxs.is_empty() && l2_rt.is_authorized() {
                            if refresh_l2_pw_map_handle(
                                cfg.effective_l2_pw_pin_dir(),
                                &mut l2_pw_map,
                                &mut l2_pw_map_id,
                            ) {
                                l2_rt.on_map_reloaded();
                            }
                            l2_rt.sync_after_parent_commits(
                                &cfg,
                                &policies,
                                &batch_committed_pidxs,
                                &identity_rt,
                                base_lsa_caps,
                                &programmer,
                                l2_mc_enabled,
                                nf_frozen,
                                mono_s,
                                l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                            );
                        }
                        for (pname, bkind, reason, summary, ev) in deferred_logs {
                            eprintln!("POLICY '{pname}' ({bkind}) [{reason}]: {summary}");
                            shipper.try_ship(ev.clone());
                            events.push_back(ev);
                            while events.len() > 64 { events.pop_front(); }
                            events_gen = events_gen.wrapping_add(1);
                        }
                    }
                    sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                }
                Some(tcmd) = tune_rx.recv() => {
                    if let Some(p) = policies.iter_mut().find(|p| p.rule.name == tcmd.req.policy) {
                        if let Err(e) = p.sm.update_config(
                            tcmd.req.hysteresis_abs_ms,
                            tcmd.req.hysteresis_rtt_pct,
                            tcmd.req.confirm_ticks,
                            tcmd.req.min_hold_s,
                            tcmd.req.max_hold_s,
                        ) {
                            eprintln!("ERROR bounded_agent_tune '{}' rejected by state machine: {e}", p.rule.name);
                            continue;
                        }
                        if let Some(v) = tcmd.req.max_loss_ratio {
                            p.rule.max_loss_ratio = v;
                        }
                        let hops: Vec<u16> = p.sm.active.as_ref().map(|a| a.hops.iter().map(|h| h.get()).collect()).unwrap_or_default();
                        let cost = p.sm.active.as_ref().map(|a| a.cost_ms).unwrap_or(0.0);
                        let ev = TeEvent {
                            ts_unix_ms: now_unix_ms(),
                            node: cfg.probe.node_name.clone(),
                            policy: p.rule.name.clone(),
                            color: p.rule.color.0,
                            backend: p.rule.backend.unwrap_or(cfg.default_backend).as_str().to_string(),
                            reason: "bounded_agent_tune".to_string(),
                            old_hops: hops.clone(),
                            new_hops: hops,
                            old_summary: format!("tune: {}", tcmd.diff_summary),
                            new_summary: format!("reason: {}", tcmd.req.reason),
                            old_cost_ms: Some(cost),
                            new_cost_ms: cost,
                            proof_age_ms: None,
                            evidence_wait_ms: None,
                            install_ms: None,
                            detection_ms: None,
                            primary_replies_during_evidence_wait: None,
                        };
                        eprintln!("AUDIT bounded_agent_tune '{}' [{}]: {}", p.rule.name, tcmd.diff_summary, tcmd.req.reason);
                        shipper.try_ship(ev.clone());
                        events.push_back(ev);
                        while events.len() > 64 { events.pop_front(); }
                        events_gen = events_gen.wrapping_add(1);
                    }
                }
                Some(first_rx) = async {
                    if let Ok(item) = probe_rx_ch.try_recv() {
                        return Some(item);
                    }
                    tokio::select! {
                        biased;
                        p = probe_rx_ch.recv() => p,
                        f = flood_rx_ch.recv() => f,
                    }
                } => {
                    let mut fast_attack_triggered = false;
                    let mut urgent_delay_lsa_rx = false;
                    let mut peer_tx_down_rx = false;
                    let mut failover_committed = false;
                    let prev_ev_gen = events_gen;
                    let mut rctx = RxFrameCtx {
                        cfg: &cfg,
                        psk: &psk,
                        boot_epoch: &mut boot_epoch,
                        base_lsa_caps,
                        key_cache: &mut key_cache,
                        identity_rt: &mut identity_rt,
                        counters: &mut counters,
                        ctrl_counters: &mut ctrl_counters,
                        relay_policy,
                        relay_view: &mut relay_view,
                        relay_counters: &mut relay_counters,
                        last_sent_entries: &last_sent_entries,
                        incoming: &mut incoming,
                        silent_down_peers: &mut silent_down_peers,
                        silent_since_ns: &mut silent_since_ns,
                        plr_notified_silent: &mut plr_notified_silent,
                        advertised_silent: &mut advertised_silent,
                        long_silent_thr_ns: probe_silent_thr_ns.saturating_mul(2).max(2_000_000_000),
                        prev_down_peers: &prev_down_peers,
                        down_tx_ifaces: &down_tx_ifaces,
                        active_outbound: &active_outbound,
                        mtu_states: &mut mtu_states,
                        tx_tracker: &mut tx_tracker,
                        edge_tx_db: &mut edge_tx_db,
                        adj_map: &adj_map,
                        adj_sockets: &adj_sockets,
                        lsa_db: &mut lsa_db,
                        flex_rt: &mut flex_rt,
                        wg_nat: &mut wg_nat,
                        wg_client: wg_client.as_mut(),
                        wg_nudge_peers: &mut wg_nudge_peers,
                        topology_gen: &mut topology_gen,
                        last_graph: &mut last_graph,
                        c_nodes: scoped_nodes(&last_solution),
                        policies: &mut policies,
                        programmer: &mut programmer,
                        backend_ctx: &backend_ctx,
                        events: &mut events,
                        shipper: &shipper,
                        verify_errors: &mut verify_errors,
                        apply_errors: &mut apply_errors,
                        events_gen: &mut events_gen,
                        pending_reset_nodes: &mut pending_reset_nodes,
                        fast_attack_triggered: &mut fast_attack_triggered,
                        urgent_delay_lsa_rx: &mut urgent_delay_lsa_rx,
                        peer_tx_down_rx: &mut peer_tx_down_rx,
                        failover_committed: &mut failover_committed,
                        allow_writes,
                    };
                    let (from_peer, from_tx, data, rx_ns) = first_rx;
                    handle_rx_frame(from_peer, from_tx, data, rx_ns, &mut rctx).await;
                    for _ in 0..31 {
                        let Ok((fp, ft, d, rn)) =
                            probe_rx_ch.try_recv().or_else(|_| flood_rx_ch.try_recv())
                        else {
                            break;
                        };
                        handle_rx_frame(fp, ft, d, rn, &mut rctx).await;
                    }
                    if peer_tx_down_rx && allow_writes && !nf_frozen && !live_tx_selectors.is_empty() {
                        let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        let plr_held = flex_rt.plr_held_neighbors(mono_s);
                        evaluate_and_apply_live_transports(
                            &mut programmer, &cfg, &mut live_tx_selectors, &mut live_tx_in_sync,
                            &mut active_outbound, &edge_tx_db, &tx_tracker, &incoming, &mtu_states,
                            &down_tx_ifaces, last_solution.as_deref(), &plr_held, false, mono_s,
                            &mut events, &shipper, &mut apply_errors, &mut events_gen,
                        );
                    }
                    if events_gen != prev_ev_gen {
                        if l2_rt.is_authorized() {
                            let now_l2_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                            if refresh_l2_pw_map_handle(
                                cfg.effective_l2_pw_pin_dir(),
                                &mut l2_pw_map,
                                &mut l2_pw_map_id,
                            ) {
                                l2_rt.on_map_reloaded();
                            }
                            let all_pidxs: Vec<usize> = (0..policies.len()).collect();
                            l2_rt.sync_after_parent_commits(
                                &cfg,
                                &policies,
                                &all_pidxs,
                                &identity_rt,
                                base_lsa_caps,
                                &programmer,
                                l2_mc_enabled,
                                nf_frozen,
                                now_l2_s,
                                l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                            );
                        }
                        sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                    }
                    if failover_committed {
                        compute_retry.request();
                    }
                    handle_fast_delay_triggers(
                        fast_attack_triggered, urgent_delay_lsa_rx, &cfg, &incoming, &mtu_states,
                        &mut tx_tracker, &active_outbound,
                        &prev_down_peers, &silent_down_peers, &advertised_silent,
                        &down_tx_ifaces, &last_iface_rx_mbps,
                        &last_local_out_util, &lsa_db, &edge_tx_db,
                        flex_rt.local_attr_gen16(&cfg), lsa_ttl_cfg, boot_epoch, base_lsa_caps, lsa_caps,
                        &my_auth_key, &mut identity_rt, &adj_sockets, &policies, &shadow_planner, effective_mode, topology_gen,
                        stats_tick_gen, &mut pending_reset_nodes, &mut compute_tx_opt,
                        &mut compute_rx_opt, &mut compute_offload_drops, &mut last_delay_lsa_ns,
                        &mut last_fast_compute_ns, &mut compute_retry, &mut last_local_entries, &mut last_sent_entries,
                        &last_local_tx_entries, &mut lsa_seq, &mut lsa_encode_errors, &mut ctrl_counters,
                        &mut lsa_limiter, &mut orig_counters, l2_mc_enabled,
                    ).await;
                    send_wg_nudges(
                        wg_nudge_peers.drain(..), &adj_map, &adj_sockets, &active_outbound, &mut tx_seq,
                        cfg.probe.node_id, boot_epoch, &my_auth_key, &identity_rt, base_lsa_caps, &mut ctrl_counters, &mut adaptive_ladders, &mut ladder_epoch, &mut incoming,
                    ).await;
                }
                _ = async {
                    #[cfg(target_os = "linux")]
                    {
                        if let Some(ref afd) = link_ev_async {
                            if let Ok(mut guard) = afd.readable().await {
                                let mut buf = [0u8; 8192];
                                use std::os::unix::io::AsRawFd;
                                loop {
                                    let n = unsafe { libc::recv(afd.get_ref().as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len(), libc::MSG_DONTWAIT) };
                                    if n <= 0 { break; }
                                    let _ = veer_dataplane::netlink::parse_link_event_frame(&buf[..n as usize]);
                                }
                                guard.clear_ready();
                                return;
                            }
                        }
                    }
                    std::future::pending::<()>().await;
                } => {
                    // P0-2 & P1-2: Immediate RTMGRP_LINK event -> failover + restore proto 4 on primary down->up!
                    // Forwarding repair and the urgent LSA come first; L2/eBPF housekeeping follows.
                    // Refresh ifindices on every link event: nexthop writes only refresh when a name is
                    // missing, so a re-created interface would keep its old index.
                    let mut flex_repair_due = false;
                    if let Err(e) = programmer.refresh_if_indices() {
                        eprintln!("WARN link event refresh_if_indices failed: {e}");
                    }
                    let (down_now, down_tx_now) = scan_down_interfaces(&cfg.probe.adjacencies, &adj_sockets, &down_tx_ifaces);
                    let newly_up_primary = down_tx_ifaces
                        .iter()
                        .any(|&(pid, tid)| tid.is_primary() && !down_tx_now.contains(&(pid, tid)));
                    let tx_link_changed = down_tx_now != down_tx_ifaces;
                    let was_down_tx = std::mem::replace(&mut down_tx_ifaces, down_tx_now);
                    if allow_writes && newly_up_primary {
                        locator_repair_errors += ensure_neighbor_locators(&mut programmer, &cfg);
                    }
                    if tx_link_changed && allow_writes && !nf_frozen && !live_tx_selectors.is_empty() {
                        let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        let plr_held = flex_rt.plr_held_neighbors(mono_s);
                        flex_repair_due |= evaluate_and_apply_live_transports(
                            &mut programmer, &cfg, &mut live_tx_selectors, &mut live_tx_in_sync,
                            &mut active_outbound, &edge_tx_db, &tx_tracker, &incoming, &mtu_states,
                            &down_tx_ifaces, last_solution.as_deref(), &plr_held, false, mono_s,
                            &mut events, &shipper, &mut apply_errors, &mut events_gen,
                        );
                    }
                    if down_now != prev_down_peers {
                        let newly_down: Vec<NodeId> = down_now.iter().copied().filter(|pid| !prev_down_peers.contains(pid)).collect();
                        let newly_up: Vec<NodeId> = prev_down_peers.iter().copied().filter(|pid| !down_now.contains(pid)).collect();
                        eprintln!("LINK_CHANGE [rtmgrp]: newly_down={newly_down:?} newly_up={newly_up:?}");
                        topology_gen = topology_gen.wrapping_add(1);
                        if allow_writes && !newly_up.is_empty() {
                            locator_repair_errors += ensure_neighbor_locators(&mut programmer, &cfg);
                        }
                        let mut all_down = down_now.clone();
                        for pid in &silent_down_peers { all_down.insert(*pid); }
                        let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        if !cfg.flex_algos.is_empty() {
                            for &pid in &newly_down {
                                flex_repair_due |= flex_rt.on_neighbor_down(&cfg, pid, mono_s);
                            }
                        }
                        if allow_writes {
                            let plans = collect_link_down_plans(&cfg, &policies, &last_graph, scoped_nodes(&last_solution), &all_down, l2_mc_enabled);
                            let committed = apply_failovers_batch_2pc(
                                &mut programmer, &backend_ctx, &cfg, &mut policies, plans,
                                "fast_link_down_failover", mono_s, &mut events, &shipper,
                                &mut verify_errors, &mut apply_errors, &mut events_gen,
                            );
                            if !committed.is_empty() {
                                compute_retry.request();
                            }
                            if !committed.is_empty() && l2_rt.is_authorized() {
                                if refresh_l2_pw_map_handle(
                                    cfg.effective_l2_pw_pin_dir(),
                                    &mut l2_pw_map,
                                    &mut l2_pw_map_id,
                                ) {
                                    l2_rt.on_map_reloaded();
                                }
                                l2_rt.sync_after_parent_commits(
                                    &cfg,
                                    &policies,
                                    &committed,
                                    &identity_rt,
                                    base_lsa_caps,
                                    &programmer,
                                    l2_mc_enabled,
                                    nf_frozen,
                                    mono_s,
                                    l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                                );
                            }
                            sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                        }
                        if !newly_down.is_empty() && !last_local_entries.is_empty() {
                            let link_down =
                                advertised_silent.intersection(&silent_down_peers).copied().collect();
                            stamp_down_flags(&mut last_local_entries, &down_now, &link_down);
                            let now_u = mono_raw_ns().max(0) as u64;
                            let mut should_send = false;
                            for &pid in &newly_down {
                                let d = urgent_lsa_damp.entry(pid).or_insert(UrgentLsaDamp { last_sent_ns: 0, backoff_s: 1 });
                                let elapsed_s = now_u.saturating_sub(d.last_sent_ns) / 1_000_000_000;
                                if d.last_sent_ns == 0 || elapsed_s >= d.backoff_s {
                                    if elapsed_s >= 30 { d.backoff_s = 1; } else if d.last_sent_ns != 0 { d.backoff_s = (d.backoff_s * 2).min(16); }
                                    d.last_sent_ns = now_u;
                                    should_send = true;
                                }
                            }
                            if should_send {
                                lsa_seq += 1;
                                let _ = lsa_limiter.poll(now_u / 1_000_000, veer_common::OriginationTrigger::Exempt);
                                orig_counters.lsa_urgent_down = orig_counters.lsa_urgent_down.saturating_add(1);
                                match encode_edge_lsa_fragments_with_caps(cfg.probe.node_id, lsa_ttl_cfg, boot_epoch, lsa_seq, lsa_caps, &last_local_entries, &my_auth_key) {
                                    Ok(frags) => {
                                        urgent_flagged.extend(down_flagged_peers(&last_local_entries));
                                        for v2_wire in frags {
                                            let wire = identity_rt.wrap_origin_flood_v2(v2_wire, base_lsa_caps);
                                            for adj in &cfg.probe.adjacencies {
                                                if !down_now.contains(&adj.peer_id) {
                                                    send_control_to_peer(cfg.probe.node_id, adj, &adj_sockets, &down_tx_ifaces, &incoming, &edge_tx_db, &active_outbound, &wire, ControlTxPath::Origin, &mut ctrl_counters).await;
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => lsa_encode_errors += 1,
                                }
                            }
                        }
                        prev_down_peers = down_now;
                    }
                    if tx_link_changed {
                        originate_urgent_edge_transport(
                            &cfg, &tx_tracker, &mtu_states, &mut urgent_tx_damp, &mut edge_tx_limiter,
                            &mut orig_counters, startup_ticks, &mut last_edge_tx_sec,
                            &mut last_local_tx_entries, &mut last_sent_tx_entries, &mut edge_tx_db,
                            &identity_rt, &lsa_db, &adj_sockets, &down_tx_ifaces, &incoming,
                            &active_outbound, lsa_ttl_cfg, boot_epoch, base_lsa_caps, &my_auth_key,
                            &mut ctrl_counters,
                        )
                        .await;
                    }
                    // The L2 resync below picks the repaired algos up.
                    if flex_repair_due {
                        repair_flex_now!(sync_l2: false);
                    }
                    // H18 + Gate W4 P2-3: Re-sync eBPF slots and L2 DX2/TCX on every link event, so
                    // AC-only changes that leave the peer set alone are handled too.
                    sync_oif_slots(&mut programmer, &cfg, allow_writes, &mut ebpf_oif_slots_assigned);
                    if l2_rt.is_authorized() {
                        let dx2_out = sync_local_dx2_routes(&mut programmer, &cfg, nf_frozen);
                        let ready = l2_rt.record_dx2_sync_outcome(&dx2_out);
                        identity_rt.set_local_end_dx2_ready(ready);
                        if refresh_l2_pw_map_handle(
                            cfg.effective_l2_pw_pin_dir(),
                            &mut l2_pw_map,
                            &mut l2_pw_map_id,
                        ) {
                            l2_rt.on_map_reloaded();
                        }
                        let link_mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        let ac_tcx = if l2_pw_map.is_some() {
                            l2_rt.query_ac_tcx(&cfg, &ns_handle, |n| programmer.ifindex(n).ok())
                        } else {
                            BTreeMap::new()
                        };
                        let l2_ctx = L2SyncCtx {
                            cfg: &cfg,
                            policies: &policies,
                            flex_snaps: &last_flex_snaps,
                            flex_min_mtu_by_algo: &last_flex_min_mtu_by_algo,
                            flex_ok_algos: &flex_ok_algos,
                            mc_enabled_now: l2_mc_enabled,
                            nf_frozen,
                            mono_s: link_mono_s,
                            filter_parents: None,
                            force_audit: true,
                        };
                        l2_rt.sync_services(
                            &l2_ctx,
                            |eg| identity_rt.node_supports_caps16(eg, base_lsa_caps, veer_common::CAP16_END_DX2),
                            |n| identity_rt.node_supports_caps16(n, base_lsa_caps, veer_common::CAP16_MULTI_CONTAINER),
                            |algo, eg| flex_rt.has_route_to(algo, cfg.probe.node_id, eg),
                            |name| programmer.ifindex(name).ok(),
                            |ifidx| ac_tcx.get(&ifidx).copied(),
                            l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                        );
                    }
                    if allow_writes {
                        mark_relinked_policies(&mut policies, &was_down_tx, &down_tx_ifaces);
                    }
                }
                _ = link_watch_tick.tick() => {
                    let (down_now, down_tx_now) = scan_down_interfaces(&cfg.probe.adjacencies, &adj_sockets, &down_tx_ifaces);
                    let newly_up_primary = down_tx_ifaces
                        .iter()
                        .any(|&(pid, tid)| tid.is_primary() && !down_tx_now.contains(&(pid, tid)));
                    let tx_link_changed = down_tx_now != down_tx_ifaces;
                    let was_down_tx = std::mem::replace(&mut down_tx_ifaces, down_tx_now);
                    let mut flex_repair_due = false;
                    // A re-created interface shows as down for one scan and then has a new ifindex.
                    if tx_link_changed {
                        if let Err(e) = programmer.refresh_if_indices() {
                            eprintln!("WARN link poll refresh_if_indices failed: {e}");
                        }
                    }
                    if allow_writes && newly_up_primary {
                        locator_repair_errors += ensure_neighbor_locators(&mut programmer, &cfg);
                    }
                    if tx_link_changed && allow_writes && !nf_frozen && !live_tx_selectors.is_empty() {
                        let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        let plr_held = flex_rt.plr_held_neighbors(mono_s);
                        flex_repair_due |= evaluate_and_apply_live_transports(
                            &mut programmer, &cfg, &mut live_tx_selectors, &mut live_tx_in_sync,
                            &mut active_outbound, &edge_tx_db, &tx_tracker, &incoming, &mtu_states,
                            &down_tx_ifaces, last_solution.as_deref(), &plr_held, false, mono_s,
                            &mut events, &shipper, &mut apply_errors, &mut events_gen,
                        );
                    }
                    if down_now != prev_down_peers {
                        let newly_down: Vec<NodeId> = down_now.iter().copied().filter(|pid| !prev_down_peers.contains(pid)).collect();
                        let newly_up: Vec<NodeId> = prev_down_peers.iter().copied().filter(|pid| !down_now.contains(pid)).collect();
                        eprintln!("LINK_CHANGE [poll]: newly_down={newly_down:?} newly_up={newly_up:?}");
                        topology_gen = topology_gen.wrapping_add(1);
                        // If any peer came back UP, restore static IPv6 locator routes immediately (Apply only)!
                        if allow_writes && !newly_up.is_empty() {
                            locator_repair_errors += ensure_neighbor_locators(&mut programmer, &cfg);
                        }
                        let mut all_down = down_now.clone();
                        for pid in &silent_down_peers { all_down.insert(*pid); }
                        let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        if !cfg.flex_algos.is_empty() {
                            for &pid in &newly_down {
                                flex_repair_due |= flex_rt.on_neighbor_down(&cfg, pid, mono_s);
                            }
                        }
                        if allow_writes {
                            let plans = collect_link_down_plans(&cfg, &policies, &last_graph, scoped_nodes(&last_solution), &all_down, l2_mc_enabled);
                            let committed = apply_failovers_batch_2pc(
                                &mut programmer, &backend_ctx, &cfg, &mut policies, plans,
                                "fast_link_down_failover", mono_s, &mut events, &shipper,
                                &mut verify_errors, &mut apply_errors, &mut events_gen,
                            );
                            if !committed.is_empty() {
                                compute_retry.request();
                            }
                            if !committed.is_empty() && l2_rt.is_authorized() {
                                if refresh_l2_pw_map_handle(
                                    cfg.effective_l2_pw_pin_dir(),
                                    &mut l2_pw_map,
                                    &mut l2_pw_map_id,
                                ) {
                                    l2_rt.on_map_reloaded();
                                }
                                l2_rt.sync_after_parent_commits(
                                    &cfg,
                                    &policies,
                                    &committed,
                                    &identity_rt,
                                    base_lsa_caps,
                                    &programmer,
                                    l2_mc_enabled,
                                    nf_frozen,
                                    mono_s,
                                    l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                                );
                            }
                            sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                        }
                        // Urgent LSA ONLY on UP->DOWN transitions, with per-peer exponential damping,
                        // and NEVER clearing LINK_DOWN flags of other peers (Mythos M6!).
                        if !newly_down.is_empty() && !last_local_entries.is_empty() {
                            let link_down =
                                advertised_silent.intersection(&silent_down_peers).copied().collect();
                            stamp_down_flags(&mut last_local_entries, &down_now, &link_down);
                            let now_u = mono_raw_ns().max(0) as u64;
                            let mut should_send = false;
                            for &pid in &newly_down {
                                let d = urgent_lsa_damp.entry(pid).or_insert(UrgentLsaDamp { last_sent_ns: 0, backoff_s: 1 });
                                let elapsed_s = now_u.saturating_sub(d.last_sent_ns) / 1_000_000_000;
                                if d.last_sent_ns == 0 || elapsed_s >= d.backoff_s {
                                    if elapsed_s >= 30 { d.backoff_s = 1; } else if d.last_sent_ns != 0 { d.backoff_s = (d.backoff_s * 2).min(16); }
                                    d.last_sent_ns = now_u;
                                    should_send = true;
                                }
                            }
                            if should_send {
                                lsa_seq += 1;
                                let _ = lsa_limiter.poll(now_u / 1_000_000, veer_common::OriginationTrigger::Exempt);
                                orig_counters.lsa_urgent_down = orig_counters.lsa_urgent_down.saturating_add(1);
                                match encode_edge_lsa_fragments_with_caps(cfg.probe.node_id, lsa_ttl_cfg, boot_epoch, lsa_seq, lsa_caps, &last_local_entries, &my_auth_key) {
                                    Ok(frags) => {
                                        urgent_flagged.extend(down_flagged_peers(&last_local_entries));
                                        for v2_wire in frags {
                                            let wire = identity_rt.wrap_origin_flood_v2(v2_wire, base_lsa_caps);
                                            for adj in &cfg.probe.adjacencies {
                                                if !down_now.contains(&adj.peer_id) {
                                                    send_control_to_peer(cfg.probe.node_id, adj, &adj_sockets, &down_tx_ifaces, &incoming, &edge_tx_db, &active_outbound, &wire, ControlTxPath::Origin, &mut ctrl_counters).await;
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => lsa_encode_errors += 1,
                                }
                            }
                        }
                        prev_down_peers = down_now;
                        sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                    }
                    if tx_link_changed {
                        originate_urgent_edge_transport(
                            &cfg, &tx_tracker, &mtu_states, &mut urgent_tx_damp, &mut edge_tx_limiter,
                            &mut orig_counters, startup_ticks, &mut last_edge_tx_sec,
                            &mut last_local_tx_entries, &mut last_sent_tx_entries, &mut edge_tx_db,
                            &identity_rt, &lsa_db, &adj_sockets, &down_tx_ifaces, &incoming,
                            &active_outbound, lsa_ttl_cfg, boot_epoch, base_lsa_caps, &my_auth_key,
                            &mut ctrl_counters,
                        )
                        .await;
                    }
                    if flex_repair_due {
                        repair_flex_now!(sync_l2: true);
                    }
                    if allow_writes {
                        mark_relinked_policies(&mut policies, &was_down_tx, &down_tx_ifaces);
                    }
                }
                _ = probe_tick.tick() => {
                    let p_now = mono_raw_ns().max(0) as u64;
                    let p_gap = p_now.saturating_sub(last_probe_tick_ns);
                    last_probe_tick_ns = p_now;
                    let p_exp = cfg.probe.probe_interval_ms.saturating_mul(1_000_000);
                    if p_gap > p_exp {
                        let stall_us = (p_gap - p_exp) / 1000;
                        stall_max_window.push_back((p_now / 1_000_000_000, stall_us));
                    }
                    // N2: Detect stall in probe_tick too so select! branch order cannot defeat the silent-probe guard.
                    if p_gap > p_exp.saturating_mul(2) {
                        probe_stall_grace_until_ns = (p_now as i64).saturating_add(probe_silent_thr_ns);
                    }
                    let now_tx_ms = p_now / 1_000_000;
                    let in_v3 = identity_rt.active_epoch() == veer_common::ActiveWireEpoch::V3;
                    // PR 3b R3 H17 coupling: exempt S-BFD first hop from probe-ladder pin ONLY
                    // while BOTH primary and backup S-BFD slots are confirmed alive.
                    let mut sbfd_both_alive_pol = vec![false; policies.len()];
                    for sess in &sbfd_handles {
                        let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        let both_up = st.pri.is_alive(p_now, pri_timeout_ns)
                            && st.bk.is_alive(p_now, bk_timeout_ns);
                        for &pidx in &sess.policy_indices {
                            if pidx < sbfd_both_alive_pol.len() {
                                sbfd_both_alive_pol[pidx] = both_up;
                            }
                        }
                    }
                    // Checked here, ahead of every probe this tick sends, so that it covers each
                    // place that raises the epoch. NAT nudges can leave before the next tick, and
                    // `nudge_advert` checks for them.
                    hold_on_new_epoch(
                        adaptive_ladders.values_mut(),
                        &mut ladder_epoch,
                        boot_epoch,
                        now_tx_ms,
                    );
                    for adj in &cfg.probe.adjacencies {
                        let peer_adaptive = in_v3
                            && identity_rt.probe_wraps_v3(adj.peer_id)
                            && identity_rt
                                .structure_db
                                .get(adj.peer_id)
                                .is_some_and(|s| {
                                    (s.packet.caps16 & veer_common::CAP16_ADAPTIVE_PROBE) != 0
                                });
                        // H17 pin conditions: Flex PLR neighbor OR first hop of any active policy without dual-slot-alive S-BFD.
                        let is_flex_plr_nbr = !cfg.flex_algos.is_empty()
                            && flex_rt.is_active_or_held_neighbor(cfg.probe.node_id, adj.peer_id);
                        // Gate W1 P1-3: grant H17 exemption ONLY when active traffic actually sits on
                        // primary_slot_path and both S-BFD slots are alive.
                        let is_unsbfd_first_hop = policies.iter().enumerate().any(|(pidx, p)| {
                            let sbfd_covers_active = p.rule.fast_probe_dst.is_some()
                                && sbfd_both_alive_pol[pidx]
                                && p.primary_slot_path.as_ref().map(|x| &x.hops)
                                    == p.sm.active.as_ref().map(|a| &a.hops);
                            !sbfd_covers_active
                                && p.sm
                                    .active
                                    .as_ref()
                                    .is_some_and(|a| a.hops.get(1) == Some(&adj.peer_id))
                        });
                        // A peer is silent only when all its transports are, so data on any
                        // of them keeps every one at the base cadence.
                        let carrying = carry.busy(adj.peer_id, p_now as i64);
                        let has_extra = adj.has_extra_transports();
                        let active_id = active_outbound
                            .get(&adj.peer_id)
                            .copied()
                            .unwrap_or(TransportId::PRIMARY);
                        for tx_cfg in adj.resolved_transports() {
                            let key = (adj.peer_id, tx_cfg.id);
                            // Pin H17 during active MTU discovery/recovery search or after a missed
                            // MTU probe, without resetting quiet hold timers on routine steady-state
                            // periodic MTU keepalives once configured_mtu is already verified.
                            let mtu_probing = mtu_states.get(&key).is_some_and(|m| {
                                !m.verified
                                    || m.effective_mtu < m.configured_mtu
                                    || m.consecutive_misses > 0
                            });
                            let (tx_loss_or_down, tx_excursion, peer_pin_req, send_pin_req) =
                                if let Some(st) = incoming.get_mut(&key) {
                                    let loss_down = st.link_down || st.has_short_loss();
                                    let exc = st.is_h17_excursion_pinned(p_now as i64);
                                    let peer_req = st.peer_pin_requested;
                                    let sticky_req =
                                        st.should_request_peer_pin(p_now as i64, loss_down || exc);
                                    (loss_down, exc, peer_req, sticky_req)
                                } else {
                                    (true, false, false, true)
                                };
                            let hard_pinned = is_flex_plr_nbr
                                || mtu_probing
                                || tx_loss_or_down
                                || tx_excursion
                                || peer_pin_req
                                || down_tx_ifaces.contains(&key);
                            let (pinned, cap_k) = if is_unsbfd_first_hop {
                                if cfg.probe.adaptive_active_max_k == 0 {
                                    (true, 0u8)
                                } else {
                                    (hard_pinned, cfg.probe.adaptive_active_max_k)
                                }
                            } else {
                                (hard_pinned, 3u8)
                            };
                            let ladder = adaptive_ladders
                                .entry(key)
                                .or_insert_with(|| AdaptiveProbeLadder::new(cfg.probe.probe_interval_ms));
                            step_ladder(
                                ladder,
                                now_tx_ms,
                                peer_adaptive,
                                tx_loss_or_down,
                                pinned,
                                cap_k,
                                carrying,
                            );
                            if !ladder.should_send(now_tx_ms) {
                                continue;
                            }
                            let probe_k = ladder.k();
                            // P1-7 + W5 #3: Request peer to pin its sender ladder whenever OUR
                            // incoming direction sees loss, down, or > 3 ms excursion (sticky 30 s).
                            let probe_flags = if send_pin_req {
                                veer_common::PROBE_FLAG_PIN_REQ
                            } else {
                                0
                            };
                            let next_seq = tx_seq.get(&key).copied().unwrap_or(0) + 1;
                            let now_tx = mono_raw_ns();
                            let (echo_epoch, echo_seq, echo_dwell) = incoming
                                .get(&key)
                                .filter(|s| s.last_seq > 0 && s.peer_epoch > 0)
                                .map(|s| (s.peer_epoch, s.last_seq, now_tx.saturating_sub(s.last_packet_rx_raw_ns).max(0) as u64))
                                .unwrap_or((0, 0, 0));
                            let (active_tx_id, probe_tx_id) = if has_extra {
                                (active_id.get(), tx_cfg.id.get())
                            } else {
                                (0, 0)
                            };
                            let pkt = ProbePacket {
                                flags: probe_flags, src: cfg.probe.node_id, dst: adj.peer_id,
                                active_tx_id, probe_tx_id,
                                boot_epoch, seq: next_seq, tx_mono_raw_ns: now_tx,
                                echo_peer_epoch: echo_epoch, echo_seq, echo_dwell_ns: echo_dwell,
                            };
                            if let Ok(v2_wire) = encode_probe_with_key(&pkt, &my_auth_key) {
                                let wire = identity_rt.wrap_origin_probe_v2(adj.peer_id, &v2_wire, base_lsa_caps, probe_k);
                                if let Ok(sent) = adj_sockets[&key].send_to(&wire, SocketAddrV4::new(tx_cfg.remote_addr, tx_cfg.remote_port)).await {
                                    ctrl_counters.record_tx(ControlFrameKind::Probe, ControlTxPath::Origin, sent);
                                    tx_seq.insert(key, next_seq);
                                    incoming.entry(key)
                                        .or_insert_with(|| IncomingEdgeStats::new(cfg.probe.ewma_alpha, cfg.probe.probe_interval_ms))
                                        .record_tx(next_seq, now_tx);
                                }
                            }
                        }
                    }
                }
                _ = mtu_tick.tick() => {
                    for adj in &cfg.probe.adjacencies {
                        for tx_cfg in adj.resolved_transports() {
                            let key = (adj.peer_id, tx_cfg.id);
                            // Opus re-audit P1 + Gate W4 P1-5: never run DF MTU binary search on a
                            // down/silent or never-heard-from (`rx_count == 0`) transport, or late
                            // peer boots shrink high_mtu down to 1280 B for minutes.
                            if down_tx_ifaces.contains(&key)
                                || incoming
                                    .get(&key)
                                    .is_none_or(|s| s.rx_count == 0 || s.link_down)
                            {
                                continue;
                            }
                            let st = mtu_states.get_mut(&key).unwrap();
                            if let Some(sent) = run_mtu_probe_for_transport_counted_with(
                                &adj_sockets[&key],
                                cfg.probe.node_id,
                                adj.peer_id,
                                tx_cfg.remote_addr,
                                tx_cfg.remote_port,
                                boot_epoch,
                                &psk,
                                st,
                                &mut mtu_seq,
                                |w| identity_rt.wrap_origin_p2p_v2(adj.peer_id, w, base_lsa_caps, 0),
                            )
                            .await
                            {
                                ctrl_counters.record_tx(ControlFrameKind::MtuProbe, ControlTxPath::Origin, sent);
                            }
                            counters.adj_effective_mtu.insert((adj.peer_id, tx_cfg.iface.clone()), st.effective_mtu);
                            counters.adj_mtu_verified.insert((adj.peer_id, tx_cfg.iface), st.verified);
                        }
                    }
                }
                _ = sec_tick.tick() => {
                    let t_sec_start = Instant::now();
                    startup_ticks += 1;
                    stats_tick_gen = stats_tick_gen.wrapping_add(1);
                    let now_ns = mono_raw_ns();
                    let mono_s = (now_ns / 1_000_000_000).max(0) as u64;
                    lsa_db.expire(now_ns);
                    edge_tx_db.expire(now_ns);
                    flex_rt.expire(now_ns);
                    wg_nat.expire(now_ns);
                    identity_rt.expire(now_ns);
                    if let Some(new_ep) = identity_rt.tick_e3_negotiation(&lsa_db, mono_s) {
                        eprintln!("WIRE_EPOCH_TRANSITION epoch={}", new_ep.as_str());
                    }
                    // A peer lost (or never had) our state: decide before this tick builds frames.
                    // StructureLsa and MetricLsa go too, for multi-hop paths through this node.
                    if !cfg.flex_algos.is_empty() && flex_rt.begin_tick_reorigination(mono_s) {
                        identity_rt.reoriginate_on_next_tick();
                    }
                    if startup_ticks.is_multiple_of(10) {
                        let _ = lsa_db.evict_silent(now_ns);
                        let _ = edge_tx_db.evict_silent(now_ns);
                        let _ = flex_rt.evict_silent(now_ns);
                        let _ = wg_nat.evict_silent(now_ns);
                    }

                    if startup_ticks.is_multiple_of(30) {
                        let new_nf = check_nf_hooks_guardrail(cfg.probe.allow_nonzero_nf_hooks).is_err();
                        if new_nf != nf_frozen {
                            nf_frozen = new_nf;
                            sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                        }
                    }
                    // Extra MTU rounds between periodic ones: startup discovery, and a quick
                    // retry of an unanswered re-check on a transport whose small probes all arrive,
                    // in both directions.
                    let mtu_startup_round = startup_ticks <= 16 && startup_ticks.is_multiple_of(2);
                    for adj in &cfg.probe.adjacencies {
                        for tx_cfg in adj.resolved_transports() {
                            let key = (adj.peer_id, tx_cfg.id);
                            if down_tx_ifaces.contains(&key) {
                                continue;
                            }
                            let Some(rx) = incoming
                                .get(&key)
                                .filter(|s| s.rx_count > 0 && !s.link_down)
                            else {
                                continue;
                            };
                            let st = mtu_states.get_mut(&key).unwrap();
                            let retry = !rx.has_short_loss()
                                && peer_hears_us_cleanly(&lsa_db, adj.peer_id, cfg.probe.node_id)
                                && st.tick_retry_due();
                            let startup = mtu_startup_round
                                && (!st.verified
                                    || (st.effective_mtu < st.configured_mtu
                                        && st.consecutive_misses == 0));
                            if retry || startup {
                                if let Some(sent) = run_mtu_probe_for_transport_counted_with(
                                    &adj_sockets[&key],
                                    cfg.probe.node_id,
                                    adj.peer_id,
                                    tx_cfg.remote_addr,
                                    tx_cfg.remote_port,
                                    boot_epoch,
                                    &psk,
                                    st,
                                    &mut mtu_seq,
                                    |w| identity_rt.wrap_origin_p2p_v2(adj.peer_id, w, base_lsa_caps, 0),
                                )
                                .await
                                {
                                    ctrl_counters.record_tx(ControlFrameKind::MtuProbe, ControlTxPath::Origin, sent);
                                }
                                counters.adj_effective_mtu.insert((adj.peer_id, tx_cfg.iface.clone()), st.effective_mtu);
                                counters.adj_mtu_verified.insert((adj.peer_id, tx_cfg.iface), st.verified);
                            }
                        }
                    }

                    let (link_bytes, stats_ts_ns) = async_nl_stats.latest_with_ts();
                    async_nl_stats.trigger();
                    if stats_ts_ns > 0 {
                        carry.observe(&link_bytes, stats_ts_ns);
                    }
                    let rate_ts_ns = if stats_ts_ns > 0 { stats_ts_ns } else { now_ns };
                    let mut iface_rx_mbps = BTreeMap::new();
                    let mut iface_tx_mbps = BTreeMap::new();
                    for adj in &cfg.probe.adjacencies {
                        for tx_cfg in adj.resolved_transports() {
                            if let Some(c) = link_bytes.get(&tx_cfg.iface) {
                                let r = rate_trackers.entry(tx_cfg.iface.clone()).or_default().update(c.rx_bytes, rate_ts_ns);
                                let t = tx_rate_trackers.entry(tx_cfg.iface.clone()).or_default().update(c.tx_bytes, rate_ts_ns);
                                iface_rx_mbps.insert(tx_cfg.iface.clone(), r);
                                iface_tx_mbps.insert(tx_cfg.iface, t);
                            }
                        }
                    }
                    last_iface_rx_mbps = iface_rx_mbps.clone();
                    // H13: First-hop outgoing utilization `u` from 5 s eBPF OIF buckets 1..=4,
                    // falling back to `IfaceRateTracker` TX rate when eBPF is absent.
                    let mut local_out_util_now = BTreeMap::new();
                    for adj in &cfg.probe.adjacencies {
                        let cap_mbps = adj.capacity_mbps.max(1.0);
                        let mut ebpf_present = false;
                        let mut ebpf_sum = 0.0f64;
                        let mut nl_sum = 0.0f64;
                        for tx_cfg in adj.resolved_transports() {
                            if let Some(&m) = ebpf_oif_tx_mbps.get(&tx_cfg.iface) {
                                ebpf_present = true;
                                ebpf_sum += m;
                            }
                            if let Some(&m) = iface_tx_mbps.get(&tx_cfg.iface) {
                                nl_sum += m;
                            }
                        }
                        let mbps = if ebpf_present { ebpf_sum } else { nl_sum };
                        local_out_util_now.insert(adj.peer_id, (mbps / cap_mbps).max(0.0));
                    }
                    last_local_out_util = local_out_util_now;

                    let mut local_entries = Vec::new();
                    let mut observations = BTreeMap::new();
                    let mut indep_rtts = BTreeMap::new();
                    let mut tick_deltas = BTreeMap::new();
                    let ttl_ns = (cfg.probe.lsa_ttl_s as i64).saturating_mul(1_000_000_000);

                    for st in incoming.values_mut() {
                        st.tick_1s(now_ns);
                    }
                    data_liveness.judge(
                        &cfg.probe.adjacencies,
                        &incoming,
                        |pid| tx_tracker.active_ref_tx(pid),
                        || async_nl_stats.latest_with_ts(),
                        &mut silent_since_ns,
                        &mut silent_down_peers,
                        &prev_down_peers,
                        now_ns,
                    );
                    plr_notified_silent.retain(|pid| silent_down_peers.contains(pid));
                    silent_recheck_ns =
                        crate::compute::silent_recheck_deadline(&silent_since_ns, &plr_notified_silent, now_ns);
                    let hard_down_lsa = crate::compute::collect_hard_down_peers(
                        cfg.probe.node_id,
                        &cfg.probe.adjacencies,
                        &lsa_db,
                        &prev_down_peers,
                        &silent_since_ns,
                        now_ns,
                        probe_silent_thr_ns.saturating_mul(2).max(2_000_000_000),
                    );
                    let uplink_evidence = crate::compute::local_uplink_evidence(
                        cfg.probe.node_id,
                        &cfg.probe.adjacencies,
                        &lsa_db,
                        &incoming,
                        |pid| tx_tracker.active_ref_tx(pid),
                        &hard_down_lsa,
                        &silent_down_peers,
                        None,
                    );
                    let prev_advertised = advertised_silent.clone();
                    crate::compute::update_advertised_silent(
                        &mut advertised_silent,
                        &silent_down_peers,
                        &hard_down_lsa,
                        uplink_evidence,
                    );
                    let any_newly_down = advertised_silent.iter().any(|pid| !prev_advertised.contains(pid));
                    let transport_snaps = tx_tracker.update_and_build_snapshots(
                        &cfg.probe.adjacencies,
                        &incoming,
                        &mtu_states,
                        &down_tx_ifaces,
                        &iface_rx_mbps,
                        &active_outbound,
                        cfg.probe.ewma_alpha,
                        now_ns,
                        ttl_ns,
                    );

                    for adj in &cfg.probe.adjacencies {
                        // Gauge isolation (P0): feed reference transport (with constant-delta splicing if primary fails).
                        let Some(ref_obs) = tx_tracker.resolve_reference_snapshot(
                            adj,
                            &incoming,
                            &down_tx_ifaces,
                            now_ns,
                            ttl_ns,
                        ) else {
                            continue;
                        };
                        if let Some((old_tx, new_tx, shift_ms)) = ref_obs.splice_event {
                            let ev = TeEvent {
                                ts_unix_ms: now_unix_ms(),
                                node: cfg.probe.node_name.clone(),
                                policy: format!("peer:{}", adj.peer_name),
                                color: 0,
                                backend: cfg.default_backend.as_str().to_string(),
                                reason: "reference_splice".to_string(),
                                old_hops: vec![cfg.probe.node_id.get(), adj.peer_id.get()],
                                new_hops: vec![cfg.probe.node_id.get(), adj.peer_id.get()],
                                old_summary: format!("ref_tx={old_tx}"),
                                new_summary: format!("ref_tx={new_tx} shift_ms={shift_ms:+.3}"),
                                old_cost_ms: None,
                                new_cost_ms: shift_ms,
                                proof_age_ms: None,
                                evidence_wait_ms: None,
                                install_ms: None,
                            detection_ms: None,
                            primary_replies_during_evidence_wait: None,
                            };
                            eprintln!(
                                "TRANSPORT_REF_SPLICE peer={}({}) tx {} -> {} (shift={:+.3} ms)",
                                adj.peer_name, adj.peer_id, old_tx, new_tx, shift_ms
                            );
                            shipper.try_ship(ev.clone());
                            events.push_back(ev);
                            while events.len() > 64 { events.pop_front(); }
                            events_gen = events_gen.wrapping_add(1);
                        }
                        let sn = ref_obs.snapshot;
                        if let Some(td) = ref_obs.last_tick_delta_ns {
                            tick_deltas.insert(EdgeKey::new(adj.peer_id, cfg.probe.node_id), td);
                        }
                        if let Some(irtt) = sn.indep_rtt_ns {
                            indep_rtts.insert(EdgeKey::new(adj.peer_id, cfg.probe.node_id), irtt);
                        }
                        // Incoming edge peer -> me is carried on the peer's chosen outbound transport (Opus P1-4).
                        let incoming_tx = tx_tracker.peer_incoming_active_tx(adj.peer_id);
                        let residual = residual_capacity_mbps(adj, incoming_tx, &iface_rx_mbps);
                        let (eff_mtu, mtu_ver) = tx_tracker.effective_logical_mtu(adj, &mtu_states);
                        let mut flags = 0u16;
                        if prev_down_peers.contains(&adj.peer_id) {
                            flags |= LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;
                        } else if advertised_silent.contains(&adj.peer_id) {
                            flags |= LSA_FLAG_LINK_DOWN;
                        }
                        if mtu_ver { flags |= LSA_FLAG_MTU_VERIFIED; }

                        observations.insert(EdgeKey::new(adj.peer_id, cfg.probe.node_id), DirectedObservation {
                            raw_offset_ns: sn.raw_offset_ns, baseline_offset_ns: sn.baseline_offset_ns,
                            p95_offset_ns: sn.p95_offset_ns, jitter_ms: sn.jitter_ms,
                            loss_short: sn.loss_short, loss_long: sn.loss_long,
                            capacity_mbps: adj.capacity_mbps, residual_mbps: residual,
                            effective_mtu: eff_mtu, mtu_verified: mtu_ver,
                            // Local truth, not the originated flag: the congestion guard needs to see the silence.
                            link_down: prev_down_peers.contains(&adj.peer_id) || silent_down_peers.contains(&adj.peer_id),
                        });
                        local_entries.push(EdgeLsaEntry {
                            peer_id: adj.peer_id, flags, peer_epoch: sn.peer_epoch,
                            raw_offset_ns: sn.raw_offset_ns, baseline_offset_ns: sn.baseline_offset_ns,
                            p95_offset_ns: sn.p95_offset_ns,
                            jitter_us: (sn.jitter_ms * 1000.0).round().clamp(0.0, u32::MAX as f64) as u32,
                            loss_long_ppm: (sn.loss_long * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32,
                            loss_short_ppm: (sn.loss_short * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32,
                            capacity_mbps_x10: (adj.capacity_mbps * 10.0).round().clamp(0.0, u16::MAX as f64) as u16,
                            residual_mbps_x10: (residual * 10.0).round().clamp(0.0, u16::MAX as f64) as u16,
                            effective_mtu: eff_mtu,
                            attr_gen16: flex_rt.local_attr_gen16(&cfg),
                            indep_rtt_us: sn.indep_rtt_ns.map(|ns| (ns / 1000).clamp(0, u32::MAX as i64) as u32).unwrap_or(0),
                        });
                    }

                    for (origin, e, ext) in lsa_db.all_entries_extrapolated(now_ns) {
                        let key = EdgeKey::new(e.peer_id, origin);
                        if key.dst == cfg.probe.node_id { continue; }
                        if let Some(known_ep) = lsa_db.current_epoch(e.peer_id) {
                            if e.peer_epoch < known_ep { continue; }
                        }
                        if key.src == cfg.probe.node_id {
                            if let Some(&prev) = prev_remote_raw.get(&key) {
                                tick_deltas.insert(key, ext.raw_offset_ns.saturating_sub(prev));
                            }
                            prev_remote_raw.insert(key, ext.raw_offset_ns);
                        }
                        if e.indep_rtt_us > 0 {
                            indep_rtts.entry(key).or_insert((e.indep_rtt_us as i64).saturating_mul(1000));
                        }
                        observations.entry(key).or_insert(DirectedObservation {
                            raw_offset_ns: ext.raw_offset_ns, baseline_offset_ns: ext.baseline_offset_ns,
                            p95_offset_ns: ext.p95_offset_ns, jitter_ms: e.jitter_us as f64 / 1000.0,
                            loss_short: e.loss_short_ppm as f64 / 1_000_000.0,
                            loss_long: e.loss_long_ppm as f64 / 1_000_000.0,
                            capacity_mbps: e.capacity_mbps_x10 as f64 / 10.0,
                            residual_mbps: e.residual_mbps_x10 as f64 / 10.0,
                            effective_mtu: e.effective_mtu,
                            mtu_verified: (e.flags & LSA_FLAG_MTU_VERIFIED) != 0,
                            link_down: (e.flags & LSA_FLAG_LINK_DOWN) != 0,
                        });
                    }
                    // Immutable from here on; the compute thread may share them.
                    let mut observations = Arc::new(observations);
                    let mut indep_rtts = Arc::new(indep_rtts);

                    if detect_clock_step_on_node(cfg.probe.node_id, &tick_deltas) {
                        if let Ok(new_ep) = generate_boot_epoch() {
                            boot_epoch = new_ep.max(boot_epoch + 1);
                            pqk_rt.set_boot_epoch(boot_epoch);
                            identity_rt.on_local_boot_epoch_bump();
                            identity_rt.reoriginate_on_next_tick();
                            flex_rt.request_reorigination(cfg.probe.node_id, boot_epoch);
                            for st in incoming.values_mut() { st.reset_filters(); }
                            if !pending_reset_nodes.contains(&cfg.probe.node_id) {
                                pending_reset_nodes.push(cfg.probe.node_id);
                            }
                            *counters.clock_event_resets.entry(cfg.probe.node_id).or_insert(0) += 1;
                        }
                    }

                    last_local_entries = local_entries.clone();
                    // v0.5.0 PR 2: Origination rate-limiting + dequantized thresholds + urgent exemptions.
                    let now_ms = now_ns.max(0) as u64 / 1_000_000;
                    let lsa_change = classify_lsa_change(&last_sent_entries, &local_entries);
                    let effective_lsa_refresh_s = cfg.lsa_full_refresh_s.min((cfg.probe.lsa_ttl_s / 2).max(1));
                    let need_refresh = startup_ticks.saturating_sub(last_lsa_sec) >= effective_lsa_refresh_s;
                    let mut effective_lsa_class = if any_newly_down {
                        LsaChangeClass::UrgentDown
                    } else {
                        lsa_change
                    };
                    // Withdraw an urgent down flag now instead of at the next refresh. Topology is
                    // exempt from damping, so both wire epochs send a full EdgeLsa.
                    if urgent_flag_retracted(&urgent_flagged, &local_entries)
                        && (effective_lsa_class as u8) < (LsaChangeClass::Topology as u8)
                    {
                        effective_lsa_class = LsaChangeClass::Topology;
                    }
                    // P1-5: In V2 epoch flood full EdgeLsa; in V3 epoch exempt urgent classes
                    // (UrgentDown, UrgentDelay, Topology, AttrGen, RelayHealth, MtuDecrease) still
                    // emit immediate v3-wrapped EdgeLsa while steady refreshes use StructureLsa + MetricLsa.
                    let in_v2_epoch = identity_rt.active_epoch() == veer_common::ActiveWireEpoch::V2;
                    if !local_entries.is_empty()
                        && ((in_v2_epoch && (need_refresh || effective_lsa_class != LsaChangeClass::None))
                            || (!in_v2_epoch && effective_lsa_class.is_exempt()))
                    {
                        let trig = if effective_lsa_class.is_exempt() {
                            veer_common::OriginationTrigger::Exempt
                        } else if need_refresh {
                            veer_common::OriginationTrigger::Refresh
                        } else {
                            veer_common::OriginationTrigger::Delta
                        };
                        if lsa_limiter.poll(now_ms, trig).should_send() {
                            match effective_lsa_class {
                                LsaChangeClass::UrgentDown => orig_counters.lsa_urgent_down += 1,
                                LsaChangeClass::UrgentDelay => orig_counters.lsa_urgent_delay += 1,
                                LsaChangeClass::Topology => orig_counters.lsa_topology += 1,
                                LsaChangeClass::AttrGen => orig_counters.lsa_attr_gen += 1,
                                LsaChangeClass::RelayHealth => orig_counters.lsa_relay_health += 1,
                                LsaChangeClass::MtuDecrease => orig_counters.lsa_mtu_decrease += 1,
                                LsaChangeClass::Delta => {
                                    if need_refresh {
                                        orig_counters.lsa_refresh += 1;
                                    } else {
                                        orig_counters.lsa_delta += 1;
                                    }
                                }
                                LsaChangeClass::None => orig_counters.lsa_refresh += 1,
                            }
                            last_lsa_sec = startup_ticks;
                            last_sent_entries = local_entries.clone();
                            urgent_flagged.clear();
                            lsa_seq += 1;
                            match encode_edge_lsa_fragments_with_caps(
                                cfg.probe.node_id, lsa_ttl_cfg, boot_epoch, lsa_seq, lsa_caps, &local_entries, &my_auth_key,
                            ) {
                                Ok(frags) => {
                                    for v2_wire in frags {
                                        let wire = identity_rt.wrap_origin_flood_v2(v2_wire, base_lsa_caps);
                                        for adj in &cfg.probe.adjacencies {
                                            send_control_to_peer(cfg.probe.node_id, adj, &adj_sockets, &down_tx_ifaces, &incoming, &edge_tx_db, &active_outbound, &wire, ControlTxPath::Origin, &mut ctrl_counters).await;
                                        }
                                    }
                                    if !in_v2_epoch && effective_lsa_class.is_exempt() {
                                        identity_rt.record_exempt_metric_anchor(&local_entries, now_ms / 1000);
                                    }
                                }
                                Err(_) => lsa_encode_errors += 1,
                            }
                        }
                    }

                    // Refresh RelayView on sec_tick only when LsaDb gen or local health changed (H9).
                    relay_view.rebuild_if_changed(cfg.probe.node_id, &last_sent_entries, &lsa_db);

                    // Regime A (A2/A3/A7): When active wire epoch is V3, emit reliable StructureLsa
                    // (with per-adj uA + caps16), drift-extrapolated MetricLsa, StructureAck
                    // retransmits (2*RTT + 50 ms), and periodic 30 s per-adjacency Csnp summaries.
                    if identity_rt.active_epoch() == veer_common::ActiveWireEpoch::V3 {
                        if let Some((sp, s_wire)) = identity_rt.maybe_build_structure_lsa(
                            &cfg,
                            &local_entries,
                            flex_rt.local_attr_gen16(&cfg),
                            lsa_ttl_cfg,
                            boot_epoch,
                            base_lsa_caps,
                            mono_s,
                            now_ns,
                        ) {
                            let s_wire_arc: std::sync::Arc<[u8]> =
                                std::sync::Arc::from(s_wire.as_slice());
                            for adj in &cfg.probe.adjacencies {
                                send_control_to_peer(
                                    cfg.probe.node_id,
                                    adj,
                                    &adj_sockets,
                                    &down_tx_ifaces,
                                    &incoming,
                                    &edge_tx_db,
                                    &active_outbound,
                                    &s_wire,
                                    ControlTxPath::Origin,
                                    &mut ctrl_counters,
                                )
                                .await;
                                let rtt_ms = incoming
                                    .get(&(adj.peer_id, TransportId::PRIMARY))
                                    .and_then(|s| s.indep_rtt_ms())
                                    .unwrap_or(50.0);
                                identity_rt.structure_db.track_pending_ack(
                                    adj.peer_id,
                                    sp.origin,
                                    sp.boot_epoch,
                                    sp.seq,
                                    std::sync::Arc::clone(&s_wire_arc),
                                    rtt_ms,
                                    now_ns,
                                );
                            }
                        }
                        let m_wires = identity_rt.maybe_build_metric_lsa(
                            &cfg,
                            &local_entries,
                            lsa_ttl_cfg,
                            boot_epoch,
                            &mut lsa_seq,
                            base_lsa_caps,
                            mono_s,
                            now_ms,
                            &mut lsa_limiter,
                            false,
                        );
                        if !m_wires.is_empty() {
                            // P2-6: Keep last_sent_entries fresh in V3 so RelayView local health stays current.
                            last_sent_entries = local_entries.clone();
                        }
                        for m_wire in m_wires {
                            for adj in &cfg.probe.adjacencies {
                                send_control_to_peer(
                                    cfg.probe.node_id,
                                    adj,
                                    &adj_sockets,
                                    &down_tx_ifaces,
                                    &incoming,
                                    &edge_tx_db,
                                    &active_outbound,
                                    &m_wire,
                                    ControlTxPath::Origin,
                                    &mut ctrl_counters,
                                )
                                .await;
                            }
                        }
                        let retransmits = identity_rt.structure_db.poll_retransmits(now_ns, |pid| {
                            incoming
                                .get(&(pid, TransportId::PRIMARY))
                                .and_then(|s| s.indep_rtt_ms())
                                .unwrap_or(50.0)
                        });
                        for (pid, r_wire) in retransmits {
                            if let Some(adj) = adj_map.get(&pid) {
                                send_control_to_peer(
                                    cfg.probe.node_id,
                                    adj,
                                    &adj_sockets,
                                    &down_tx_ifaces,
                                    &incoming,
                                    &edge_tx_db,
                                    &active_outbound,
                                    &r_wire,
                                    ControlTxPath::Relay,
                                    &mut ctrl_counters,
                                )
                                .await;
                            }
                        }
                        let peer_ids: Vec<NodeId> = cfg.probe.adjacencies.iter().map(|a| a.peer_id).collect();
                        for (pid, c_wire) in identity_rt.maybe_build_periodic_csnps(
                            &peer_ids,
                            boot_epoch,
                            base_lsa_caps,
                            mono_s,
                        ) {
                            if let Some(adj) = adj_map.get(&pid) {
                                send_control_to_peer(
                                    cfg.probe.node_id,
                                    adj,
                                    &adj_sockets,
                                    &down_tx_ifaces,
                                    &incoming,
                                    &edge_tx_db,
                                    &active_outbound,
                                    &c_wire,
                                    ControlTxPath::Origin,
                                    &mut ctrl_counters,
                                )
                                .await;
                            }
                        }
                    }

                    // v0.4.0 PR 2 + v0.5.0 PR 2: Emit MsgType 9 (EdgeTransport) ONLY to capability-advertising
                    // peers with dequantized loss thresholds, origination damping, and urgent exemptions.
                    let local_tx_entries = tx_tracker.build_local_edge_transport_entries(
                        &cfg.probe.adjacencies,
                        &incoming,
                        &mtu_states,
                        &down_tx_ifaces,
                        now_ns,
                        ttl_ns,
                    );
                    last_local_tx_entries = local_tx_entries.clone();
                    let tx_change = EdgeTransportDb::classify_change(
                        &last_sent_tx_entries,
                        &local_tx_entries,
                    );
                    let tx_need_refresh =
                        startup_ticks.saturating_sub(last_edge_tx_sec) >= effective_lsa_refresh_s;
                    let effective_tx_class = if any_newly_down {
                        EdgeTxChangeClass::UrgentDown
                    } else {
                        tx_change
                    };
                    if !local_tx_entries.is_empty() && (tx_need_refresh || effective_tx_class != EdgeTxChangeClass::None) {
                        let tx_trig = if effective_tx_class.is_exempt() {
                            veer_common::OriginationTrigger::Exempt
                        } else if tx_need_refresh {
                            veer_common::OriginationTrigger::Refresh
                        } else {
                            veer_common::OriginationTrigger::Delta
                        };
                        if edge_tx_limiter.poll(now_ms, tx_trig).should_send() {
                            match effective_tx_class {
                                EdgeTxChangeClass::UrgentDown => orig_counters.tx_urgent_down += 1,
                                EdgeTxChangeClass::Topology => orig_counters.tx_topology += 1,
                                EdgeTxChangeClass::TxState => orig_counters.tx_state += 1,
                                EdgeTxChangeClass::Delta => {
                                    if tx_need_refresh {
                                        orig_counters.tx_refresh += 1;
                                    } else {
                                        orig_counters.tx_delta += 1;
                                    }
                                }
                                EdgeTxChangeClass::None => orig_counters.tx_refresh += 1,
                            }
                            last_edge_tx_sec = startup_ticks;
                            last_sent_tx_entries = local_tx_entries.clone();
                            flood_edge_transport(
                                &cfg, &local_tx_entries, &mut edge_tx_db, &identity_rt, &lsa_db,
                                &adj_sockets, &down_tx_ifaces, &incoming, &active_outbound,
                                lsa_ttl_cfg, boot_epoch, base_lsa_caps, &my_auth_key,
                                &mut ctrl_counters,
                            )
                            .await;
                        }
                    }
                    let transport_adjustments = edge_tx_db.build_cspf_adjustments(
                        cfg.probe.node_id,
                        &local_tx_entries,
                        &active_outbound,
                    );

                    let t_gauge_start = Instant::now();
                    let long_silent_thr_ns = probe_silent_thr_ns.saturating_mul(2).max(2_000_000_000);
                    let hard_down_now = crate::compute::collect_hard_down_peers(
                        cfg.probe.node_id,
                        &cfg.probe.adjacencies,
                        &lsa_db,
                        &prev_down_peers,
                        &silent_since_ns,
                        now_ns,
                        long_silent_thr_ns,
                    );
                    let mut all_down_now = hard_down_now.clone();
                    for pid in &silent_down_peers { all_down_now.insert(*pid); }
                    let offload_active = compute_tx_opt.is_some();
                    // Regime A (A4/A6): Evaluate mesh-wide caps16 across observed live nodes.
                    let mut live_nodes_set = BTreeSet::new();
                    live_nodes_set.insert(cfg.probe.node_id);
                    for adj in &cfg.probe.adjacencies {
                        live_nodes_set.insert(adj.peer_id);
                    }
                    for ek in observations.keys() {
                        live_nodes_set.insert(ek.src);
                        live_nodes_set.insert(ek.dst);
                    }
                    let live_nodes: Vec<NodeId> = live_nodes_set.into_iter().collect();
                    let mc_enabled_now = cfg.usid_max_containers >= 2
                        && identity_rt.stage0_mc_verified
                        && identity_rt.all_nodes_support_caps16(
                            &live_nodes,
                            base_lsa_caps,
                            veer_common::CAP16_MULTI_CONTAINER,
                        );
                    backend_ctx.max_usid_containers = if mc_enabled_now { 2 } else { 1 };
                    l2_mc_enabled = mc_enabled_now;
                    let use_flex_spt_dag = identity_rt.all_nodes_support_caps16(
                        &live_nodes,
                        base_lsa_caps,
                        veer_common::CAP16_FAD_SEMANTICS_2,
                    );

                    // Judged before the compute job can take the map: the audit needs it either way.
                    let local_uplink_congested_now = crate::compute::detect_local_uplink_congestion_obs(
                        &observations,
                        cfg.probe.node_id,
                        &hard_down_now,
                        &silent_down_peers,
                    );
                    if let Some(ref ctx_tx) = compute_tx_opt {
                        // Flex-Algo planning reads both maps again later in this tick.
                        let flex_reads = !cfg.flex_algos.is_empty();
                        let obs_for_req = crate::compute::hand_off(&mut observations, flex_reads);
                        let rtts_for_req = crate::compute::hand_off(&mut indep_rtts, flex_reads);
                        let policy_specs: Vec<_> = if effective_mode == ExecutionMode::Observe {
                            Vec::new()
                        } else {
                            policies
                                .iter()
                                .enumerate()
                                .map(|(pidx, p)| {
                                    let mh = veer_dataplane::effective_max_hops(
                                        p.rule.backend.unwrap_or(cfg.default_backend),
                                        mc_enabled_now,
                                    );
                                    let req_mtu = crate::compute::required_underlay_mtu_for_policy(
                                        &p.rule,
                                        cfg.default_backend,
                                    );
                                    let active_h = if effective_mode == ExecutionMode::Simulate {
                                        shadow_planner.active_hops(pidx)
                                    } else {
                                        p.sm.active.as_ref().map(|a| a.hops.clone())
                                    };
                                    (
                                        pidx,
                                        p.rule.endpoint,
                                        p.rule.objective,
                                        mh,
                                        p.rule.max_loss_ratio,
                                        p.rule.min_capacity_mbps,
                                        p.rule.low_capacity_penalty_ms,
                                        p.rule.use_residual_bw,
                                        req_mtu,
                                        active_h,
                                        p.backup.as_ref().map(|b| b.hops.clone()),
                                    )
                                })
                                .collect()
                        };
                        let req = ComputeReq {
                            topology_gen,
                            stats_tick_gen,
                            now_ns,
                            my_id: cfg.probe.node_id,
                            reset_nodes: std::mem::take(&mut pending_reset_nodes),
                            admin_down: hard_down_now.clone(),
                            silent_down: silent_down_peers.clone(),
                            observations: obs_for_req,
                            indep_rtts: rtts_for_req,
                            transport_adjustments: transport_adjustments.clone(),
                            local_out_util: last_local_out_util.clone(),
                            policy_specs,
                            hyst_abs_ms: cfg.hysteresis_abs_ms,
                            hyst_rtt_pct: cfg.hysteresis_rtt_pct,
                        };
                        match ctx_tx.try_send(req) {
                            Ok(()) => compute_retry.sent(),
                            Err(std::sync::mpsc::TrySendError::Full(r)) => {
                                pending_reset_nodes = r.reset_nodes;
                                compute_offload_drops += 1;
                            }
                            Err(std::sync::mpsc::TrySendError::Disconnected(r)) => {
                                pending_reset_nodes = r.reset_nodes;
                                eprintln!("WARN veer-compute worker disconnected; falling back to inline compute");
                                compute_tx_opt = None;
                                compute_rx_opt = None;
                            }
                        }
                    } else {
                        for nid in pending_reset_nodes.drain(..) {
                            inline_warm.reset_node_history(nid);
                        }
                        let inline_solution = if local_uplink_congested_now {
                            let masked_obs = crate::compute::mask_local_congestion_down_obs(
                                &observations,
                                cfg.probe.node_id,
                                &hard_down_now,
                            );
                            solve_gauge_warm_at(&masked_obs, &indep_rtts, &mut inline_warm, now_ns)
                        } else {
                            solve_gauge_warm_at(&observations, &indep_rtts, &mut inline_warm, now_ns)
                        };
                        last_graph = if let Some(ref sol) = inline_solution {
                            if sol.negative_cycle_detected { counters.cycle_inconsistencies += 1; }
                            if sol.negative_cycle_raw_detected { counters.cycle_inconsistencies_raw += 1; }
                            crate::compute::build_cspf_graph(
                                sol,
                                &transport_adjustments,
                                cfg.probe.node_id,
                                &hard_down_now,
                                &silent_down_peers,
                                local_uplink_congested_now,
                            )
                        } else {
                            TopologyGraph::new()
                        };
                        last_solution = inline_solution.map(Arc::new);
                        timings_us.gauge = t_gauge_start.elapsed().as_micros() as u64;
                    }
                    let t_nl_start = Instant::now();

                    // Startup convergence gate (Mythos C3): protect pre-existing kernel routes until
                    // all adjacencies verify MTU (or 8s grace expires).
                    let all_mtus_verified = cfg
                        .probe
                        .adjacencies
                        .iter()
                        .all(|a| mtu_states[&(a.peer_id, TransportId::PRIMARY)].verified);
                    let converged = all_mtus_verified || startup_ticks >= 8;

                    // Orphan route, rule, and nexthop cleanup once converged (Apply mode only)!
                    // (Locator routes are repaired on startup and down->up transitions, not clobbered every 10 s.)
                    if allow_writes && converged && !reconciled_orphans {
                        reconciled_orphans = true;
                        reconcile_startup_orphans(&mut programmer, &boot_snap, &startup_desired);
                    }

                    // Periodic 10s dataplane audit & self-healing (Apply) or live read-only diff dump (Simulate).
                    let kernel_snapshot = if effective_mode == ExecutionMode::Simulate
                        || (allow_writes && startup_ticks.is_multiple_of(10))
                    {
                        programmer.dump_managed_v4_routes().ok()
                    } else {
                        None
                    };

                    let mut path_snaps = Vec::with_capacity(policies.len());
                    let (reopt_graph_inline_opt, self_load_comp_inline) = if !offload_active {
                        build_reopt_cspf_graph_opt(
                            &last_graph,
                            last_solution.as_deref(),
                            &transport_adjustments,
                            cfg.probe.node_id,
                            &last_local_out_util,
                            !policies.is_empty(),
                        )
                    } else {
                        (None, 0)
                    };
                    let reopt_graph_inline_ref = reopt_graph_inline_opt.as_ref().unwrap_or(&last_graph);
                    if !offload_active {
                        last_self_load_compensated_edges = self_load_comp_inline as u64;
                    }
                    let any_first_hop_busy_inline = last_local_out_util
                        .values()
                        .any(|&u| u >= SELF_LOAD_UTIL_JITTER_THR);
                    // Opus W4 P2-20: Build DenseGraph + SingleSourceCache ONCE per tick for inline/Simulate paths.
                    let mut inline_caches = SolveCaches::default();
                    for (pidx, p) in policies.iter_mut().enumerate() {
                        let kind = p.rule.backend.unwrap_or(cfg.default_backend);
                        let backend = create_backend(kind);
                        let max_hops = veer_dataplane::effective_max_hops(kind, mc_enabled_now);

                        if effective_mode == ExecutionMode::Observe {
                            path_snaps.push(PolicyPathSnapshot {
                                name: p.rule.name.clone(), endpoint: p.rule.endpoint.get(), color: p.rule.color.0,
                                table_id: p.rule.table_id, dst_prefix: p.rule.dst_prefix.clone(),
                                backend: kind.as_str().to_string(), active_hops: vec![], backup_hops: vec![],
                                active_cost_ms: 0.0, route_mtu: 0, inner_mtu: 0,
                                summary: "observe mode (dataplane writes disabled)".to_string(),
                                switches: 0, runtime_switches: 0, frozen: false, degraded: false, in_sync: true, using_backup: false,
                            });
                            continue;
                        }

                        if effective_mode == ExecutionMode::Simulate {
                            if p.rule.objective == ObjectiveKind::FlexAlgo {
                                if let Some(aid) = p.rule.flex_algo {
                                    let ready = last_flex_snaps.iter().any(|s| {
                                        s.algo == aid
                                            && s.capability_ready
                                            && s.participants.contains(&p.rule.endpoint.get())
                                    });
                                    if ready {
                                        if let Some(fa) = cfg.flex_algos.iter().find(|f| f.algo == aid) {
                                            // Opus W4 P1-3: Match live Apply by honoring `fa.min_link_mtu` in Simulate too.
                                            let min_mtu = fa.min_link_mtu.unwrap_or_else(|| {
                                                cfg.probe
                                                    .adjacencies
                                                    .iter()
                                                    .map(|a| {
                                                        mtu_states
                                                            .get(&(a.peer_id, TransportId::PRIMARY))
                                                            .filter(|m| m.verified)
                                                            .map(|m| m.effective_mtu)
                                                            .unwrap_or(a.configured_mtu)
                                                    })
                                                    .min()
                                                    .unwrap_or(1420)
                                            });
                                            shadow_planner.step_flex_policy(pidx, &cfg, &backend_ctx, fa, min_mtu);
                                        }
                                    }
                                }
                            } else if !offload_active {
                                let req_mtu = crate::compute::required_underlay_mtu_for_policy(
                                    &p.rule,
                                    cfg.default_backend,
                                );
                                let sim_active_hops = shadow_planner.active_hops(pidx);
                                let failover_emergency = sim_active_hops.as_deref().is_some_and(|h| {
                                    h.windows(2).any(|w| {
                                        last_graph.edges.get(&EdgeKey::new(w[0], w[1])).is_none_or(|e| {
                                            e.link_down || (req_mtu > 0 && (if e.mtu_verified { e.effective_mtu } else { 1280 }) < req_mtu)
                                        })
                                    })
                                });
                                let params = SolveParams::for_rule(
                                    cfg.probe.node_id,
                                    &p.rule,
                                    max_hops,
                                    req_mtu,
                                    failover_emergency || sim_active_hops.is_none(),
                                );
                                let (cand, degraded) = match solve_policy(
                                    &last_graph,
                                    reopt_graph_inline_opt.as_ref(),
                                    last_solution.as_deref(),
                                    sim_active_hops.as_deref(),
                                    failover_emergency,
                                    &mut inline_caches,
                                    &params,
                                )
                                .1
                                {
                                    Some(s) => (Some(s.primary), s.degraded),
                                    None => (None, true),
                                };
                                let effective_down_now = if local_uplink_congested_now {
                                    &hard_down_now
                                } else {
                                    &all_down_now
                                };
                                let jitter_bit = confirm_jitter_bit(
                                    cfg.probe.node_id,
                                    pidx,
                                    stats_tick_gen,
                                    any_first_hop_busy_inline,
                                );
                                shadow_planner.step_policy_scoped(
                                    pidx,
                                    &cfg,
                                    &backend_ctx,
                                    mono_s,
                                    stats_tick_gen,
                                    &last_graph,
                                    reopt_graph_inline_ref,
                                    last_solution.as_deref(),
                                    effective_down_now,
                                    cand,
                                    degraded,
                                    nf_frozen,
                                    local_uplink_congested_now,
                                    jitter_bit,
                                );
                            }
                            path_snaps.push(PolicyPathSnapshot {
                                name: p.rule.name.clone(), endpoint: p.rule.endpoint.get(), color: p.rule.color.0,
                                table_id: p.rule.table_id, dst_prefix: p.rule.dst_prefix.clone(),
                                backend: kind.as_str().to_string(), active_hops: vec![], backup_hops: vec![],
                                active_cost_ms: 0.0, route_mtu: 0, inner_mtu: 0,
                                summary: "simulate mode (inspect /v1/plan)".to_string(),
                                switches: 0, runtime_switches: 0, frozen: false, degraded: false, in_sync: true, using_backup: false,
                            });
                            continue;
                        }

                        // If pre-existing route exists during cold start, hold off rewriting until converged.
                        if !converged && p.sm.active.is_none() && boot_snap.v4_routes.contains_key(&p.route_key) {
                            path_snaps.push(PolicyPathSnapshot {
                                name: p.rule.name.clone(), endpoint: p.rule.endpoint.get(), color: p.rule.color.0,
                                table_id: p.rule.table_id, dst_prefix: p.rule.dst_prefix.clone(),
                                backend: kind.as_str().to_string(), active_hops: vec![], backup_hops: vec![],
                                active_cost_ms: 0.0, route_mtu: 0, inner_mtu: 0,
                                summary: "preserving pre-existing route during convergence".to_string(),
                                switches: 0, runtime_switches: 0, frozen: true, degraded: false, in_sync: true, using_backup: false,
                            });
                            continue;
                        }

                        // Handle FlexAlgo policies regardless of offload_compute_thread setting.
                        if p.rule.objective == ObjectiveKind::FlexAlgo {
                            p.degraded = false; // Opus W4 P2-1: clear stale degraded flag before MTU re-check.
                            if !nf_frozen {
                                if let Some(aid) = p.rule.flex_algo {
                                    let ready = last_flex_snaps.iter().any(|s| {
                                        s.algo == aid
                                            && s.capability_ready
                                            && s.participants.contains(&p.rule.endpoint.get())
                                    });
                                    if !ready {
                                        p.in_sync = false;
                                    } else if let Some(fa) = cfg.flex_algos.iter().find(|f| f.algo == aid) {
                                        let sf = p.rule.service_func.unwrap_or(cfg.service_func);
                                        let min_mtu = fa.min_link_mtu.unwrap_or_else(|| {
                                            cfg.probe
                                                .adjacencies
                                                .iter()
                                                .map(|a| {
                                                    mtu_states
                                                        .get(&(a.peer_id, TransportId::PRIMARY))
                                                        .filter(|m| m.verified)
                                                        .map(|m| m.effective_mtu)
                                                        .unwrap_or(a.configured_mtu)
                                                })
                                                .min()
                                                .unwrap_or(1420)
                                        });
                                        match veer_dataplane::compile_flex_policy_route(
                                            &backend_ctx, &fa.ula_prefix, p.rule.table_id,
                                            p.route_key.dst, p.route_key.prefix_len, p.rule.endpoint, sf, min_mtu,
                                        ) {
                                            Ok(desired) => {
                                                let changed = p.last_desired.as_ref() != Some(&desired);
                                                let audit_mismatch = kernel_snapshot
                                                    .as_ref()
                                                    .and_then(|ks| programmer.verify_route_in_dump(&desired, ks).err());
                                                if changed || !p.in_sync || audit_mismatch.is_some() {
                                                    if let Some(ref reason) = audit_mismatch {
                                                        eprintln!("AUDIT: self-healing flex policy '{}': {reason}", p.rule.name);
                                                    }
                                                    match programmer.install_route(&desired).and_then(|()| {
                                                        programmer
                                                            .verify_routes_batch(std::slice::from_ref(&desired))
                                                            .into_iter()
                                                            .next()
                                                            .unwrap_or(Ok(()))
                                                    }) {
                                                        Ok(()) => {
                                                            p.last_summary = format!("flex-algo {} -> {}", fa.algo, fa.ula_prefix);
                                                            p.last_route_mtu = desired.route_mtu;
                                                            p.last_inner_mtu = desired.inner_mtu;
                                                            p.last_desired = Some(desired);
                                                            p.note_route_verified();
                                                        }
                                                        Err(e) => {
                                                            apply_errors += 1;
                                                            p.in_sync = false;
                                                            eprintln!("WARN flex policy '{}': {e}", p.rule.name);
                                                        }
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                apply_errors += 1;
                                                p.in_sync = false;
                                                eprintln!("WARN compile flex policy '{}': {e}", p.rule.name);
                                            }
                                        }
                                    }
                                }
                            }
                            sync_route_mtu_below_v6_min(
                                p,
                                &cfg.probe.node_name,
                                kind,
                                &shipper,
                                &mut events,
                                &mut events_gen,
                            );
                            path_snaps.push(PolicyPathSnapshot {
                                name: p.rule.name.clone(),
                                endpoint: p.rule.endpoint.get(),
                                color: p.rule.color.0,
                                table_id: p.rule.table_id,
                                dst_prefix: p.rule.dst_prefix.clone(),
                                backend: kind.as_str().to_string(),
                                active_hops: vec![],
                                backup_hops: vec![],
                                active_cost_ms: 0.0,
                                route_mtu: p.last_route_mtu,
                                inner_mtu: p.last_inner_mtu,
                                summary: p.last_summary.clone(),
                                switches: p.sm.switch_count,
                                runtime_switches: p.runtime_switches,
                                frozen: p.frozen,
                                degraded: p.degraded,
                                in_sync: p.in_sync,
                                using_backup: false,
                            });
                            continue;
                        }

                        // P2-5 + T1-3: When compute is offloaded to `te-compute`, never run inline CSPF here
                        // (even on queue-full drops); only run periodic self-healing + snapshot publication.
                        if offload_active {
                            let audited = audit_active_route(
                                &mut programmer,
                                backend.as_ref(),
                                &backend_ctx,
                                p,
                                &last_graph,
                                if local_uplink_congested_now { &hard_down_now } else { &all_down_now },
                                kernel_snapshot.as_ref(),
                                nf_frozen,
                                &mut apply_errors,
                            );
                            if audited && (kernel_snapshot.is_some() || p.pri_probe_dirty || p.bk_probe_dirty) {
                                let (pri_ok, bk_ok) = sync_probe_tables(&mut programmer, backend.as_ref(), &backend_ctx, p, nf_frozen);
                                if p.pri_probe_dirty && pri_ok {
                                    p.pri_path_gen = p.pri_path_gen.wrapping_add(1);
                                    p.pri_probe_dirty = false;
                                }
                                if p.bk_probe_dirty && bk_ok {
                                    p.bk_path_gen = p.bk_path_gen.wrapping_add(1);
                                    p.bk_probe_dirty = false;
                                }
                            }
                            sync_route_mtu_below_v6_min(
                                p,
                                &cfg.probe.node_name,
                                kind,
                                &shipper,
                                &mut events,
                                &mut events_gen,
                            );
                            path_snaps.push(PolicyPathSnapshot {
                                name: p.rule.name.clone(),
                                endpoint: p.rule.endpoint.get(),
                                color: p.rule.color.0,
                                table_id: p.rule.table_id,
                                dst_prefix: p.rule.dst_prefix.clone(),
                                backend: kind.as_str().to_string(),
                                active_hops: p.sm.active.as_ref().map(|a| a.hops.iter().map(|h| h.get()).collect()).unwrap_or_default(),
                                backup_hops: p.backup.as_ref().map(|b| b.hops.iter().map(|h| h.get()).collect()).unwrap_or_default(),
                                active_cost_ms: p.sm.active.as_ref().map(|a| a.cost_ms).unwrap_or(0.0),
                                route_mtu: p.last_route_mtu,
                                inner_mtu: p.last_inner_mtu,
                                summary: p.last_summary.clone(),
                                switches: p.sm.switch_count,
                                runtime_switches: p.runtime_switches,
                                frozen: p.frozen,
                                degraded: p.degraded,
                                in_sync: p.in_sync,
                                using_backup: p.using_backup,
                            });
                            continue;
                        }

                        // Compute candidate using fixed solvers (C1, M1, M2).
                        let effective_down_now = if local_uplink_congested_now {
                            &hard_down_now
                        } else {
                            &all_down_now
                        };
                        let req_mtu = crate::compute::required_underlay_mtu_for_policy(
                            &p.rule,
                            cfg.default_backend,
                        );
                        let cap_pen = soft_cap_penalty_for_objective(
                            p.rule.objective,
                            p.rule.min_capacity_mbps,
                            p.rule.low_capacity_penalty_ms,
                        );
                        let (cur_valid, cur_cost, cur_bw) = match &p.sm.active {
                            Some(cur) => match eval_path_in_graph_pen(cur, &last_graph, effective_down_now, p.rule.use_residual_bw, req_mtu, cap_pen) {
                                Some((base_c, base_bw)) => {
                                    let (c, bw) = eval_path_in_graph_pen(
                                        cur,
                                        reopt_graph_inline_ref,
                                        effective_down_now,
                                        p.rule.use_residual_bw,
                                        req_mtu,
                                        cap_pen,
                                    )
                                    .unwrap_or((base_c, base_bw));
                                    (true, Some(c), Some(bw))
                                }
                                None => (false, None, None),
                            },
                            None => (true, None, None),
                        };

                        let failover_emergency = !cur_valid;
                        let params = SolveParams::for_rule(
                            cfg.probe.node_id,
                            &p.rule,
                            max_hops,
                            req_mtu,
                            failover_emergency || p.sm.active.is_none(),
                        );
                        let (sg, solved) = solve_policy(
                            &last_graph,
                            reopt_graph_inline_opt.as_ref(),
                            last_solution.as_deref(),
                            p.sm.active.as_ref().map(|a| a.hops.as_slice()),
                            failover_emergency,
                            &mut inline_caches,
                            &params,
                        );
                        let (cand, new_pri_slot, new_backup, degraded) = match solved {
                            Some(pair) if p.rule.objective == ObjectiveKind::DisjointPair => {
                                let stable_bk = crate::compute::stabilize_backup_slot_path_pen(
                                    &last_graph,
                                    sg,
                                    &pair.primary.hops,
                                    p.backup.as_ref().map(|b| b.hops.as_slice()),
                                    pair.backup,
                                    max_hops,
                                    pair.node_disjoint,
                                    req_mtu,
                                    p.rule.max_loss_ratio,
                                    cfg.hysteresis_abs_ms,
                                    cfg.hysteresis_rtt_pct,
                                    cap_pen,
                                    pair.backup_from_base,
                                );
                                let deg = stable_bk.is_none()
                                    || !crate::compute::path_within_loss(
                                        sg,
                                        &pair.primary,
                                        p.rule.max_loss_ratio,
                                    );
                                // A path being left is not one for slot 0 to watch.
                                let (pri_slot, bk_slot) = crate::compute::align_color30_sbfd_slots(
                                    p.sm.active.as_ref().filter(|_| cur_valid).cloned(),
                                    Some(pair.primary.clone()),
                                    stable_bk,
                                );
                                (Some(pair.primary), pri_slot, bk_slot, deg)
                            }
                            Some(s) => (Some(s.primary), None, None, s.degraded),
                            None => (None, None, None, true),
                        };
                        let mtu_infeasible_only = req_mtu > 0 && cand.is_none() && {
                            let (dg_b, cc_b) = inline_caches.base(&last_graph);
                            solve_color10_cached_mtu(
                                &last_graph, dg_b, cc_b, cfg.probe.node_id, p.rule.endpoint,
                                max_hops, 1.0, true, 0,
                            )
                            .is_some()
                        };
                        let cand_found = cand.is_some();
                        let PathChoice { cand, pri_slot: new_pri_slot, bk_slot: new_backup, leave } = steer_color30(
                            p,
                            &PathView {
                                graph: &last_graph,
                                reopt_graph: reopt_graph_inline_ref,
                                c_nodes: scoped_nodes(&last_solution),
                                params: &SolveParams { emergency: true, ..params },
                                down: effective_down_now,
                                active: p.sm.active.as_ref(),
                                cur_valid,
                                cur_cost,
                                hyst_abs_ms: cfg.hysteresis_abs_ms,
                                hyst_rtt_pct: cfg.hysteresis_rtt_pct,
                                congested: local_uplink_congested_now,
                            },
                            now_ns.max(0) as u64,
                            sbfd_bk_timeout_ns(&cfg),
                            cand,
                            new_pri_slot,
                            new_backup,
                        );
                        // P1-6 + Gate W1 P1-2: Compare ONLY `.hops` and sync probe tables BEFORE
                        // publishing path_gen so S-BFD never probes stale tables or arms on old routes.
                        let pri_changed =
                            new_pri_slot.as_ref().map(|x| &x.hops) != p.primary_slot_path.as_ref().map(|x| &x.hops);
                        let bk_changed =
                            new_backup.as_ref().map(|x| &x.hops) != p.backup.as_ref().map(|x| &x.hops);
                        p.primary_slot_path = new_pri_slot;
                        p.backup = new_backup;
                        if allow_writes && (pri_changed || bk_changed || p.pri_probe_dirty || p.bk_probe_dirty) {
                            let (pri_ok, bk_ok) = if !nf_frozen {
                                sync_probe_tables(&mut programmer, backend.as_ref(), &backend_ctx, p, nf_frozen)
                            } else {
                                (false, false)
                            };
                            if pri_changed || p.pri_probe_dirty {
                                if pri_ok {
                                    p.pri_path_gen = p.pri_path_gen.wrapping_add(1);
                                    p.pri_probe_dirty = false;
                                } else {
                                    p.pri_probe_dirty = true;
                                }
                            }
                            if bk_changed || p.bk_probe_dirty {
                                if bk_ok {
                                    p.bk_path_gen = p.bk_path_gen.wrapping_add(1);
                                    p.bk_probe_dirty = false;
                                } else {
                                    p.bk_probe_dirty = true;
                                }
                            }
                        }
                        p.degraded = degraded;
                        p.refresh_using_backup();
                        sync_policy_mtu_infeasible(
                            p,
                            &cfg.probe.node_name,
                            kind,
                            req_mtu,
                            mtu_infeasible_only,
                            cand_found,
                            &shipper,
                            &mut events,
                            &mut events_gen,
                        );

                        // Two-phase commit: propose does NOT mutate `p.sm.active`!
                        let old_hops: Vec<u16> = p.sm.active.as_ref().map(|a| a.hops.iter().map(|h| h.get()).collect()).unwrap_or_default();
                        let cur_exc_ms = p.sm.active.as_ref().and_then(|cur| eval_path_excursion_ms(cur, last_solution.as_deref()));
                        let neg_frozen = is_policy_neg_frozen(
                            last_solution.as_deref(),
                            last_graph.negative_cycle,
                            p.sm.active.as_ref().map(|a| a.hops.as_slice()),
                        );
                        let jitter_bit = confirm_jitter_bit(
                            cfg.probe.node_id,
                            pidx,
                            stats_tick_gen,
                            any_first_hop_busy_inline,
                        );
                        let held = !fi_no_restart_hold
                            && sbfd_restart_hold(
                                p, cand.as_ref(), &boot_snap.v4_routes, &backend_ctx,
                                cfg.default_backend, |dev| programmer.ifindex(dev).ok(),
                                now_ns.max(0) as u64, pri_timeout_ns, sbfd_bk_timeout_ns(&cfg),
                                restart_hold_end_ns,
                            );
                        p.sm.set_loss_escape(crate::compute::loss_escape_due(
                            &last_graph, p.sm.active.as_ref(), cur_valid, cand.as_ref(),
                            p.rule.max_loss_ratio,
                        ));
                        let proposal = propose_steered(
                            &mut p.sm, held, leave, mono_s, p.rule.objective, cand, cur_valid,
                            cur_cost, cur_bw,
                            neg_frozen || nf_frozen || local_uplink_congested_now,
                            cur_exc_ms, Some(stats_tick_gen), jitter_bit,
                        );

                        match proposal {
                            Proposal::Install { path: chosen, reason, is_failover, live_old_cost_ms } => {
                                if nf_frozen {
                                    p.frozen = true;
                                } else if let Ok(desired) = compile_policy_route(backend.as_ref(), &backend_ctx, &p.rule, p.rule.table_id, p.route_key.dst, p.route_key.prefix_len, &chosen) {
                                    let install_start_ns = mono_raw_ns().max(0) as u64;
                                    match programmer.install_route(&desired) {
                                        Ok(()) => match programmer
                                            .verify_routes_batch(std::slice::from_ref(&desired))
                                            .into_iter()
                                            .next()
                                            .unwrap_or(Ok(()))
                                        {
                                            Ok(()) => {
                                                // Sync fixed primary/backup probe tables (never follows active!).
                                                sync_probe_tables(&mut programmer, backend.as_ref(), &backend_ctx, p, nf_frozen);
                                                // Commit ONLY after install + verify succeed (2PC!).
                                                let old_summary = p.last_summary.clone();
                                                let new_summary = backend.human_summary(&desired);
                                                p.sm.commit_install(mono_s, chosen.clone(), is_failover);
                                                p.last_summary = new_summary.clone();
                                                p.last_route_mtu = desired.route_mtu;
                                                p.last_inner_mtu = desired.inner_mtu;
                                                p.last_desired = Some(desired);
                                                p.refresh_using_backup();
                                                p.frozen = false;
                                                p.note_route_verified();
                                                if reason != "initial" {
                                                    p.runtime_switches += 1;
                                                }
                                                eprintln!("POLICY '{}' ({}) [{}]: {}", p.rule.name, kind.as_str(), reason, p.last_summary);
                                                let install_ms = Some(
                                                    mono_raw_ns()
                                                        .max(0)
                                                        .saturating_sub(install_start_ns as i64)
                                                        as f64
                                                        / 1_000_000.0,
                                                );
                                                let ev = TeEvent {
                                                    ts_unix_ms: now_unix_ms(),
                                                    node: cfg.probe.node_name.clone(),
                                                    policy: p.rule.name.clone(),
                                                    color: p.rule.color.0,
                                                    backend: kind.as_str().to_string(),
                                                    reason,
                                                    old_hops,
                                                    new_hops: chosen.hops.iter().map(|h| h.get()).collect(),
                                                    old_summary,
                                                    new_summary,
                                                    old_cost_ms: live_old_cost_ms,
                                                    new_cost_ms: chosen.cost_ms,
                                                    proof_age_ms: None,
                                                    evidence_wait_ms: None,
                                                    install_ms,
                                                    detection_ms: None,
                                                    primary_replies_during_evidence_wait: None,
                                                };
                                                shipper.try_ship(ev.clone());
                                                events.push_back(ev);
                                                while events.len() > 64 { events.pop_front(); }
                                                events_gen = events_gen.wrapping_add(1);
                                            }
                                            Err(ve) => {
                                                verify_errors += 1;
                                                p.in_sync = false;
                                                eprintln!("ERROR verify '{}': {ve}", p.rule.name);
                                            }
                                        },
                                        Err(e) => {
                                            apply_errors += 1;
                                            p.in_sync = false;
                                            eprintln!("ERROR install '{}': {e}", p.rule.name);
                                        }
                                    }
                                } else {
                                    apply_errors += 1;
                                    p.in_sync = false;
                                }
                            }
                            Proposal::Frozen(_) => {
                                p.frozen = true;
                                // The freeze holds the path, not a rewrite that is due: the
                                // committed route goes back now, under the audit's guards.
                                if p.route_rewrite_due {
                                    audit_active_route(
                                        &mut programmer,
                                        backend.as_ref(),
                                        &backend_ctx,
                                        p,
                                        &last_graph,
                                        effective_down_now,
                                        kernel_snapshot.as_ref(),
                                        nf_frozen,
                                        &mut apply_errors,
                                    );
                                }
                            }
                            Proposal::NoChange => {
                                p.frozen = false;
                                let audited = audit_active_route(
                                    &mut programmer,
                                    backend.as_ref(),
                                    &backend_ctx,
                                    p,
                                    &last_graph,
                                    effective_down_now,
                                    kernel_snapshot.as_ref(),
                                    nf_frozen,
                                    &mut apply_errors,
                                );
                                // Keep Color 30 fixed primary/backup probe tables synced on periodic audit.
                                if audited && (kernel_snapshot.is_some() || p.pri_probe_dirty || p.bk_probe_dirty) {
                                    let (pri_ok, bk_ok) = sync_probe_tables(&mut programmer, backend.as_ref(), &backend_ctx, p, nf_frozen);
                                    if p.pri_probe_dirty && pri_ok {
                                        p.pri_path_gen = p.pri_path_gen.wrapping_add(1);
                                        p.pri_probe_dirty = false;
                                    }
                                    if p.bk_probe_dirty && bk_ok {
                                        p.bk_path_gen = p.bk_path_gen.wrapping_add(1);
                                        p.bk_probe_dirty = false;
                                    }
                                }
                            }
                        }

                        sync_route_mtu_below_v6_min(
                            p,
                            &cfg.probe.node_name,
                            kind,
                            &shipper,
                            &mut events,
                            &mut events_gen,
                        );
                        path_snaps.push(PolicyPathSnapshot {
                            name: p.rule.name.clone(),
                            endpoint: p.rule.endpoint.get(),
                            color: p.rule.color.0,
                            table_id: p.rule.table_id,
                            dst_prefix: p.rule.dst_prefix.clone(),
                            backend: kind.as_str().to_string(),
                            active_hops: p.sm.active.as_ref().map(|a| a.hops.iter().map(|h| h.get()).collect()).unwrap_or_default(),
                            backup_hops: p.backup.as_ref().map(|b| b.hops.iter().map(|h| h.get()).collect()).unwrap_or_default(),
                            active_cost_ms: p.sm.active.as_ref().map(|a| a.cost_ms).unwrap_or(0.0),
                            route_mtu: p.last_route_mtu,
                            inner_mtu: p.last_inner_mtu,
                            summary: p.last_summary.clone(),
                            switches: p.sm.switch_count,
                            runtime_switches: p.runtime_switches,
                            frozen: p.frozen,
                            degraded: p.degraded,
                            in_sync: p.in_sync,
                            using_backup: p.using_backup,
                        });
                    }
                    if allow_writes && !offload_active {
                        sync_sbfd_session_plans(&sbfd_handles, &policies, &backend_ctx, &cfg, nf_frozen);
                    }

                    // v0.4.0 PR 3 + Opus P1-2/P1-7: Evaluate & atomically apply live per-peer IPv6
                    // nexthop transport switches (2PC), per-neighbor PLR freeze, and periodic proto 4 repair.
                    let plr_held_peers = flex_rt.plr_held_neighbors(mono_s);
                    if allow_writes && !nf_frozen && !live_tx_selectors.is_empty() {
                        let audit_now = startup_ticks.is_multiple_of(10);
                        if audit_now {
                            locator_repair_errors += ensure_neighbor_locators(&mut programmer, &cfg);
                        }
                        evaluate_and_apply_live_transports(
                            &mut programmer, &cfg, &mut live_tx_selectors, &mut live_tx_in_sync,
                            &mut active_outbound, &edge_tx_db, &tx_tracker, &incoming, &mtu_states,
                            &down_tx_ifaces, last_solution.as_deref(), &plr_held_peers, audit_now, mono_s,
                            &mut events, &shipper, &mut apply_errors, &mut events_gen,
                        );
                    }

                    let mut latest_flex_plans = Vec::new();
                    if !cfg.flex_algos.is_empty() {
                        let mut outgoing_delay_us: BTreeMap<NodeId, i32> = BTreeMap::new();
                        if let Some(ref sol) = last_solution {
                            for adj in &cfg.probe.adjacencies {
                                let ek = EdgeKey::new(cfg.probe.node_id, adj.peer_id);
                                if let Some(e) = sol.edges.get(&ek) {
                                    let active_tx = active_outbound
                                        .get(&adj.peer_id)
                                        .copied()
                                        .unwrap_or(TransportId::PRIMARY);
                                    let active_delta = edge_tx_db.active_outgoing_delta_ms(
                                        cfg.probe.node_id,
                                        adj.peer_id,
                                        active_tx,
                                    );
                                    let eff_delay_ms = (e.baseline_delay_ms + active_delta).max(0.05);
                                    let us = (eff_delay_ms * 1000.0)
                                        .round()
                                        .clamp(i32::MIN as f64 / 2.0, i32::MAX as f64 / 2.0) as i32;
                                    outgoing_delay_us.insert(adj.peer_id, us);
                                }
                            }
                        }
                        let outbound = flex_rt.maybe_build_outbound_packets(
                            &cfg,
                            boot_epoch,
                            &my_auth_key,
                            &outgoing_delay_us,
                            mono_s,
                        );
                        for v2_wire in outbound {
                            let wire = identity_rt.wrap_origin_flood_v2(v2_wire, base_lsa_caps);
                            for adj in &cfg.probe.adjacencies {
                                send_control_to_peer(cfg.probe.node_id, adj, &adj_sockets, &down_tx_ifaces, &incoming, &edge_tx_db, &active_outbound, &wire, ControlTxPath::Origin, &mut ctrl_counters).await;
                            }
                        }
                        let inputs = FlexTickInputs {
                            observations: Arc::clone(&observations),
                            indep_rtts: Arc::clone(&indep_rtts),
                            use_spt_dag: use_flex_spt_dag,
                        };
                        let (flex_plans, flex_snaps) = run_flex_cycle(
                            &mut flex_rt, &mut programmer, &cfg, &mut identity_rt, &lsa_db, &inputs,
                            &prev_down_peers,
                            FlexLinkSets {
                                silent_down: &silent_down_peers,
                                advertised_silent: &advertised_silent,
                                hard_down: &hard_down_now,
                                all_down: &all_down_now,
                            },
                            &active_outbound, &down_tx_ifaces, &incoming, allow_writes, nf_frozen,
                            startup_mono_s, startup_ticks, long_silent_thr_ns, mono_s,
                            &mut flex_ok_algos,
                        );
                        flex_inputs = Some(inputs);
                        latest_flex_plans = flex_plans;
                        last_flex_snaps = flex_snaps;
                    }

                    let mut wg_dev_cache: BTreeMap<String, veer_dataplane::WgDeviceInfo> =
                        BTreeMap::new();
                    if pqk_rt.is_enabled() {
                        if let (Some(id), Some(reg), Some(client)) = (
                            identity_rt.node_identity.as_ref(),
                            identity_rt.registry.as_ref(),
                            wg_client.as_mut(),
                        ) {
                            let now_p = mono_raw_ns().max(0) as u64;
                            pqk_rt.set_boot_epoch(boot_epoch);
                            pqk_rt.poll_wg_devices(client, &mut wg_dev_cache);
                            let pq_out = pqk_rt.tick(now_p, &wg_dev_cache, id, reg, client);
                            send_pqk_batch(&pq_out, pqk_sock_v4.as_ref(), pqk_sock_v6.as_ref())
                                .await;
                        }
                        identity_rt.sync_pq_pair_mac(&pqk_rt, mono_raw_ns());
                    }

                    if cfg.nat_role != NatRole::Disabled {
                        let mut wg_out = Vec::new();
                        if cfg.nat_role == NatRole::StaticPublic {
                            if let Some(ref mut client) = wg_client {
                                wg_out.extend(wg_nat.poll_reflector_observations(
                                    &cfg,
                                    client,
                                    boot_epoch,
                                    &my_auth_key,
                                    mono_s,
                                ));
                            }
                        }
                        let (punch_out, nudge_peers) = wg_nat.evaluate_and_act_with_cache(
                            &cfg,
                            &lsa_db,
                            wg_client.as_mut(),
                            &mut wg_dev_cache,
                            boot_epoch,
                            &my_auth_key,
                            allow_full_wg_ip,
                            allow_writes,
                            mono_s,
                        );
                        wg_out.extend(punch_out);
                        for v2_wire in wg_out {
                            let wire = identity_rt.wrap_origin_flood_v2(v2_wire, base_lsa_caps);
                            for adj in &cfg.probe.adjacencies {
                                send_control_to_peer(
                                    cfg.probe.node_id,
                                    adj,
                                    &adj_sockets,
                                    &down_tx_ifaces,
                                    &incoming,
                                    &edge_tx_db,
                                    &active_outbound,
                                    &wire,
                                    ControlTxPath::Origin,
                                    &mut ctrl_counters,
                                )
                                .await;
                            }
                        }
                        send_wg_nudges(
                            nudge_peers, &adj_map, &adj_sockets, &active_outbound, &mut tx_seq,
                            cfg.probe.node_id, boot_epoch, &my_auth_key, &identity_rt, base_lsa_caps, &mut ctrl_counters, &mut adaptive_ladders, &mut ladder_epoch, &mut incoming,
                        ).await;
                    }

                    timings_us.netlink = t_nl_start.elapsed().as_micros() as u64;
                    let t_ebpf_start = Instant::now();
                    // P0-7: Refresh cached eBPF counters every 5 s via persistent FDs (EbpfReader).
                    if let Some(ref mut reader) = ebpf_reader {
                        if startup_ticks == 1 || startup_ticks.is_multiple_of(5) {
                            match reader.read_all() {
                                Ok((color_stats, oif_raw, end_bpf)) => {
                                    reconcile_sid_filter(&cfg, allow_writes, Some(&mut programmer), &mut sid_filter_problem);
                                    if reader.take_oif_map_reloaded() {
                                        sync_oif_slots(
                                            &mut programmer,
                                            &cfg,
                                            allow_writes,
                                            &mut ebpf_oif_slots_assigned,
                                        );
                                    } else {
                                        ebpf_oif_slots_assigned = reader.oif_slots_assigned() as u64;
                                    }
                                    let oif_named: Vec<(String, u32, u64, u64)> = oif_raw
                                        .into_iter()
                                        .map(|e| {
                                            let name = if e.ifindex == veer_ebpf::OIF_OVERFLOW_IFINDEX {
                                                "other".to_string()
                                            } else {
                                                programmer
                                                    .ifname_by_index(e.ifindex)
                                                    .unwrap_or_else(|| format!("if{}", e.ifindex))
                                            };
                                            (name, e.bucket, e.packets, e.bytes)
                                        })
                                        .collect();
                                    // H13: Compute 5 s non-control-plane TX Mbps (buckets 1..=4) per iface.
                                    let mut cur_oif_bytes: BTreeMap<String, u64> = BTreeMap::new();
                                    for (iface, bucket, _, bytes) in &oif_named {
                                        if *bucket != 0 && iface != "other" {
                                            let ent = cur_oif_bytes.entry(iface.clone()).or_insert(0);
                                            *ent = ent.saturating_add(*bytes);
                                        }
                                    }
                                    ebpf_oif_tx_mbps.clear();
                                    for (iface, total_b) in cur_oif_bytes {
                                        if let Some(&(prev_b, prev_ts)) = prev_ebpf_oif_bytes.get(&iface) {
                                            let dt_ns = now_ns.saturating_sub(prev_ts);
                                            if dt_ns > 0 && total_b >= prev_b {
                                                let db = total_b - prev_b;
                                                let mbps = (db as f64 * 8.0) / (dt_ns as f64 / 1000.0);
                                                ebpf_oif_tx_mbps.insert(iface.clone(), mbps);
                                            }
                                        }
                                        prev_ebpf_oif_bytes.insert(iface, (total_b, now_ns));
                                    }
                                    cached_ebpf_snap = Some(EbpfMetricsSnapshot {
                                        color_stats,
                                        oif_named,
                                        end_bpf,
                                    });
                                }
                                Err(_) => {
                                    reconcile_sid_filter(&cfg, allow_writes, Some(&mut programmer), &mut sid_filter_problem);
                                    ebpf_read_errors += 1;
                                    // Gate W3 P2-6: Clear stale eBPF rates so netlink TX fallback engages immediately.
                                    ebpf_oif_tx_mbps.clear();
                                    prev_ebpf_oif_bytes.clear();
                                }
                            }
                        }
                    }
                    let ebpf_snap = cached_ebpf_snap.clone();
                    timings_us.ebpf = t_ebpf_start.elapsed().as_micros() as u64;

                    let now_u_m = mono_raw_ns().max(0) as u64;
                    let mut sbfd_snaps: Vec<SbfdMetricsSnapshot> = Vec::new();
                    let mut sbfd_leg_legacy = 0u64;
                    let mut sbfd_leg_primary = 0u64;
                    let mut sbfd_leg_backup = 0u64;
                    let mut sbfd_late_arm_total = 0u64;
                    for s in &sbfd_handles {
                        let st = s.state.lock().unwrap_or_else(|e| e.into_inner());
                        sbfd_leg_legacy = sbfd_leg_legacy.saturating_add(st.reply_first_leg_legacy);
                        sbfd_leg_primary = sbfd_leg_primary.saturating_add(st.reply_first_leg_primary);
                        sbfd_leg_backup = sbfd_leg_backup.saturating_add(st.reply_first_leg_backup);
                        sbfd_late_arm_total = sbfd_late_arm_total.saturating_add(st.late_arm_failover_count);
                        for &pidx in &s.policy_indices {
                            sbfd_snaps.push(SbfdMetricsSnapshot {
                                enabled: true,
                                policy: policies[pidx].rule.name.clone(),
                                primary_up: st.pri.is_alive(now_u_m, pri_timeout_ns),
                                backup_up: st.bk.is_alive(now_u_m, bk_timeout_ns),
                                primary_failed: st.primary_failed(),
                                failover_total: st.failover_count,
                                shared_silence_total: st.shared_silence_count,
                                both_slots_dead_total: st.both_slots_dead_count,
                                primary_rtt_ms: st.pri.rtt_ms,
                                backup_rtt_ms: st.bk.rtt_ms,
                                replay_drops: st.pri.replay_drops + st.bk.replay_drops,
                                stale_drops: st.pri.stale_drops + st.bk.stale_drops,
                            });
                        }
                    }

                    let t_pub_start = Instant::now();
                    let sec_total_us = t_sec_start.elapsed().as_micros() as u64;
                    timings_us.total = sec_total_us;
                    tick_max_window.push_back((mono_s, sec_total_us));
                    while let Some(&(t, _)) = tick_max_window.front() {
                        if mono_s.saturating_sub(t) > 60 { tick_max_window.pop_front(); } else { break; }
                    }
                    timings_us.max_total_60s = tick_max_window.iter().map(|&(_, v)| v).max().unwrap_or(0);
                    while let Some(&(t, _)) = stall_max_window.front() {
                        if mono_s.saturating_sub(t) > 60 { stall_max_window.pop_front(); } else { break; }
                    }
                    let reactor_max_stall_us = stall_max_window.iter().map(|&(_, v)| v).max().unwrap_or(0);

                    counters.reference_splice_total = tx_tracker.reference_splice_total;
                    counters.transport_switches_total =
                        live_tx_selectors.values().map(|s| s.total_switches).sum();
                    let tel = TelemetrySnapshot {
                        node_id: cfg.probe.node_id.get(),
                        node_name: cfg.probe.node_name.clone(),
                        boot_epoch,
                        node_names: node_names.clone(),
                        solution: last_solution.clone(),
                        counters: counters.clone(),
                        transports: transport_snaps,
                    };
                    let shadow_risk_scores: Vec<((u16, u16), f64)> = if cfg.shadow_risk_logging {
                        last_solution
                            .as_ref()
                            .map(|sol| {
                                sol.edges
                                    .iter()
                                    .filter(|(k, _)| {
                                        !cfg.prometheus_local_edges_only
                                            || k.src == cfg.probe.node_id
                                            || k.dst == cfg.probe.node_id
                                    })
                                    .map(|(k, e)| {
                                        let r = veer_common::compute_shadow_risk_score(
                                            e.loss_short,
                                            e.loss_long,
                                            e.jitter_ms,
                                            e.rtt_ms.unwrap_or(0.0),
                                        );
                                        ((k.src.get(), k.dst.get()), r)
                                    })
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    if effective_mode == ExecutionMode::Simulate {
                        let sim_plr_held = flex_rt.plr_held_neighbors(mono_s);
                        for adj in &cfg.probe.adjacencies {
                            if !adj.has_extra_transports() {
                                continue;
                            }
                            let cands = build_outbound_candidates(
                                cfg.probe.node_id,
                                adj,
                                &edge_tx_db,
                                &incoming,
                                &mtu_states,
                                &down_tx_ifaces,
                            );
                            let ref_delay_ms = last_solution
                                .as_ref()
                                .and_then(|s| s.edges.get(&EdgeKey::new(cfg.probe.node_id, adj.peer_id)))
                                .map(|e| e.delay_ms)
                                .unwrap_or(20.0);
                            shadow_planner.step_transport(
                                adj.peer_id,
                                mono_s,
                                adj.transport_mode,
                                ref_delay_ms,
                                tx_tracker.mismatch_peers.contains(&adj.peer_id),
                                // As in apply mode: nothing but a failover before the peer reports.
                                edge_tx_db
                                    .feedback_for_outgoing(cfg.probe.node_id, adj.peer_id)
                                    .is_none()
                                    || sim_plr_held.contains(&adj.peer_id),
                                &cands,
                            );
                        }
                    }

                    let blocked_now = write_blocked_total.load(Ordering::Relaxed);
                    let mut flex_min_mtu_by_algo: BTreeMap<u8, u16> = BTreeMap::new();
                    if !cfg.l2_services.is_empty() && !cfg.flex_algos.is_empty() {
                        // Gate W4 P2-10: When fa.min_link_mtu is unset, derive mesh-wide minimum
                        // verified underlay MTU across live graph edges (falling back to local
                        // adjacencies before the graph populates) so smaller remote links never
                        // silently drop full-size Flex L2 frames.
                        let min_local_mtu = cfg
                            .probe
                            .adjacencies
                            .iter()
                            .map(|a| {
                                mtu_states
                                    .get(&(a.peer_id, TransportId::PRIMARY))
                                    .filter(|m| m.verified)
                                    .map(|m| m.effective_mtu)
                                    .unwrap_or(a.configured_mtu)
                            })
                            .min()
                            .unwrap_or(1420);
                        let min_mesh_mtu = last_graph
                            .edges
                            .values()
                            .filter(|e| !e.link_down)
                            .map(|e| if e.mtu_verified { e.effective_mtu } else { 1280 })
                            .min()
                            .map(|m| m.min(min_local_mtu))
                            .unwrap_or(min_local_mtu);
                        for fa in &cfg.flex_algos {
                            flex_min_mtu_by_algo
                                .insert(fa.algo, fa.min_link_mtu.unwrap_or(min_mesh_mtu));
                        }
                        last_flex_min_mtu_by_algo = flex_min_mtu_by_algo.clone();
                    }
                    let l2_pin_dir = cfg.effective_l2_pw_pin_dir();
                    let l2_stats = if !cfg.l2_services.is_empty() {
                        veer_ebpf::read_l2_pw_stats(l2_pin_dir).ok()
                    } else {
                        None
                    };
                    l2_rt.set_dropped_max_frame_total(
                        l2_stats.map(|s| s.dropped_max_frame).unwrap_or(0),
                    );
                    if l2_rt.is_authorized() {
                        let need_dx2_sync = !l2_rt.local_dx2_verified() || kernel_snapshot.is_some();
                        if need_dx2_sync {
                            let dx2_out = sync_local_dx2_routes(&mut programmer, &cfg, nf_frozen);
                            let ready = l2_rt.record_dx2_sync_outcome(&dx2_out);
                            identity_rt.set_local_end_dx2_ready(ready);
                        }
                        let reloaded = refresh_l2_pw_map_handle(
                            l2_pin_dir,
                            &mut l2_pw_map,
                            &mut l2_pw_map_id,
                        );
                        if reloaded {
                            l2_rt.on_map_reloaded();
                        }
                        let l2_audit = kernel_snapshot.is_some() || reloaded;
                        let ac_tcx = if l2_audit && l2_pw_map.is_some() {
                            l2_rt.query_ac_tcx(&cfg, &ns_handle, |n| programmer.ifindex(n).ok())
                        } else {
                            BTreeMap::new()
                        };
                        let l2_ctx = L2SyncCtx {
                            cfg: &cfg,
                            policies: &policies,
                            flex_snaps: &last_flex_snaps,
                            flex_min_mtu_by_algo: &flex_min_mtu_by_algo,
                            flex_ok_algos: &flex_ok_algos,
                            mc_enabled_now: l2_mc_enabled,
                            nf_frozen,
                            mono_s,
                            filter_parents: None,
                            force_audit: l2_audit,
                        };
                        l2_rt.sync_services(
                            &l2_ctx,
                            |eg| identity_rt.node_supports_caps16(eg, base_lsa_caps, veer_common::CAP16_END_DX2),
                            |n| identity_rt.node_supports_caps16(n, base_lsa_caps, veer_common::CAP16_MULTI_CONTAINER),
                            |algo, eg| flex_rt.has_route_to(algo, cfg.probe.node_id, eg),
                            |name| programmer.ifindex(name).ok(),
                            |ifidx| ac_tcx.get(&ifidx).copied(),
                            l2_pw_map.as_mut().map(|m| m as &mut dyn L2PwMapOps),
                        );
                    }
                    let (plan_snap, l2_services_status) = if effective_mode == ExecutionMode::Simulate {
                        let kv4 = kernel_snapshot.unwrap_or_default();
                        let mut kv6_by_algo = BTreeMap::new();
                        for fa in &cfg.flex_algos {
                            let m = programmer
                                .dump_v6_routes(fa.route_proto, Some(fa.table_id))
                                .unwrap_or_default();
                            kv6_by_algo.insert(fa.algo, m);
                        }
                        let mut ps = shadow_planner.build_snapshot(
                            &cfg,
                            converged,
                            blocked_now,
                            &startup_desired.v4_routes,
                            &kv4,
                            &latest_flex_plans,
                            &kv6_by_algo,
                            |name| programmer.ifindex(name).ok(),
                        );
                        let l2_status = if cfg.l2_services.is_empty() {
                            Arc::from([])
                        } else {
                            let mut observed_l2 = BTreeMap::new();
                            // Gate W4 P2-13: Read ALL keys in te_l2_pw_map so Simulate also reports
                            // stale keys (`delete_stale`) alongside configured services.
                            if let Ok(m) = veer_ebpf::L2PwMap::open_checked(l2_pin_dir, true) {
                                if let Ok(all_keys) = m.list_keys() {
                                    for key in all_keys {
                                        if let Ok(Some(v)) = m.lookup(&key) {
                                            observed_l2.insert(key, v);
                                        }
                                    }
                                }
                            }
                            let (diffs, statuses) = shadow_planner.build_l2_diffs_and_status(
                                &cfg,
                                backend_ctx.max_usid_containers,
                                &last_flex_snaps,
                                &flex_min_mtu_by_algo,
                                &observed_l2,
                                |eg| identity_rt.node_supports_caps16(eg, base_lsa_caps, veer_common::CAP16_END_DX2),
                                |name| programmer.ifindex(name).ok(),
                            );
                            ps.l2_services = diffs;
                            statuses
                        };
                        (ps, l2_status)
                    } else {
                        let ps = build_non_simulate_plan_snapshot(
                            effective_mode,
                            &cfg,
                            converged,
                            blocked_now,
                            &policies,
                            &startup_desired.v4_routes,
                            kernel_snapshot.as_ref(),
                        );
                        let l2_status = if cfg.l2_services.is_empty() {
                            Arc::from([])
                        } else if l2_rt.is_authorized() {
                            l2_rt.compact_statuses()
                        } else {
                            build_non_simulate_l2_status(
                                effective_mode,
                                &cfg,
                                backend_ctx.max_usid_containers,
                                &policies,
                                &last_flex_snaps,
                                &flex_min_mtu_by_algo,
                            )
                        };
                        (ps, l2_status)
                    };
                    let l2_snap = L2ApiSnapshot {
                        execution_mode: effective_mode.as_str(),
                        l2_write_enabled: cfg.l2_write_enabled,
                        pin_dir: Arc::clone(&l2_pin_dir_arc),
                        static_meta: Arc::clone(&l2_static_meta),
                        statuses: l2_services_status,
                        stats: l2_stats,
                    };
                    let flood_dbs = [
                        FloodDbStat {
                            entries: lsa_db.live_fragments_len(),
                            versions: lsa_db.versions_len(),
                            evictions_silence: lsa_db.evictions_silence,
                            evictions_capacity: lsa_db.evictions_capacity,
                            rejects_duplicate: lsa_db.rejects_duplicate,
                            rejects_older: lsa_db.rejects_older,
                            rejects_capacity: lsa_db.rejects_capacity,
                        },
                        FloodDbStat::from_flood_db(edge_tx_db.db_ref()),
                        FloodDbStat::from_flood_db(&flex_rt.edge_attrs),
                        FloodDbStat::from_flood_db(&flex_rt.adverts),
                        FloodDbStat::from_flood_db(&wg_nat.observations),
                        FloodDbStat::from_flood_db(&wg_nat.punch_seen),
                    ];
                    for db_kind in FloodDbKind::ALL {
                        let idx = db_kind as usize;
                        let cur_rej = flood_dbs[idx].rejects_capacity;
                        if cur_rej > last_cap_reject_counts[idx]
                            && mono_s.saturating_sub(last_cap_reject_logged_s[idx]) >= 60
                        {
                            eprintln!(
                                "WARN flood DB '{}' rejected {} frame(s) at capacity (entries={}, versions={}); {}",
                                db_kind.as_label(),
                                cur_rej - last_cap_reject_counts[idx],
                                flood_dbs[idx].entries,
                                flood_dbs[idx].versions,
                                flood_cap_reject_hint(db_kind, flood_caps.lsa_origins)
                            );
                            last_cap_reject_logged_s[idx] = mono_s;
                            last_cap_reject_counts[idx] = cur_rej;
                        }
                    }
                    orig_counters.attr_refresh = flex_rt.attr_orig_refresh;
                    orig_counters.attr_quant = flex_rt.attr_orig_quant;
                    orig_counters.suppressed_lsa = lsa_limiter.suppressed;
                    orig_counters.suppressed_tx = edge_tx_limiter.suppressed;
                    orig_counters.suppressed_attr = flex_rt.attr_limiter.suppressed;
                    orig_counters.interval_ms_lsa = lsa_limiter.current_interval_ms();
                    orig_counters.interval_ms_tx = edge_tx_limiter.current_interval_ms();
                    orig_counters.interval_ms_attr = flex_rt.attr_limiter.current_interval_ms();
                    let extra = AgentExtraCounters {
                        verify_errors,
                        apply_errors,
                        rx_drops: rx_drops.load(Ordering::Relaxed),
                        ebpf_read_errors,
                        ebpf_sid_filter_degraded: sid_filter_problem.is_some(),
                        locator_repair_errors,
                        event_ship_ok: shipper.counters.ok.load(Ordering::Relaxed),
                        event_ship_errors: shipper.counters.errors.load(Ordering::Relaxed),
                        event_ship_drops: shipper.counters.drops.load(Ordering::Relaxed),
                        event_log_errors: shipper.counters.log_errors.load(Ordering::Relaxed),
                        start_time_unix_s,
                        heartbeat_unix_ms: now_unix_ms(),
                        write_commits: policy_guard.counters.commits.load(Ordering::Relaxed),
                        write_rejects: policy_guard.counters.snapshot_rejects(),
                        sbfd: sbfd_snaps,
                        timings_us,
                        reactor_max_stall_us,
                        lsa_encode_errors,
                        sbfd_stall_skips: sbfd_stall_skips.load(Ordering::Relaxed),
                        compute_offload_drops,
                        prometheus_local_edges_only: cfg.prometheus_local_edges_only,
                        shadow_risk_scores,
                        flex_dataplane_errors: flex_rt.dataplane_errors,
                        wg_punch_attempts: wg_nat.punch_attempts,
                        wg_punch_success: wg_nat.punch_success,
                        wg_endpoint_updates: wg_nat.endpoint_updates,
                        wg_netlink_errors: wg_nat.netlink_errors,
                        execution_mode_val: effective_mode.as_metric_value(),
                        write_blocked_total: blocked_now,
                        control: ctrl_counters,
                        flood_dbs,
                        origination: orig_counters,
                        relay: relay_counters,
                        identity_verify: identity_rt.counters,
                        identity_pair_mac: identity_rt.pair_mac_counters,
                        ebpf_oif_slots_assigned,
                        gauge_robust_downweighted_pairs: last_solution
                            .as_ref()
                            .map(|s| s.robust_downweighted_pairs as u64)
                            .unwrap_or(0),
                        cspf_self_load_compensated_edges: last_self_load_compensated_edges,
                        gauge_scoped_freeze_policies: match last_solution.as_ref() {
                            Some(sol) if sol.scoped_negative_cycle_nodes.is_some() => policies
                                .iter()
                                .enumerate()
                                .filter(|(pidx, p)| {
                                    let active = if effective_mode == ExecutionMode::Simulate {
                                        shadow_planner.active_hops(*pidx)
                                    } else {
                                        p.sm.active.as_ref().map(|a| a.hops.clone())
                                    };
                                    sol.is_path_frozen_by_negative_cycle(active.as_deref())
                                })
                                .count() as u64,
                            _ => 0,
                        },
                        cspf_confirm_set_installs_total: if effective_mode == ExecutionMode::Simulate {
                            shadow_planner.total_confirm_set_installs()
                        } else {
                            policies.iter().map(|p| p.sm.confirm_set_installs).sum()
                        },
                        switch_histograms: shipper.switch_histograms(),
                        active_wire_epoch: identity_rt.active_epoch(),
                        identity_registry_generation: identity_rt.registry_generation(),
                        identity_registry_reloads_ok: identity_rt.registry_reloads_ok,
                        identity_registry_reloads_rollback_rejected: identity_rt
                            .registry_reloads_rollback_rejected,
                        identity_registry_reloads_invalid: identity_rt.registry_reloads_invalid,
                        probe_adaptive_pin_flaps_total: adaptive_ladders
                            .values()
                            .map(|l| l.pin_flaps_total())
                            .sum(),
                        structure_csnp_requests_total: identity_rt.structure_csnp_requests_total,
                        sbfd_reflector_multi_replies_total: sbfd_refl_multi_replies
                            .load(Ordering::Relaxed),
                        sbfd_reflector_batches_total: sbfd_refl_batches.load(Ordering::Relaxed),
                        sbfd_reply_first_leg_legacy: sbfd_leg_legacy,
                        sbfd_reply_first_leg_primary: sbfd_leg_primary,
                        sbfd_reply_first_leg_backup: sbfd_leg_backup,
                        sbfd_late_arm_failovers_total: sbfd_late_arm_total,
                        pqk: pqk_rt.metrics(),
                        l2: l2_rt.metrics(),
                    };
                    if cached_events_arc.0 != events_gen {
                        let ev_vec: Vec<TeEvent> = events.iter().cloned().collect();
                        cached_events_arc = (events_gen, Arc::from(ev_vec));
                    }
                    api_cache.write().unwrap_or_else(|e| e.into_inner()).publish(ApiSnapshot {
                        generation: 0,
                        events_gen,
                        telemetry: tel,
                        paths: path_snaps,
                        events: Arc::clone(&cached_events_arc.1),
                        extra,
                        ebpf: ebpf_snap,
                        coords: Arc::clone(&coords_arc),
                        flex_algos: Arc::new(last_flex_snaps.clone()),
                        wg_peers: Arc::new(wg_nat.last_snapshots.clone()),
                        plan: plan_snap,
                        l2: l2_snap,
                    });
                    timings_us.render = t_pub_start.elapsed().as_micros() as u64;
                }
            }
        }
        Ok(())
    })
}

/// F3 (Opus W4 P2-7): Deduplicated edge-triggered `PolicyMtuInfeasible` emitter.
/// Fires only when `min_path_mtu` caused infeasibility while an unconstrained path exists
/// (distinguishing MTU infeasibility from graph partitions).
#[allow(clippy::too_many_arguments)]
fn sync_policy_mtu_infeasible(
    p: &mut PolicyRuntime,
    node_name: &str,
    kind: veer_common::DataplaneKind,
    req_mtu: u16,
    mtu_infeasible_only: bool,
    cand_found: bool,
    shipper: &EventShipperHandle,
    events: &mut VecDeque<TeEvent>,
    events_gen: &mut u64,
) {
    if mtu_infeasible_only {
        p.degraded = true;
        if !p.mtu_infeasible {
            p.mtu_infeasible = true;
            let cur_hops: Vec<u16> =
                p.sm.active
                    .as_ref()
                    .map(|a| a.hops.iter().map(|h| h.get()).collect())
                    .unwrap_or_default();
            let ev = TeEvent {
                ts_unix_ms: now_unix_ms(),
                node: node_name.to_string(),
                policy: p.rule.name.clone(),
                color: p.rule.color.0,
                backend: kind.as_str().to_string(),
                reason: "PolicyMtuInfeasible".to_string(),
                old_hops: cur_hops.clone(),
                new_hops: cur_hops,
                old_summary: p.last_summary.clone(),
                new_summary: format!(
                    "infeasible min_path_mtu={} (required underlay >= {} B)",
                    p.rule.min_path_mtu.unwrap_or(0),
                    req_mtu
                ),
                old_cost_ms: p.sm.active.as_ref().map(|a| a.cost_ms),
                new_cost_ms: 0.0,
                proof_age_ms: None,
                evidence_wait_ms: None,
                install_ms: None,
                detection_ms: None,
                primary_replies_during_evidence_wait: None,
            };
            eprintln!(
                "WARN PolicyMtuInfeasible '{}': min_path_mtu={} (required underlay >= {} B)",
                p.rule.name,
                p.rule.min_path_mtu.unwrap_or(0),
                req_mtu
            );
            shipper.try_ship(ev.clone());
            events.push_back(ev);
            while events.len() > 64 {
                events.pop_front();
            }
            *events_gen = events_gen.wrapping_add(1);
        }
    } else if cand_found {
        p.mtu_infeasible = false;
    }
}

/// F4: Surfaces `inner_mtu < 1280` (IPv6 minimum) via `degraded = true` and an edge-triggered
/// `RouteMtuBelowIpv6Min` event while preserving the C1 `max(1280)` route floor.
fn sync_route_mtu_below_v6_min(
    p: &mut PolicyRuntime,
    node_name: &str,
    kind: veer_common::DataplaneKind,
    shipper: &EventShipperHandle,
    events: &mut VecDeque<TeEvent>,
    events_gen: &mut u64,
) {
    let below = p.last_inner_mtu > 0 && p.last_inner_mtu < 1280;
    if below {
        p.degraded = true;
        if !p.route_mtu_below_v6_min {
            p.route_mtu_below_v6_min = true;
            let active_hops: Vec<u16> =
                p.sm.active
                    .as_ref()
                    .map(|a| a.hops.iter().map(|h| h.get()).collect())
                    .unwrap_or_default();
            let active_cost = p.sm.active.as_ref().map(|a| a.cost_ms).unwrap_or(0.0);
            let ev = TeEvent {
                ts_unix_ms: now_unix_ms(),
                node: node_name.to_string(),
                policy: p.rule.name.clone(),
                color: p.rule.color.0,
                backend: kind.as_str().to_string(),
                reason: "RouteMtuBelowIpv6Min".to_string(),
                old_hops: active_hops.clone(),
                new_hops: active_hops,
                old_summary: p.last_summary.clone(),
                new_summary: format!(
                    "inner_mtu={} B < 1280 B (route_mtu={})",
                    p.last_inner_mtu, p.last_route_mtu
                ),
                old_cost_ms: Some(active_cost),
                new_cost_ms: active_cost,
                proof_age_ms: None,
                evidence_wait_ms: None,
                install_ms: None,
                detection_ms: None,
                primary_replies_during_evidence_wait: None,
            };
            eprintln!(
                "WARN RouteMtuBelowIpv6Min '{}': inner_mtu={} B < 1280 B (route_mtu={})",
                p.rule.name, p.last_inner_mtu, p.last_route_mtu
            );
            shipper.try_ship(ev.clone());
            events.push_back(ev);
            while events.len() > 64 {
                events.pop_front();
            }
            *events_gen = events_gen.wrapping_add(1);
        }
    } else {
        p.route_mtu_below_v6_min = false;
    }
}

/// Refreshes the pinned `te_l2_pw_map` handle on `(dev, ino)` changes (`Gate W4 P1-3`).
/// Returns `true` iff a fresh handle was opened (requiring immediate `on_map_reloaded()` resync).
fn refresh_l2_pw_map_handle(
    pin_dir: &str,
    slot: &mut Option<veer_ebpf::L2PwMap>,
    last_id: &mut (u64, u64),
) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let p = std::path::Path::new(pin_dir).join("te_l2_pw_map");
        let cur_id = std::fs::metadata(&p)
            .map(|m| (m.dev(), m.ino()))
            .unwrap_or((0, 0));
        if cur_id.1 == 0 {
            *slot = None;
            *last_id = (0, 0);
            return false;
        }
        if slot.is_none() || cur_id != *last_id {
            match veer_ebpf::L2PwMap::open_checked(pin_dir, false) {
                Ok(m) => {
                    *slot = Some(m);
                    *last_id = cur_id;
                    return true;
                }
                Err(e) => {
                    *slot = None;
                    *last_id = (0, 0);
                    eprintln!("WARN L2 te_l2_pw_map open_checked({pin_dir}) failed: {e}");
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pin_dir, slot, last_id);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{
        audit_active_route, audit_needs_route_heal, collect_link_down_plans,
        collect_urgent_lsa_plans, compute_probe_silent_thr_ns, first_hop_down,
        flood_cap_reject_hint, gate_sbfd_verdict, mark_relinked_policies, nudge_advert,
        peer_hears_us_cleanly, preserved_transport_for_nexthop, rollback_side_errors,
        sync_route_mtu_below_v6_min, sync_sbfd_session_plans, sync_sbfd_slots, urgent_damp_allows,
        AuditRouteWriter, ComputeRetry, SbfdTicker, SbfdVerdict,
    };
    use crate::api::FloodDbKind;
    use crate::compute::{
        apply_path_memory, propose_steered, steer_color30, PathView, PolicyRuntime,
        SbfdSessionHandle, SolveParams,
    };
    use crate::dataplane_sync::{
        compile_policy_route, sbfd_restart_hold, sbfd_restart_hold_end_ns, sync_probe_tables,
        ProbeRouteWriter,
    };
    use crate::l2_runtime::L2_RESTART_HOLD_S;
    use crate::sbfd::{SbfdPacket, SbfdSessionState, SBFD_LEG_LEGACY};
    use crate::shipper::spawn_event_shipper;
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::net::Ipv4Addr;
    use veer_common::{
        AbstractPath, AdjConfig, Color, DataplaneKind, NatRole, NodeId, ObjectiveKind, PolicyRule,
        TeEvent, TransportConfig, TransportId, TransportMode, UnderlayFamily,
    };
    use veer_cspf::{AntiFlapConfig, AntiFlapState, Proposal};
    use veer_dataplane::{create_backend, ObservedRoute, RouteKey};

    #[test]
    fn urgent_frames_back_off_per_peer_and_recover_after_quiet() {
        let (a, b) = (NodeId::new(2).unwrap(), NodeId::new(3).unwrap());
        let mut damp = BTreeMap::new();
        let s = 1_000_000_000_u64;
        assert!(urgent_damp_allows(&mut damp, &[a], 100 * s));
        assert!(!urgent_damp_allows(&mut damp, &[a], 100 * s + 1));
        assert!(!urgent_damp_allows(&mut damp, &[], 100 * s + 1));
        // Another peer is not held back by the first one.
        assert!(urgent_damp_allows(&mut damp, &[a, b], 100 * s + 2));
        assert!(urgent_damp_allows(&mut damp, &[a], 101 * s));
        assert!(!urgent_damp_allows(&mut damp, &[a], 102 * s));
        assert!(urgent_damp_allows(&mut damp, &[a], 103 * s));
        assert!(urgent_damp_allows(&mut damp, &[a], 200 * s));
        assert!(urgent_damp_allows(&mut damp, &[a], 201 * s));
    }

    #[test]
    fn full_lsa_db_at_the_hard_cap_does_not_advise_raising_max_nodes() {
        let full = flood_cap_reject_hint(FloodDbKind::EdgeLsa, 256);
        assert!(
            full.contains("256 remote origins") && !full.contains("raising"),
            "{full}"
        );
        for (db, origins) in [(FloodDbKind::EdgeLsa, 64), (FloodDbKind::EdgeAttr, 256)] {
            assert_eq!(
                flood_cap_reject_hint(db, origins),
                "consider raising probe.max_nodes (max 256)"
            );
        }
    }

    #[test]
    fn rollback_fails_on_a_wireguard_or_l2_error() {
        let s = |e: &str| Some(e.to_string());
        assert_eq!(rollback_side_errors(None, None), None);
        assert_eq!(rollback_side_errors(s("wg"), None), s("wg"));
        assert_eq!(rollback_side_errors(None, s("l2")), s("l2"));
        assert_eq!(rollback_side_errors(s("wg"), s("l2")), s("wg; l2"));
    }

    #[test]
    fn silent_probe_threshold_includes_half_interval_jitter_margin() {
        assert_eq!(compute_probe_silent_thr_ns(50), 300_000_000);
        assert_eq!(compute_probe_silent_thr_ns(100), 350_000_000);
        assert_eq!(compute_probe_silent_thr_ns(200), 700_000_000);
    }

    #[test]
    fn fast_mtu_retry_needs_the_peer_to_hear_us_without_loss() {
        let (me, peer) = (NodeId::new(1).unwrap(), NodeId::new(2).unwrap());
        let mut db = veer_probe::lsa::LsaDb::new(30);
        // No report from the peer yet.
        assert!(!peer_hears_us_cleanly(&db, peer, me));
        for (seq, flags, loss_short_ppm, clean) in [
            (1, 0, 0, true),
            (2, 0, 10_000, false),
            (3, veer_common::LSA_FLAG_LINK_DOWN, 0, false),
            (4, veer_common::LSA_FLAG_IFACE_DOWN, 0, false),
        ] {
            let entry = veer_common::EdgeLsaEntry {
                peer_id: me,
                flags,
                peer_epoch: 1,
                raw_offset_ns: 0,
                baseline_offset_ns: 0,
                p95_offset_ns: 0,
                jitter_us: 0,
                loss_long_ppm: 0,
                loss_short_ppm,
                capacity_mbps_x10: 0,
                residual_mbps_x10: 0,
                effective_mtu: 1420,
                attr_gen16: 0,
                indep_rtt_us: 0,
            };
            assert!(db.accept(
                veer_common::EdgeLsaPacket {
                    origin: peer,
                    ttl: 4,
                    boot_epoch: 1,
                    lsa_seq: seq,
                    frag_idx: 0,
                    frag_cnt: 1,
                    caps: 0,
                    entries: vec![entry],
                },
                0,
            ));
            assert_eq!(peer_hears_us_cleanly(&db, peer, me), clean, "seq {seq}");
        }
    }

    #[test]
    fn link_up_marks_policies_through_that_peer_for_rewrite() {
        let (cfg, g) = link_down_fixture();
        let down = |peer: u16| BTreeSet::from([(nid(peer), TransportId::PRIMARY)]);
        let up = BTreeSet::new();
        let mut policies = [link_down_policy(&cfg, &g)];
        let mut writes = AuditWrites::default();
        // The first audit writes the path's MTU, so that nothing is left to write.
        audit(&g, &mut policies[0], &mut writes, &[], false);
        writes.tables.clear();

        // Going down, staying down, and another peer coming back leave the policy alone.
        mark_relinked_policies(&mut policies, &up, &down(2));
        mark_relinked_policies(&mut policies, &down(2), &down(2));
        mark_relinked_policies(&mut policies, &down(3), &up);
        assert!(!policies[0].route_rewrite_due);

        // The rewrite is due, and the L2 followers still see the parent as in sync.
        mark_relinked_policies(&mut policies, &down(2), &up);
        assert!(policies[0].route_rewrite_due && policies[0].in_sync);
        audit(&g, &mut policies[0], &mut writes, &[], false);
        audit(&g, &mut policies[0], &mut writes, &[], false);
        assert_eq!(writes.tables, [1030], "written once");
        assert!(!policies[0].route_rewrite_due && policies[0].in_sync);
    }

    /// Records the routes the route audit writes. `drifted` is what a dump check finds, and
    /// `broken` fails the write.
    #[derive(Default)]
    struct AuditWrites {
        tables: Vec<u32>,
        drifted: bool,
        broken: bool,
    }

    impl AuditRouteWriter for AuditWrites {
        fn dump_mismatch(
            &self,
            _route: &veer_dataplane::DesiredRoute,
            _dump: &BTreeMap<RouteKey, ObservedRoute>,
        ) -> Option<String> {
            self.drifted.then(|| "route missing".to_string())
        }

        fn write_verified(&mut self, route: &veer_dataplane::DesiredRoute) -> bool {
            self.tables.push(route.table_id);
            !self.broken
        }
    }

    /// One route audit of `p` against a kernel dump, with the peers of `down` down. Returns the
    /// apply errors it counted.
    fn audit(
        g: &veer_cspf::TopologyGraph,
        p: &mut PolicyRuntime,
        writes: &mut AuditWrites,
        down: &[u16],
        nf_frozen: bool,
    ) -> u64 {
        let mut apply_errors = 0;
        let audited = audit_active_route(
            writes,
            create_backend(DataplaneKind::Srv6Usid).as_ref(),
            &test_backend_ctx(),
            p,
            g,
            &down.iter().map(|&n| nid(n)).collect(),
            Some(&BTreeMap::new()),
            nf_frozen,
            &mut apply_errors,
        );
        assert_eq!(audited, p.sm.active.is_some());
        apply_errors
    }

    #[test]
    fn route_audit_writes_a_due_rewrite_under_its_guards() {
        let (cfg, g) = link_down_fixture();
        let mut p = link_down_policy(&cfg, &g);
        let mut writes = AuditWrites::default();
        audit(&g, &mut p, &mut writes, &[], false);
        writes.tables.clear();
        p.route_rewrite_due = true;

        // Not while writes are frozen, the first hop is down, or S-BFD is installing.
        audit(&g, &mut p, &mut writes, &[], true);
        audit(&g, &mut p, &mut writes, &[2], false);
        let mut st = SbfdSessionState::new(nid(1), nid(4), 0);
        st.begin_install();
        p.sbfd = Some(std::sync::Arc::new(std::sync::Mutex::new(st)));
        audit(&g, &mut p, &mut writes, &[], false);
        p.sbfd = None;
        assert!(writes.tables.is_empty() && p.route_rewrite_due && p.in_sync);

        // A failed write takes the policy out of sync and leaves the rewrite due.
        writes.broken = true;
        assert_eq!(audit(&g, &mut p, &mut writes, &[], false), 1);
        assert!(p.route_rewrite_due && !p.in_sync);
        writes.broken = false;
        assert_eq!(audit(&g, &mut p, &mut writes, &[], false), 0);
        assert!(!p.route_rewrite_due && p.in_sync);
        assert_eq!(writes.tables, [1030, 1030]);

        // Drift is written back with no rewrite due, and no path means nothing to audit.
        writes.drifted = true;
        audit(&g, &mut p, &mut writes, &[], false);
        assert_eq!(writes.tables.len(), 3);
        p.sm = AntiFlapState::new(AntiFlapConfig::default());
        audit(&g, &mut p, &mut writes, &[], false);
        assert_eq!(writes.tables.len(), 3);
    }

    /// A session whose verdict against 1-2-4 has failed to install, the notice acknowledged. Its
    /// plan is not ready.
    fn failed_failover_handle() -> SbfdSessionHandle {
        let handle = armed_sbfd_handle();
        {
            let mut st = handle.state.lock().unwrap();
            (st.pri_hops, st.bk_hops) = (path_hops(&[1, 2, 4]), path_hops(&[1, 3, 4]));
            st.begin_install();
            let verdict = st.eval_failover_window(150 * MS, 80 * MS, 300 * MS);
            assert!(verdict.is_some());
            st.note_install_failed();
            st.ack_install();
        }
        handle
    }

    /// A failed install may have left the backup's route in place, so the audit does not write
    /// the path it was meant to leave until the verdict ends.
    #[test]
    fn route_audit_leaves_a_failed_failover_to_the_worker_until_it_ends() {
        let (cfg, g) = link_down_fixture();
        let mut p = link_down_policy(&cfg, &g);
        let mut writes = AuditWrites::default();
        audit(&g, &mut p, &mut writes, &[], false);
        writes.tables.clear();
        writes.drifted = true;

        // Not for a due rewrite or a drifted route, nor once a retry was refused, nor while both
        // slots are silent.
        let handle = failed_failover_handle();
        p.sbfd = Some(std::sync::Arc::clone(&handle.state));
        p.route_rewrite_due = true;
        audit(&g, &mut p, &mut writes, &[], false);
        {
            let mut st = handle.state.lock().unwrap();
            st.hold_verdict(200 * MS);
            st.note_refused();
            assert!(st
                .eval_failover_window(2_000 * MS, 80 * MS, 300 * MS)
                .is_none());
        }
        audit(&g, &mut p, &mut writes, &[], false);
        assert!(writes.tables.is_empty() && p.route_rewrite_due && p.in_sync);

        // A policy of the same session on another path was not judged.
        let mut other = link_down_policy(&cfg, &g);
        other.sm = AntiFlapState::new(AntiFlapConfig::default());
        other
            .sm
            .seed_existing(0, g.summarize_path(&path_hops(&[1, 5, 4])).unwrap());
        other.sbfd = p.sbfd.clone();
        audit(&g, &mut other, &mut writes, &[], false);
        assert_eq!(writes.tables, [1030]);
        writes.tables.clear();

        // How the worker ends the verdict.
        type End = fn(&SbfdSessionHandle);
        let ends: [(&str, End); 5] = [
            ("slot 0 answers", |h| {
                let mut st = h.state.lock().unwrap();
                sbfd_reply(&mut st, 0, 5, 160 * MS);
                let verdict = st.eval_failover_window(161 * MS, 80 * MS, 300 * MS);
                assert!(verdict.is_none());
            }),
            ("a retry installs or latches", |h| {
                h.state.lock().unwrap().mark_failed_over()
            }),
            ("slot 0 is bound anew", |h| {
                let mut st = h.state.lock().unwrap();
                st.on_primary_path_changed_at(160 * MS, 10);
            }),
            ("slot 1 is bound anew", |h| {
                let mut st = h.state.lock().unwrap();
                st.on_backup_path_changed_at(160 * MS, 10);
            }),
            ("the session is no longer probed", |h| {
                let (mut was_ready, mut pri_gen, mut bk_gen) = (true, 0, 0);
                assert!(!sync_sbfd_slots(
                    &h.plan,
                    &h.state,
                    &mut was_ready,
                    &mut pri_gen,
                    &mut bk_gen,
                    160 * MS,
                    10
                ));
            }),
        ];
        for (how, end) in ends {
            let handle = failed_failover_handle();
            p.sbfd = Some(std::sync::Arc::clone(&handle.state));
            p.route_rewrite_due = true;
            audit(&g, &mut p, &mut writes, &[], false);
            assert!(writes.tables.is_empty(), "{how}");
            end(&handle);
            audit(&g, &mut p, &mut writes, &[], false);
            assert_eq!(writes.tables, [1030], "{how}");
            assert!(!p.route_rewrite_due, "{how}");
            writes.tables.clear();
        }
    }

    /// The same for a never-armed verdict, which is not held: it is on offer as long as its
    /// conditions hold, over a stall of the worker too.
    #[test]
    fn route_audit_leaves_a_failed_never_armed_failover_to_the_worker() {
        let (cfg, g) = link_down_fixture();
        let mut p = link_down_policy(&cfg, &g);
        let mut writes = AuditWrites::default();
        audit(&g, &mut p, &mut writes, &[], false);
        writes.tables.clear();
        writes.drifted = true;

        // Slot 0 never answers, slot 1 does: returns when the verdict fell due.
        let fail = |p: &mut PolicyRuntime| {
            let mut st = SbfdSessionState::new(nid(1), nid(4), 0);
            st.on_primary_path_changed_at(0, 0);
            st.on_backup_path_changed_at(0, 0);
            (st.pri_hops, st.bk_hops) = (path_hops(&[1, 2, 4]), path_hops(&[1, 3, 4]));
            let due = (1..1_000u64)
                .map(|tick| tick * 20 * MS)
                .find(|&now| {
                    if now.is_multiple_of(100 * MS) {
                        sbfd_reply(&mut st, 1, now / (20 * MS), now);
                    }
                    st.note_probe_sent(&Ok(()));
                    st.never_armed_due(now, 80 * MS, 300 * MS, true)
                })
                .expect("never armed");
            st.note_install_failed();
            p.sbfd = Some(std::sync::Arc::new(std::sync::Mutex::new(st)));
            due
        };
        let due = fail(&mut p);
        audit(&g, &mut p, &mut writes, &[], false);
        assert!(writes.tables.is_empty());
        // A stall of the worker starts the window over but says nothing about the path, nor does
        // the next evaluation, which opens a new window.
        {
            let mut st = p.sbfd.as_ref().unwrap().lock().unwrap();
            st.on_stall(due);
            assert!(!st.never_armed_due(due + 20 * MS, 80 * MS, 300 * MS, true));
        }
        audit(&g, &mut p, &mut writes, &[], false);
        assert!(writes.tables.is_empty());

        // An answer on slot 0, seen by an evaluation, ends the verdict.
        {
            let mut st = p.sbfd.as_ref().unwrap().lock().unwrap();
            sbfd_reply(&mut st, 0, due / (20 * MS) + 2, due + 40 * MS);
            assert!(!st.never_armed_due(due + 40 * MS, 80 * MS, 300 * MS, true));
        }
        audit(&g, &mut p, &mut writes, &[], false);
        assert_eq!(writes.tables, [1030]);
    }

    #[test]
    fn audit_does_not_restore_primary_while_sbfd_install_is_pending() {
        assert!(!audit_needs_route_heal(true, false, true, true, true));
        assert!(audit_needs_route_heal(false, false, true, true, false));
        assert!(audit_needs_route_heal(false, false, false, false, false));
        assert!(!audit_needs_route_heal(false, false, true, false, false));
    }

    #[test]
    fn audit_does_not_restore_a_path_whose_first_hop_is_down() {
        // Out of sync, drifted and re-sized at once: still left alone while the first hop is down.
        assert!(!audit_needs_route_heal(false, true, false, true, true));
        let n = |i| NodeId::new(i).unwrap();
        let down = BTreeSet::from([n(2)]);
        assert!(first_hop_down(&[n(1), n(2), n(3)], &down));
        assert!(
            !first_hop_down(&[n(1), n(3), n(2)], &down),
            "only the first hop counts"
        );
        assert!(!first_hop_down(&[n(1)], &down));
    }

    #[test]
    fn restart_preserves_a_matching_live_transport_nexthop() {
        let secondary = TransportId::new(2).unwrap();
        let adj = AdjConfig {
            peer_id: NodeId::new(2).unwrap(),
            peer_name: "peer".to_string(),
            iface: "wg-primary".to_string(),
            local_addr: "10.0.0.1".parse().unwrap(),
            remote_addr: "10.0.0.2".parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 1000.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: None,
            peer_nat_role: NatRole::Disabled,
            transport_mode: TransportMode::Failover,
            underlay: UnderlayFamily::Ipv4,
            bias_ms: 0.0,
            transports: vec![TransportConfig {
                id: secondary,
                name: "backup".to_string(),
                iface: "wg-secondary".to_string(),
                local_addr: "10.0.1.1".parse().unwrap(),
                remote_addr: "10.0.1.2".parse().unwrap(),
                remote_port: 52010,
                configured_mtu: 1400,
                local_addr6: None,
                remote_addr6: None,
                underlay: UnderlayFamily::Ipv4,
                bias_ms: 0.0,
                capacity_mbps: None,
                wg_public_key: None,
                peer_nat_role: None,
            }],
        };
        let ifindex = |name: &str| match name {
            "wg-primary" => Some(10),
            "wg-secondary" => Some(42),
            _ => None,
        };
        assert_eq!(
            preserved_transport_for_nexthop(&adj, Some(&(42, None)), ifindex),
            Some(secondary)
        );
        assert_eq!(
            preserved_transport_for_nexthop(
                &adj,
                Some(&(42, Some("2001:db8::2".parse().unwrap()))),
                ifindex,
            ),
            None,
            "a gateway mismatch must not preserve a stale nexthop"
        );
        assert_eq!(
            preserved_transport_for_nexthop(&adj, Some(&(99, None)), ifindex),
            None,
            "an interface mismatch must fall back to normal startup selection"
        );
    }

    #[test]
    fn route_mtu_below_ipv6_min_raises_degraded_and_edge_triggered_event() {
        let mut p = PolicyRuntime {
            rule: PolicyRule {
                name: "low-mtu-c10".to_string(),
                endpoint: NodeId::new(2).unwrap(),
                color: Color(10),
                objective: ObjectiveKind::MinLatency,
                dst_prefix: "10.99.2.0/24".to_string(),
                table_id: 1010,
                backend: None,
                min_capacity_mbps: None,
                low_capacity_penalty_ms: None,
                max_loss_ratio: 0.02,
                fast_probe_src: None,
                fast_probe_dst: None,
                primary_probe_table: None,
                backup_probe_table: None,
                use_residual_bw: false,
                service_func: None,
                service_chain_sids: Vec::new(),
                flex_algo: None,
                min_path_mtu: None,
            },
            route_key: RouteKey {
                table_id: 1010,
                dst: Ipv4Addr::new(10, 99, 2, 0),
                prefix_len: 24,
            },
            sm: AntiFlapState::new(AntiFlapConfig::default()),
            primary_slot_path: None,
            backup: None,
            pri_path_gen: 0,
            bk_path_gen: 0,
            pri_probe_dirty: false,
            bk_probe_dirty: false,
            using_backup: false,
            last_desired: None,
            last_summary: "srv6-usid".to_string(),
            last_route_mtu: 1304,
            last_inner_mtu: 1240,
            runtime_switches: 0,
            frozen: false,
            degraded: false,
            in_sync: true,
            route_rewrite_due: false,
            mtu_infeasible: false,
            route_mtu_below_v6_min: false,
            sbfd: None,
        };
        let shipper = spawn_event_shipper(None, None);
        let mut events: VecDeque<TeEvent> = VecDeque::new();
        let mut ev_gen = 0u64;

        // First tick below 1280 raises degraded and emits one event.
        sync_route_mtu_below_v6_min(
            &mut p,
            "n1",
            DataplaneKind::Srv6Usid,
            &shipper,
            &mut events,
            &mut ev_gen,
        );
        assert!(p.degraded);
        assert!(p.route_mtu_below_v6_min);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].reason, "RouteMtuBelowIpv6Min");
        assert_eq!(ev_gen, 1);

        // Second consecutive tick stays edge-triggered (no duplicate spam).
        sync_route_mtu_below_v6_min(
            &mut p,
            "n1",
            DataplaneKind::Srv6Usid,
            &shipper,
            &mut events,
            &mut ev_gen,
        );
        assert_eq!(events.len(), 1);

        // Recovering above 1280 clears latch; dropping again emits a fresh event.
        p.last_inner_mtu = 1380;
        sync_route_mtu_below_v6_min(
            &mut p,
            "n1",
            DataplaneKind::Srv6Usid,
            &shipper,
            &mut events,
            &mut ev_gen,
        );
        assert!(!p.route_mtu_below_v6_min);
        p.last_inner_mtu = 1240;
        sync_route_mtu_below_v6_min(
            &mut p,
            "n1",
            DataplaneKind::Srv6Usid,
            &shipper,
            &mut events,
            &mut ev_gen,
        );
        assert_eq!(events.len(), 2);
    }

    /// Gate W5 P0-1 regression: at k=3 (800 ms adaptive cadence), per-edge silent deadline uses
    /// `compute_probe_silent_thr_ns(800) = 2,800 ms` rather than base `350 ms`, preventing busy-loop
    /// `sleep(0)` wakeups between probes.
    #[test]
    fn h17_silent_deadline_scales_with_k3_no_busy_loop() {
        let mut st = veer_probe::stats::IncomingEdgeStats::new(0.2, 100);
        let t0_ns = 10_000_000_000i64;
        st.set_peer_probe_interval_log2(3);
        assert_eq!(st.effective_probe_interval_ms(), 800);
        assert!(st.record_probe(1, 1, t0_ns, t0_ns, 1, 0, 0, 0));
        let eff_thr = compute_probe_silent_thr_ns(st.effective_probe_interval_ms());
        assert_eq!(eff_thr, 2_800_000_000);
        let dl = st.silent_deadline_ns(eff_thr).expect("deadline");
        // At t0 + 700 ms (just before next k=3 probe), deadline is still 2,100 ms in the future!
        let now_700ms = t0_ns + 700_000_000;
        assert_eq!(dl - now_700ms, 2_100_000_000);
        assert!(!st.check_silent_timeout(now_700ms, eff_thr));
    }

    #[test]
    fn a_nudge_carries_the_current_cadence_and_pin_request() {
        const PIN: u8 = veer_common::PROBE_FLAG_PIN_REQ;
        let s = 1_000_000_000_i64;
        let mut ladder = veer_probe::stats::AdaptiveProbeLadder::new(100);
        ladder.update(1_000, true, false);
        ladder.update(61_000, true, false);
        ladder.update(181_000, true, false);
        let mut st = veer_probe::stats::IncomingEdgeStats::new(0.2, 100);
        assert!(st.record_probe(1, 1, s, s, 1, 0, 0, 0));
        let key = (NodeId::new(2).unwrap(), TransportId::PRIMARY);
        let other = (NodeId::new(3).unwrap(), TransportId::PRIMARY);
        let mut ladders = BTreeMap::from([(key, ladder), (other, ladder)]);
        let mut seen = 7;
        let mut advert = |key, st: Option<&mut _>, boot_epoch, now_ns| {
            nudge_advert(&mut ladders, &mut seen, boot_epoch, key, st, now_ns)
        };

        assert_eq!(advert(key, Some(&mut st), 7, 2 * s), (2, 0));
        // A peer never heard from: no ladder yet, and the pin is requested.
        let unknown = (NodeId::new(4).unwrap(), TransportId::PRIMARY);
        assert_eq!(advert(unknown, None, 7, 2 * s), (0, PIN));

        // A down link asks for the pin, and the request outlasts it by 30 s.
        st.link_down = true;
        assert_eq!(advert(key, Some(&mut st), 7, 3 * s), (2, PIN));
        st.link_down = false;
        assert_eq!(advert(key, Some(&mut st), 7, 32 * s), (2, PIN));
        assert_eq!(advert(key, Some(&mut st), 7, 34 * s), (2, 0));

        // The boot epoch is raised and a nudge goes out before the next probe tick: it, and
        // every ladder, are back at the base cadence.
        assert_eq!(advert(key, Some(&mut st), 9, 35 * s), (0, 0));
        assert_eq!((ladders[&other].k(), seen), (0, 9));
    }

    fn link_down_fixture() -> (veer_common::AgentConfig, veer_cspf::TopologyGraph) {
        let cfg = serde_json::from_str(
            r#"{
            "execution_mode": "simulate",
            "hysteresis_abs_ms": 3.0,
            "confirm_ticks": 2,
            "min_hold_s": 10,
            "policies": [{
                "name": "a-to-d-c30",
                "endpoint": 4,
                "color": 30,
                "objective": "disjoint-pair",
                "dst_prefix": "10.99.4.0/24",
                "table_id": 1030
            }],
            "probe": {
                "node_id": 1,
                "node_name": "a",
                "netns": "srv6-lab",
                "metrics_bind": "127.0.0.1:19186",
                "psk_hex": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            }
        }"#,
        )
        .unwrap();
        // Three 2-hop paths 1 -> 4: via 2 (active), via 3 (backup), via 5 (cheaper than via 3).
        let mut g = veer_cspf::TopologyGraph::new();
        for (via, delay_ms) in [(2u16, 5.0), (3, 20.0), (5, 10.0)] {
            let e = veer_cspf::GraphEdge {
                delay_ms,
                jitter_ms: 0.1,
                loss_ratio: 0.0,
                rtt_ms: delay_ms * 2.0,
                capacity_mbps: 100.0,
                residual_mbps: 100.0,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: false,
            };
            g.insert_edge(nid(1), nid(via), e);
            g.insert_edge(nid(via), nid(4), e);
        }
        (cfg, g)
    }

    fn nid(n: u16) -> NodeId {
        NodeId::new(n).unwrap()
    }

    fn mark_down(g: &mut veer_cspf::TopologyGraph, src: u16, dst: u16) {
        g.edges
            .get_mut(&veer_common::EdgeKey::new(nid(src), nid(dst)))
            .unwrap()
            .link_down = true;
    }

    fn link_down_policy(
        cfg: &veer_common::AgentConfig,
        g: &veer_cspf::TopologyGraph,
    ) -> PolicyRuntime {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        sm.seed_existing(0, g.summarize_path(&[nid(1), nid(2), nid(4)]).unwrap());
        PolicyRuntime {
            rule: cfg.policies[0].clone(),
            route_key: RouteKey {
                table_id: 1030,
                dst: Ipv4Addr::new(10, 99, 4, 0),
                prefix_len: 24,
            },
            sm,
            primary_slot_path: None,
            backup: g.summarize_path(&[nid(1), nid(3), nid(4)]),
            pri_path_gen: 0,
            bk_path_gen: 0,
            pri_probe_dirty: false,
            bk_probe_dirty: false,
            using_backup: false,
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

    fn link_down_targets(
        cfg: &veer_common::AgentConfig,
        p: PolicyRuntime,
        g: &veer_cspf::TopologyGraph,
        down: &[u16],
    ) -> Vec<Vec<NodeId>> {
        let all_down: BTreeSet<NodeId> = down.iter().map(|&n| nid(n)).collect();
        collect_link_down_plans(cfg, &[p], g, None, &all_down, false)
            .into_iter()
            .map(|(_, _, target)| target.hops)
            .collect()
    }

    const MS: u64 = 1_000_000;

    fn sbfd_reply(st: &mut SbfdSessionState, path_slot: u8, seq: u64, rx_ns: u64) {
        let reply = SbfdPacket {
            is_reply: true,
            multi_ok: false,
            path_slot,
            return_leg: SBFD_LEG_LEGACY,
            src: nid(4),
            dst: nid(1),
            seq,
            tx_mono_raw_ns: (rx_ns - 5 * MS) as i64,
        };
        assert!(st.on_reply(&reply, rx_ns));
    }

    /// A session towards node 4 with both probe slots armed: slot 0's last reply at 50 ms, slot 1
    /// still answering at 135 ms, after the primary timeout.
    fn armed_sbfd_handle() -> SbfdSessionHandle {
        let mut st = SbfdSessionState::new(nid(1), nid(4), 0);
        for seq in 1..=3 {
            sbfd_reply(&mut st, 0, seq, (20 + seq * 10) * MS);
            sbfd_reply(&mut st, 1, seq, (20 + seq * 10) * MS);
        }
        sbfd_reply(&mut st, 1, 4, 135 * MS);
        SbfdSessionHandle {
            policy_indices: vec![0],
            state: std::sync::Arc::new(std::sync::Mutex::new(st)),
            plan: Default::default(),
        }
    }

    /// Publishes the plan for one policy (active 1-2-4, backup 1-3-4, slot 0 on active) after `edit`.
    fn sbfd_sync(handle: &SbfdSessionHandle, edit: impl FnOnce(&mut PolicyRuntime)) {
        let (cfg, g) = link_down_fixture();
        let mut p = link_down_policy(&cfg, &g);
        p.primary_slot_path = p.sm.active.clone();
        edit(&mut p);
        sync_sbfd_session_plans(
            std::slice::from_ref(handle),
            &[p],
            &test_backend_ctx(),
            &cfg,
            false,
        );
    }

    fn test_backend_ctx() -> veer_dataplane::BackendContext {
        veer_dataplane::BackendContext {
            route_proto: 199,
            sr_dev: "sr0".into(),
            usid_prefix: "fc00:0000".into(),
            full_prefix: "fd00:0000".into(),
            service_func: 0xE000,
            mpls_neighbors: Default::default(),
            mpls_adj_labels: Default::default(),
            mpls_node_labels: Default::default(),
            max_usid_containers: 1,
        }
    }

    /// Records the tables `sync_probe_tables` writes.
    #[derive(Default)]
    struct ProbeWrites(Vec<u32>);

    impl ProbeRouteWriter for ProbeWrites {
        fn install_route(&mut self, route: &veer_dataplane::DesiredRoute) -> Result<(), String> {
            self.0.push(route.table_id);
            Ok(())
        }
    }

    #[test]
    fn frozen_probe_sync_writes_nothing_and_reports_unsynced() {
        let (cfg, g) = link_down_fixture();
        let mut p = link_down_policy(&cfg, &g);
        p.primary_slot_path = p.sm.active.clone();
        p.rule.fast_probe_dst = Some(Ipv4Addr::new(10, 99, 4, 1));
        p.rule.primary_probe_table = Some(1031);
        p.rule.backup_probe_table = Some(1032);
        let backend = create_backend(DataplaneKind::Srv6Usid);
        let ctx = test_backend_ctx();
        let sync = |p: &PolicyRuntime, nf_frozen| {
            let mut writes = ProbeWrites::default();
            let ok = sync_probe_tables(&mut writes, backend.as_ref(), &ctx, p, nf_frozen);
            (ok, writes.0)
        };
        assert_eq!(sync(&p, true), ((false, false), vec![]));
        assert_eq!(sync(&p, false), ((true, true), vec![1031, 1032]));
        // Without probe tables there is nothing to sync, so a freeze leaves nothing dirty.
        p.rule.objective = ObjectiveKind::MinLatency;
        assert_eq!(sync(&p, true), ((true, true), vec![]));
        p.rule.objective = ObjectiveKind::DisjointPair;
        p.rule.fast_probe_dst = None;
        assert_eq!(sync(&p, true), ((true, true), vec![]));
    }

    fn sbfd_plan_targets(edit: impl FnOnce(&mut PolicyRuntime)) -> usize {
        let handle = armed_sbfd_handle();
        sbfd_sync(&handle, edit);
        let n = handle.plan.lock().unwrap().failover_targets.len();
        n
    }

    /// One worker evaluation at the default 80 ms primary and 300 ms backup timeouts.
    fn sbfd_step(handle: &SbfdSessionHandle, now_ns: u64) -> Option<SbfdVerdict> {
        let late =
            handle
                .state
                .lock()
                .unwrap()
                .eval_failover_and_latch(now_ns, 80 * MS, 300 * MS, &mut 0);
        late.map(|late| gate_sbfd_verdict(&handle.plan, &handle.state, (0, 0), now_ns, late, false))
    }

    #[test]
    fn sbfd_verdict_held_by_a_dirty_probe_table_fires_once_it_clears() {
        let handle = armed_sbfd_handle();
        sbfd_sync(&handle, |p| p.bk_probe_dirty = true);
        // Slot 0 stays silent and slot 1 keeps answering while the verdict is retried every 80 ms,
        // past both the ~1 s table retry and several 300 ms late-arm windows.
        let (mut seq, mut now) = (4, 140 * MS);
        while now <= 1_500 * MS {
            seq += 1;
            sbfd_reply(&mut handle.state.lock().unwrap(), 1, seq, now - MS);
            assert!(
                matches!(sbfd_step(&handle, now), Some(SbfdVerdict::Retry)),
                "at {} ms",
                now / MS
            );
            let st = handle.state.lock().unwrap();
            assert!(!st.primary_failed());
            assert_eq!(st.failover_count, 0);
            assert_eq!(
                st.next_eval_wake_ns(now, 80 * MS, 300 * MS, 0, 0, now + 80 * MS),
                Some(now + 80 * MS)
            );
            now += 80 * MS;
        }
        // Two backup outages longer than the late-arm window while the table stays dirty.
        for _ in 0..2 {
            let back_ns = now + 600 * MS;
            while now < back_ns {
                assert!(matches!(
                    sbfd_step(&handle, now),
                    None | Some(SbfdVerdict::Retry)
                ));
                now += 80 * MS;
            }
            for _ in 0..3 {
                seq += 1;
                sbfd_reply(&mut handle.state.lock().unwrap(), 1, seq, now - MS);
                now += 20 * MS;
            }
            let _ = sbfd_step(&handle, now);
        }
        // The backup table is repaired: its new path generation resets slot 1, which re-arms on
        // three replies, one per 20 ms tick.
        handle
            .state
            .lock()
            .unwrap()
            .on_backup_path_changed_at(now, seq);
        sbfd_sync(&handle, |_| {});
        let mut verdicts = Vec::new();
        for tick in 1..=3 {
            let rx = now + tick * 20 * MS;
            seq += 1;
            sbfd_reply(&mut handle.state.lock().unwrap(), 1, seq, rx);
            verdicts.push(sbfd_step(&handle, rx + MS));
        }
        assert!(verdicts[0].is_none() && verdicts[1].is_none());
        let Some(SbfdVerdict::Install(targets)) = verdicts.pop().flatten() else {
            panic!("the held verdict was lost");
        };
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].3.hops, vec![nid(1), nid(3), nid(4)]);
    }

    #[test]
    fn sbfd_verdict_is_not_applied_to_a_plan_of_a_newer_path_generation() {
        // The worker reset its slots for generations (0, 0); a repair is published before the gate.
        let repairs: [fn(&mut PolicyRuntime); 3] = [
            |p| p.pri_path_gen = 1,
            |p| p.bk_path_gen = 1,
            // No targets: an old verdict must not latch either.
            |p| (p.pri_path_gen, p.primary_slot_path) = (1, None),
        ];
        for repair in repairs {
            let handle = armed_sbfd_handle();
            sbfd_sync(&handle, repair);
            // The episode opened earlier, so that a restarted window shows.
            handle
                .state
                .lock()
                .unwrap()
                .eval_failover_window(140 * MS, 80 * MS, 300 * MS);
            assert!(matches!(
                sbfd_step(&handle, 240 * MS),
                Some(SbfdVerdict::Retry)
            ));
            let st = handle.state.lock().unwrap();
            assert!(!st.primary_failed());
            assert_eq!(st.failover_count, 0);
            assert_eq!(st.pri_dead_since_ns, Some(240 * MS));
        }
        // A verdict from the published generations still acts.
        let handle = armed_sbfd_handle();
        sbfd_sync(&handle, |p| (p.pri_path_gen, p.bk_path_gen) = (1, 2));
        let v = gate_sbfd_verdict(&handle.plan, &handle.state, (1, 2), 140 * MS, false, false);
        assert!(matches!(v, SbfdVerdict::Install(_)));
    }

    #[test]
    fn sbfd_verdict_latches_without_a_route_change_when_slot0_is_off_the_active_path() {
        let handle = armed_sbfd_handle();
        sbfd_sync(&handle, |p| {
            let mut other = p.sm.active.clone().unwrap();
            other.hops = vec![nid(1), nid(5), nid(4)];
            p.primary_slot_path = Some(other);
        });
        assert!(matches!(
            sbfd_step(&handle, 140 * MS),
            Some(SbfdVerdict::Latched)
        ));
        let st = handle.state.lock().unwrap();
        assert!(st.primary_failed());
        assert_eq!(st.failover_count, 1);
    }

    #[test]
    fn sbfd_plan_targets_present_when_slot0_matches_active() {
        assert_eq!(sbfd_plan_targets(|_| {}), 1);
    }

    #[test]
    fn sbfd_plan_has_no_failover_target_when_slot0_differs_from_active() {
        // Active is held on 1-2-4 while slot 0 probes 1-5-4.
        assert_eq!(
            sbfd_plan_targets(|p| {
                let mut other = p.sm.active.clone().unwrap();
                other.hops = vec![nid(1), nid(5), nid(4)];
                p.primary_slot_path = Some(other);
            }),
            0
        );
        assert_eq!(sbfd_plan_targets(|p| p.primary_slot_path = None), 0);
        assert_eq!(sbfd_plan_targets(|p| p.pri_probe_dirty = true), 0);
        assert_eq!(sbfd_plan_targets(|p| p.bk_probe_dirty = true), 0);
    }

    fn path_hops(path: &[u16]) -> Vec<NodeId> {
        path.iter().map(|&n| nid(n)).collect()
    }

    /// Binds a fresh session to the published plan as the worker does, then runs a silent slot 0
    /// against a slot 1 answered on the legacy leg until the never-armed verdict is due.
    fn never_armed_session(
        edit: impl FnOnce(&mut PolicyRuntime),
    ) -> (SbfdSessionHandle, (u64, u64), u64) {
        let handle = SbfdSessionHandle {
            policy_indices: vec![0],
            state: std::sync::Arc::new(std::sync::Mutex::new(SbfdSessionState::new(
                nid(1),
                nid(4),
                0,
            ))),
            plan: Default::default(),
        };
        sbfd_sync(&handle, edit);
        let (mut was_ready, mut pri_gen, mut bk_gen) = (false, 0, 0);
        assert!(sync_sbfd_slots(
            &handle.plan,
            &handle.state,
            &mut was_ready,
            &mut pri_gen,
            &mut bk_gen,
            0,
            0
        ));
        let due = (1..1_000u64).map(|tick| tick * 20 * MS).find(|&now| {
            let mut st = handle.state.lock().unwrap();
            if now.is_multiple_of(100 * MS) {
                sbfd_reply(&mut st, 1, now / (20 * MS), now);
            }
            st.note_probe_sent(&Ok(()));
            st.never_armed_due(now, 80 * MS, 300 * MS, true)
        });
        (handle, (pri_gen, bk_gen), due.expect("never armed"))
    }

    fn never_armed_gate(handle: &SbfdSessionHandle, gens: (u64, u64), now: u64) -> SbfdVerdict {
        gate_sbfd_verdict(&handle.plan, &handle.state, gens, now, false, true)
    }

    /// Whether the window survived the gate: a restarted one is not due at once.
    fn still_due(handle: &SbfdSessionHandle, now: u64) -> bool {
        let mut st = handle.state.lock().unwrap();
        (0..20).for_each(|_| st.note_probe_sent(&Ok(())));
        st.never_armed_due(now, 80 * MS, 300 * MS, true)
    }

    fn assert_nothing_recorded(handle: &SbfdSessionHandle) {
        let st = handle.state.lock().unwrap();
        assert!(!st.primary_failed());
        assert_eq!(st.failover_count, 0);
    }

    fn nothing_installed(p: &mut PolicyRuntime) {
        p.sm = AntiFlapState::new(AntiFlapConfig::default());
    }

    #[test]
    fn sbfd_never_armed_installs_the_backup_of_the_path_traffic_is_on() {
        let (handle, gens, now) = never_armed_session(|_| {});
        let SbfdVerdict::Install(targets) = never_armed_gate(&handle, gens, now) else {
            panic!("no install");
        };
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].3.hops, path_hops(&[1, 3, 4]));
        // Recorded and counted only once the install is verified; until then it stays due.
        assert_nothing_recorded(&handle);
        assert!(still_due(&handle, now));
        // After the commit slot 0 is on a remembered path: the verdict cannot repeat.
        handle
            .state
            .lock()
            .unwrap()
            .mark_failed_over_with_late(false);
        assert!((1..500u64).all(|tick| !still_due(&handle, now + tick * 20 * MS)));
        assert_eq!(handle.state.lock().unwrap().failover_count, 1);
    }

    #[test]
    fn sbfd_never_armed_with_nothing_installed_remembers_without_counting() {
        let (handle, gens, now) = never_armed_session(nothing_installed);
        assert!(matches!(
            never_armed_gate(&handle, gens, now),
            SbfdVerdict::Latched
        ));
        let st = handle.state.lock().unwrap();
        assert_eq!(st.failed, vec![path_hops(&[1, 2, 4])]);
        assert_eq!(st.failover_count, 0);
    }

    /// Recording it would pin slot 0 to a challenger and leave the held path unprotected.
    #[test]
    fn sbfd_never_armed_leaves_a_slot0_that_carries_no_traffic_alone() {
        let (handle, gens, now) =
            never_armed_session(|p| p.sm.active.as_mut().unwrap().hops = path_hops(&[1, 5, 4]));
        assert!(matches!(
            never_armed_gate(&handle, gens, now),
            SbfdVerdict::Retry
        ));
        assert_nothing_recorded(&handle);
        assert!(!still_due(&handle, now));
    }

    #[test]
    fn sbfd_never_armed_starts_over_while_the_plan_cannot_be_acted_on() {
        type Hold = fn(&SbfdSessionHandle, &mut (u64, u64));
        let holds: [Hold; 3] = [
            |_, gens| gens.0 += 1,
            |h, _| sbfd_sync(h, |p| p.bk_probe_dirty = true),
            |h, _| h.plan.lock().unwrap().nf_frozen = true,
        ];
        for idle in [false, true] {
            for hold in holds {
                let (handle, mut gens, now) = never_armed_session(|p| {
                    if idle {
                        nothing_installed(p);
                    }
                });
                hold(&handle, &mut gens);
                assert!(matches!(
                    never_armed_gate(&handle, gens, now),
                    SbfdVerdict::Retry
                ));
                assert_nothing_recorded(&handle);
                // No late-arm episode is opened for a path that never armed.
                assert_eq!(handle.state.lock().unwrap().pri_dead_since_ns, None);
                assert!(!still_due(&handle, now));
            }
        }
    }

    #[test]
    fn sbfd_plan_publishes_whether_anything_is_installed() {
        let handle = armed_sbfd_handle();
        sbfd_sync(&handle, |_| {});
        assert!(!handle.plan.lock().unwrap().nothing_installed);
        sbfd_sync(&handle, nothing_installed);
        assert!(handle.plan.lock().unwrap().nothing_installed);
    }

    fn published_hops(handle: &SbfdSessionHandle) -> (Vec<NodeId>, Vec<NodeId>) {
        let pl = handle.plan.lock().unwrap();
        (pl.pri_hops.clone(), pl.bk_hops.clone())
    }

    #[test]
    fn sbfd_plan_hops_are_frozen_while_their_probe_table_is_dirty() {
        let handle = armed_sbfd_handle();
        sbfd_sync(&handle, |_| {});
        assert_eq!(
            published_hops(&handle),
            (path_hops(&[1, 2, 4]), path_hops(&[1, 3, 4]))
        );
        let move_both = |p: &mut PolicyRuntime| {
            p.primary_slot_path.as_mut().unwrap().hops = path_hops(&[1, 5, 4]);
            p.backup.as_mut().unwrap().hops = path_hops(&[1, 6, 4]);
        };
        // The table still holds the previous path, so the slot is still bound to it.
        sbfd_sync(&handle, |p| {
            move_both(p);
            p.pri_probe_dirty = true;
        });
        assert_eq!(
            published_hops(&handle),
            (path_hops(&[1, 2, 4]), path_hops(&[1, 6, 4]))
        );
        sbfd_sync(&handle, |_| {});
        sbfd_sync(&handle, |p| {
            move_both(p);
            p.bk_probe_dirty = true;
        });
        assert_eq!(
            published_hops(&handle),
            (path_hops(&[1, 5, 4]), path_hops(&[1, 3, 4]))
        );
    }

    #[test]
    fn sbfd_worker_binds_each_slot_to_the_hops_of_its_generation() {
        let handle = armed_sbfd_handle();
        let (mut was_ready, mut pri_gen, mut bk_gen) = (false, 0, 0);
        let mut bind = |seq| {
            sync_sbfd_slots(
                &handle.plan,
                &handle.state,
                &mut was_ready,
                &mut pri_gen,
                &mut bk_gen,
                60 * MS,
                seq,
            )
        };
        let bound = || {
            let st = handle.state.lock().unwrap();
            (
                st.pri_hops.clone(),
                st.bk_hops.clone(),
                st.pri.rx_count,
                st.bk.rx_count,
            )
        };
        assert!(!bind(10), "nothing published yet");
        sbfd_sync(&handle, |_| {});
        assert!(bind(10));
        assert_eq!(
            bound(),
            (path_hops(&[1, 2, 4]), path_hops(&[1, 3, 4]), 0, 0)
        );
        for seq in 11..=13 {
            let mut st = handle.state.lock().unwrap();
            sbfd_reply(&mut st, 0, seq, (60 + seq * 10) * MS);
            sbfd_reply(&mut st, 1, seq, (60 + seq * 10) * MS);
        }
        assert!(bind(14), "same generations");
        assert_eq!(bound().2, 3);
        sbfd_sync(&handle, |p| {
            p.bk_path_gen = 1;
            p.backup.as_mut().unwrap().hops = path_hops(&[1, 5, 4]);
        });
        assert!(bind(14));
        assert_eq!(
            bound(),
            (path_hops(&[1, 2, 4]), path_hops(&[1, 5, 4]), 3, 0)
        );
        // A latched verdict remembers the path slot 0 is bound to.
        sbfd_sync(&handle, |p| {
            p.bk_path_gen = 1;
            p.sm.active.as_mut().unwrap().hops = path_hops(&[1, 5, 4]);
        });
        for seq in 15..=17 {
            sbfd_reply(
                &mut handle.state.lock().unwrap(),
                1,
                seq,
                (200 + seq * 10) * MS,
            );
        }
        let late = handle
            .state
            .lock()
            .unwrap()
            .eval_failover_window(380 * MS, 80 * MS, 300 * MS);
        let verdict = gate_sbfd_verdict(
            &handle.plan,
            &handle.state,
            (0, 1),
            380 * MS,
            late.expect("verdict"),
            false,
        );
        assert!(matches!(verdict, SbfdVerdict::Latched));
        assert_eq!(
            handle.state.lock().unwrap().failed,
            vec![path_hops(&[1, 2, 4])]
        );
    }

    /// Attaches a session remembering `failed`, with slot 1 bound to `bk` and alive or long silent.
    fn remember_failed(p: &mut PolicyRuntime, failed: &[u16], bk: &[u16], bk_alive: bool) {
        let mut st = SbfdSessionState::new(nid(1), nid(4), 0);
        st.failed = vec![path_hops(failed)];
        st.pri_hops = path_hops(failed);
        st.bk_hops = path_hops(bk);
        if bk_alive {
            // Far enough ahead that the slot is still alive whenever the test reads it.
            let later = veer_probe::clock::mono_raw_ns() as u64 + 60_000 * MS;
            for seq in 1..=3 {
                sbfd_reply(&mut st, 1, seq, later + seq * MS);
            }
        } else {
            // Off Linux the clock starts with the process, and silence counts after 2 s bound.
            let short = (2_000 * MS).saturating_sub(veer_probe::clock::mono_raw_ns() as u64);
            std::thread::sleep(std::time::Duration::from_nanos(short));
        }
        p.sbfd = Some(std::sync::Arc::new(std::sync::Mutex::new(st)));
    }

    #[test]
    fn link_down_with_memory_takes_only_a_clean_backup() {
        let via3: &[u16] = &[1, 3, 4];
        let via5: &[u16] = &[1, 5, 4];
        // `(remembered, slot 1 alive, expected)`; active 1-2-4 goes down, backup 1-3-4.
        for (failed, alive, want) in [
            (&[1, 7, 4][..], true, via3),
            (&[1, 7, 4][..], false, via5),
            (via3, true, via5),
        ] {
            let (cfg, mut g) = link_down_fixture();
            let mut p = link_down_policy(&cfg, &g);
            remember_failed(&mut p, failed, via3, alive);
            mark_down(&mut g, 1, 2);
            assert_eq!(
                link_down_targets(&cfg, p, &g, &[2]),
                vec![path_hops(want)],
                "{failed:?} {alive}"
            );
        }
    }

    #[test]
    fn link_down_with_memory_ends_on_the_remembered_path_when_nothing_else_is_left() {
        let via3: &[u16] = &[1, 3, 4];
        let via5: &[u16] = &[1, 5, 4];
        for (via5_down, want) in [(false, via5), (true, via3)] {
            let (cfg, mut g) = link_down_fixture();
            let mut p = link_down_policy(&cfg, &g);
            // Via 3 failed; slot 1 has been probing via 5 without an answer.
            p.backup = g.summarize_path(&path_hops(via5));
            remember_failed(&mut p, via3, via5, false);
            mark_down(&mut g, 1, 2);
            if via5_down {
                mark_down(&mut g, 5, 4);
            }
            assert_eq!(
                link_down_targets(&cfg, p, &g, &[2]),
                vec![path_hops(want)],
                "{via5_down}"
            );
        }
    }

    #[test]
    fn compute_retry_waits_out_the_shared_throttle() {
        let mut retry = ComputeRetry::default();
        assert_eq!(retry.wait_ns(1_000 * MS, 900 * MS, true), None);
        retry.request();
        assert_eq!(retry.wait_ns(1_000 * MS, 900 * MS, true), Some(150 * MS));
        assert_eq!(retry.wait_ns(1_200 * MS, 900 * MS, true), Some(0));
        // Asking does not consume the request; only a sent compute does.
        assert_eq!(retry.wait_ns(1_200 * MS, 900 * MS, true), Some(0));
        retry.sent();
        assert_eq!(retry.wait_ns(1_200 * MS, 900 * MS, true), None);
    }

    #[test]
    fn compute_retry_backs_off_after_a_full_queue() {
        let mut retry = ComputeRetry::default();
        retry.queue_full(1_000 * MS);
        // The last accepted compute is long ago, so only the back-off keeps this from spinning.
        assert_eq!(retry.wait_ns(1_000 * MS, 0, true), Some(250 * MS));
        assert_eq!(retry.wait_ns(1_250 * MS, 0, true), Some(0));
        retry.sent();
        retry.request();
        assert_eq!(retry.wait_ns(1_000 * MS, 0, true), Some(0));
    }

    #[test]
    fn compute_retry_keeps_a_stale_discard_and_clears_without_offload() {
        let mut retry = ComputeRetry::default();
        // A discarded response asks again, no sooner than the throttle after its request.
        retry.request();
        assert_eq!(retry.wait_ns(1_010 * MS, 1_000 * MS, true), Some(240 * MS));
        // Offload off, worker gone or observe mode: nothing is left to retry later.
        assert_eq!(retry.wait_ns(1_010 * MS, 1_000 * MS, false), None);
        assert_eq!(retry.wait_ns(2_000 * MS, 1_000 * MS, true), None);
    }

    #[test]
    fn compute_right_after_a_failover_does_not_move_back() {
        for (remembered, congested) in [(true, false), (false, false), (false, true)] {
            let (cfg, g) = link_down_fixture();
            let mut p = link_down_policy(&cfg, &g);
            let old = path_hops(&[1, 2, 4]);
            let new = g.summarize_path(&path_hops(&[1, 3, 4])).unwrap();
            p.sm.commit_install(10, new.clone(), true);
            if remembered {
                remember_failed(&mut p, &[1, 2, 4], &[1, 3, 4], true);
            }
            let params = SolveParams::for_rule(nid(1), &p.rule, 8, 0, true);
            let down = BTreeSet::new();
            let view = PathView {
                graph: &g,
                reopt_graph: &g,
                c_nodes: None,
                params: &params,
                down: &down,
                active: p.sm.active.as_ref(),
                cur_valid: true,
                cur_cost: Some(new.cost_ms),
                hyst_abs_ms: cfg.hysteresis_abs_ms,
                hyst_rtt_pct: cfg.hysteresis_rtt_pct,
                congested,
            };
            let mut better = g.summarize_path(&old).unwrap();
            better.cost_ms = 0.1;
            let choice = steer_color30(
                &p,
                &view,
                veer_probe::clock::mono_raw_ns() as u64,
                60_000 * MS,
                Some(better),
                None,
                None,
            );
            // The same second as the failover: an extra compute carries the same confirm tick.
            let proposal = propose_steered(
                &mut p.sm,
                false,
                choice.leave,
                10,
                p.rule.objective,
                choice.cand,
                true,
                Some(new.cost_ms),
                Some(new.min_capacity_mbps),
                congested,
                None,
                Some(1),
                0,
            );
            assert!(
                !matches!(proposal, Proposal::Install { .. }),
                "{remembered} {congested}"
            );
            assert_eq!(p.sm.active.as_ref().map(|a| &a.hops), Some(&new.hops));
        }
    }

    #[test]
    fn urgent_lsa_fallback_avoids_a_remembered_backup() {
        let (cfg, mut g) = link_down_fixture();
        let mut p = link_down_policy(&cfg, &g);
        remember_failed(&mut p, &[1, 3, 4], &[1, 3, 4], false);
        mark_down(&mut g, 2, 4);
        let down_edges = BTreeSet::from([veer_common::EdgeKey::new(nid(2), nid(4))]);
        let plans =
            collect_urgent_lsa_plans(&cfg, &[p], &g, &down_edges, None, &BTreeSet::new(), false);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].2.hops, path_hops(&[1, 5, 4]));
    }

    const BOOT_OIF: u32 = 7;

    /// The kernel route the previous daemon left over `hops`, carrying its own MTU.
    fn boot_routes(
        p: &PolicyRuntime,
        g: &veer_cspf::TopologyGraph,
        hops: &[u16],
    ) -> BTreeMap<RouteKey, ObservedRoute> {
        let path = g.summarize_path(&path_hops(hops)).unwrap();
        let desired = compile_policy_route(
            create_backend(DataplaneKind::Srv6Usid).as_ref(),
            &test_backend_ctx(),
            &p.rule,
            p.rule.table_id,
            p.route_key.dst,
            p.route_key.prefix_len,
            &path,
        )
        .unwrap();
        let veer_dataplane::EncapSpec::Seg6 { segs, .. } = desired.encap else {
            panic!("seg6");
        };
        let observed = ObservedRoute {
            key: p.route_key.clone(),
            proto: 199,
            rtm_type: 1, // RTN_UNICAST
            scope: 0,    // RT_SCOPE_UNIVERSE
            oif_index: BOOT_OIF,
            gateway: None,
            // Not what `path` compiles to: path MTUs are still being re-learned after a restart.
            mtu: Some(1300),
            encap_type: Some(5), // LWTUNNEL_ENCAP_SEG6
            seg6_mode: Some(3),  // SEG6_IPTUN_MODE_ENCAP_RED
            seg6_segs: segs,
            mpls_labels: Vec::new(),
        };
        BTreeMap::from([(p.route_key.clone(), observed)])
    }

    /// A policy just after a restart: nothing installed, slot 0 on the pair's primary 1-2-4 and
    /// slot 1 on 1-3-4, with a fresh session bound to them at `bound_ns`.
    fn restarted_policy(
        cfg: &veer_common::AgentConfig,
        g: &veer_cspf::TopologyGraph,
        bound_ns: u64,
    ) -> PolicyRuntime {
        let mut p = link_down_policy(cfg, g);
        p.sm = AntiFlapState::new(AntiFlapConfig::default());
        p.primary_slot_path = g.summarize_path(&path_hops(&[1, 2, 4]));
        let mut st = SbfdSessionState::new(nid(1), nid(4), 0);
        st.on_primary_path_changed_at(bound_ns, 0);
        st.pri_hops = path_hops(&[1, 2, 4]);
        st.on_backup_path_changed_at(bound_ns, 0);
        st.bk_hops = path_hops(&[1, 3, 4]);
        p.sbfd = Some(std::sync::Arc::new(std::sync::Mutex::new(st)));
        p
    }

    fn holds(
        p: &PolicyRuntime,
        cand: Option<&AbstractPath>,
        boot: &BTreeMap<RouteKey, ObservedRoute>,
        now_ns: u64,
        pri_timeout_ns: u64,
    ) -> bool {
        sbfd_restart_hold(
            p,
            cand,
            boot,
            &test_backend_ctx(),
            DataplaneKind::Srv6Usid,
            |dev| (dev == "sr0").then_some(BOOT_OIF),
            now_ns,
            pri_timeout_ns,
            300 * MS,
            sbfd_restart_hold_end_ns(100),
        )
    }

    #[test]
    fn sbfd_restart_hold_vetoes_only_leaving_a_kernel_route_slot_1_probes() {
        let (cfg, g) = link_down_fixture();
        let start = 101_000 * MS;
        let primary = g.summarize_path(&path_hops(&[1, 2, 4])).unwrap();
        let fresh = || restarted_policy(&cfg, &g, start);
        let boot = boot_routes(&fresh(), &g, &[1, 3, 4]);
        let held = |p: &PolicyRuntime, boot: &BTreeMap<RouteKey, ObservedRoute>| {
            holds(p, Some(&primary), boot, start + 20 * MS, 80 * MS)
        };
        assert!(held(&fresh(), &boot));
        // Only the first install is held.
        let mut p = fresh();
        p.sm.seed_existing(0, primary.clone());
        assert!(!held(&p, &boot));
        let mut p = fresh();
        p.sbfd = None;
        assert!(!held(&p, &boot), "no S-BFD session");
        let mut p = fresh();
        p.backup = None;
        assert!(!held(&p, &boot), "no slot 1");
        assert!(!held(&fresh(), &BTreeMap::new()), "no kernel route");
        assert!(
            !held(&fresh(), &boot_routes(&fresh(), &g, &[1, 2, 4])),
            "a healthy restart"
        );
        assert!(
            !held(&fresh(), &boot_routes(&fresh(), &g, &[1, 5, 4])),
            "neither slot's route"
        );
        let mut other_dev = boot.clone();
        other_dev.values_mut().for_each(|r| r.oif_index += 1);
        assert!(!held(&fresh(), &other_dev));
        assert!(
            !holds(&fresh(), None, &boot, start + 20 * MS, 80 * MS),
            "nothing to install"
        );
    }

    #[test]
    fn sbfd_restart_hold_ends_when_slot0_arms_on_the_candidate() {
        let (cfg, g) = link_down_fixture();
        let start = 101_000 * MS;
        let primary = g.summarize_path(&path_hops(&[1, 2, 4])).unwrap();
        for probed in [&[1u16, 2, 4][..], &[1, 5, 4]] {
            let p = restarted_policy(&cfg, &g, start);
            let boot = boot_routes(&p, &g, &[1, 3, 4]);
            let state = p.sbfd.clone().unwrap();
            state.lock().unwrap().pri_hops = path_hops(probed);
            for seq in 1..=3 {
                assert!(
                    holds(&p, Some(&primary), &boot, start + 100 * MS, 80 * MS),
                    "seq {seq}"
                );
                sbfd_reply(&mut state.lock().unwrap(), 0, seq, start + seq * 20 * MS);
            }
            // Armed on the path it probed before the pair changed: no proof for the candidate.
            let held = holds(&p, Some(&primary), &boot, start + 100 * MS, 80 * MS);
            assert_eq!(held, probed != [1, 2, 4], "{probed:?}");
        }
    }

    #[test]
    fn sbfd_restart_hold_outlasts_the_never_armed_verdict_and_ends_before_the_l2_hold() {
        let (cfg, g) = link_down_fixture();
        let primary = g.summarize_path(&path_hops(&[1, 2, 4])).unwrap();
        // Slot 1 keeps answering, so the kept route stays proven.
        let held_at = |p: &PolicyRuntime, now: u64, pri_timeout: u64| {
            let session = p.sbfd.as_ref().unwrap();
            for i in 0..3 {
                let mut st = session.lock().unwrap();
                sbfd_reply(&mut st, 1, now / MS * 10 + i, now - (3 - i) * MS);
            }
            holds(
                p,
                Some(&primary),
                &boot_routes(p, &g, &[1, 3, 4]),
                now,
                pri_timeout,
            )
        };
        let end = sbfd_restart_hold_end_ns(100);
        assert!(end < (100 + L2_RESTART_HOLD_S) * 1_000 * MS);
        let bound = 101_000 * MS;
        // The verdict is due two never-armed windows after the binding: 4 s at an 80 ms primary
        // timeout, 8 s at 400 ms.
        for (pri_timeout, hold) in [(80 * MS, 6_000 * MS), (400 * MS, 10_000 * MS)] {
            let p = restarted_policy(&cfg, &g, bound);
            assert!(held_at(&p, bound + hold - MS, pri_timeout));
            assert!(!held_at(&p, bound + hold, pri_timeout));
        }
        // A late binding is cut off by the process-wide end.
        let p = restarted_policy(&cfg, &g, end - 1_000 * MS);
        assert!(held_at(&p, end - MS, 80 * MS));
        assert!(!held_at(&p, end, 80 * MS));
        // Rebinding slot 0 does not start the hold over.
        let p = restarted_policy(&cfg, &g, bound);
        p.sbfd
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .on_primary_path_changed_at(105_000 * MS, 10);
        assert!(held_at(&p, bound + 6_000 * MS - MS, 80 * MS));
        assert!(!held_at(&p, bound + 6_000 * MS, 80 * MS));
        // Before the worker has bound the slots only the process-wide end applies.
        let mut p = restarted_policy(&cfg, &g, bound);
        let unbound = SbfdSessionState::new(nid(1), nid(4), 0);
        p.sbfd = Some(std::sync::Arc::new(std::sync::Mutex::new(unbound)));
        assert!(held_at(&p, end - MS, 80 * MS));
    }

    /// The kernel route is slot 1's path but that path is dead too: nothing is worth waiting for.
    #[test]
    fn sbfd_restart_hold_ends_when_slot1_never_answers_on_the_kernel_route() {
        let (cfg, g) = link_down_fixture();
        let start = 101_000 * MS;
        let primary = g.summarize_path(&path_hops(&[1, 2, 4])).unwrap();
        let p = restarted_policy(&cfg, &g, start);
        let boot = boot_routes(&p, &g, &[1, 3, 4]);
        assert!(holds(
            &p,
            Some(&primary),
            &boot,
            start + 1_999 * MS,
            80 * MS
        ));
        assert!(!holds(
            &p,
            Some(&primary),
            &boot,
            start + 2_000 * MS,
            80 * MS
        ));
        // Answered on slot 1, the route is proven and the hold stays.
        for seq in 1..=3 {
            sbfd_reply(
                &mut p.sbfd.as_ref().unwrap().lock().unwrap(),
                1,
                seq,
                start + (1_900 + seq) * MS,
            );
        }
        assert!(holds(
            &p,
            Some(&primary),
            &boot,
            start + 2_000 * MS,
            80 * MS
        ));
    }

    /// The worker's probe tick: a late one is a stall, which restarts the never-armed window of
    /// every session.
    #[test]
    fn sbfd_ticker_restarts_the_never_armed_window_after_a_stall() {
        let session = || {
            let mut st = SbfdSessionState::new(nid(1), nid(4), 0);
            st.on_primary_path_changed_at(0, 0);
            st.pri_hops = path_hops(&[1, 2, 4]);
            st.on_backup_path_changed_at(0, 0);
            st.bk_hops = path_hops(&[1, 3, 4]);
            std::sync::Mutex::new(st)
        };
        // Virtual ticks every 20 ms; `gap` skips that long at 3 s. Returns when the verdict is due.
        let due = |gap: u64| {
            let state = session();
            let mut ticker = SbfdTicker::new(0, 20);
            let (mut now, mut stalls) = (0, 0);
            loop {
                now += if now == 3_000 * MS {
                    20 * MS + gap
                } else {
                    20 * MS
                };
                let (_, stalled) = ticker
                    .tick(now, 80 * MS, std::iter::once(&state))
                    .expect("due");
                let mut st = state.lock().unwrap();
                if now.is_multiple_of(100 * MS) {
                    sbfd_reply(&mut st, 1, now / (20 * MS), now);
                }
                st.note_probe_sent(&Ok(()));
                stalls += u32::from(stalled);
                if stalled || now < ticker.stall_grace_until_ns {
                    continue;
                }
                if st.never_armed_due(now, 80 * MS, 300 * MS, true) {
                    return (now / MS, stalls);
                }
                assert!(now < 30_000 * MS);
            }
        };
        // Held from 2 s, due a window later.
        assert_eq!(due(0), (4_000, 0));
        // A 100 ms stall at 3 s: the window starts over once its grace of 160 ms has passed.
        assert_eq!(due(100 * MS), (5_280, 1));
    }

    /// At a 400 ms primary timeout the verdict is due 8 s after the binding, inside the hold.
    #[test]
    fn sbfd_restart_hold_is_still_on_when_the_never_armed_verdict_falls_due() {
        let (cfg, g) = link_down_fixture();
        let primary = g.summarize_path(&path_hops(&[1, 2, 4])).unwrap();
        let start = 101_000 * MS;
        for pri_timeout in [80 * MS, 400 * MS] {
            let p = restarted_policy(&cfg, &g, start);
            let boot = boot_routes(&p, &g, &[1, 3, 4]);
            let state = p.sbfd.clone().unwrap();
            let due = (1..2_000u64)
                .map(|tick| start + tick * 20 * MS)
                .find(|&now| {
                    let mut st = state.lock().unwrap();
                    if now.is_multiple_of(100 * MS) {
                        sbfd_reply(&mut st, 1, now / (20 * MS), now);
                    }
                    st.note_probe_sent(&Ok(()));
                    st.never_armed_due(now, pri_timeout, 3 * pri_timeout, true)
                });
            let due = due.expect("never armed");
            assert!(
                holds(&p, Some(&primary), &boot, due, pri_timeout),
                "{} ms",
                (due - start) / MS
            );
        }
    }

    /// Netns cases S13 and S15 in virtual time: the pair's primary is dead, the kernel still
    /// forwards over the backup, and nothing is remembered.
    #[test]
    fn sbfd_restart_hold_gives_way_to_the_never_armed_verdict_and_installs_the_kernel_path() {
        let (cfg, mut g) = link_down_fixture();
        g.edges.retain(|k, _| k.src != nid(5) && k.dst != nid(5));
        let primary = g.summarize_path(&path_hops(&[1, 2, 4])).unwrap();
        let start = 101_000 * MS;
        let handle = SbfdSessionHandle {
            policy_indices: vec![0],
            state: std::sync::Arc::new(std::sync::Mutex::new(SbfdSessionState::new(
                nid(1),
                nid(4),
                0,
            ))),
            plan: Default::default(),
        };
        let mut p = restarted_policy(&cfg, &g, start);
        p.sbfd = Some(std::sync::Arc::clone(&handle.state));
        let boot = boot_routes(&p, &g, &[1, 3, 4]);
        sync_sbfd_session_plans(
            std::slice::from_ref(&handle),
            std::slice::from_ref(&p),
            &test_backend_ctx(),
            &cfg,
            false,
        );
        let (mut was_ready, mut pri_gen, mut bk_gen) = (false, 0, 0);
        assert!(sync_sbfd_slots(
            &handle.plan,
            &handle.state,
            &mut was_ready,
            &mut pri_gen,
            &mut bk_gen,
            start,
            0
        ));
        let due = (1..1_000u64)
            .map(|tick| start + tick * 20 * MS)
            .find(|&now| {
                if now.is_multiple_of(1_000 * MS) {
                    assert!(
                        holds(&p, Some(&primary), &boot, now, 80 * MS),
                        "at {} ms",
                        now / MS
                    );
                }
                let mut st = handle.state.lock().unwrap();
                if now.is_multiple_of(100 * MS) {
                    sbfd_reply(&mut st, 1, now / (20 * MS), now);
                }
                st.note_probe_sent(&Ok(()));
                st.never_armed_due(now, 80 * MS, 300 * MS, true)
            });
        let now = due.expect("never armed");
        let verdict = gate_sbfd_verdict(
            &handle.plan,
            &handle.state,
            (pri_gen, bk_gen),
            now,
            false,
            true,
        );
        assert!(matches!(verdict, SbfdVerdict::Latched));

        let memory = p.path_memory(now, 300 * MS);
        let params = SolveParams::for_rule(cfg.probe.node_id, &p.rule, 5, 0, true);
        let down = BTreeSet::new();
        let view = PathView {
            graph: &g,
            reopt_graph: &g,
            c_nodes: None,
            params: &params,
            down: &down,
            active: None,
            cur_valid: true,
            cur_cost: None,
            hyst_abs_ms: cfg.hysteresis_abs_ms,
            hyst_rtt_pct: cfg.hysteresis_rtt_pct,
            congested: false,
        };
        let choice = apply_path_memory(
            memory.as_ref(),
            &view,
            Some(primary.clone()),
            p.primary_slot_path.clone(),
            p.backup.clone(),
        );
        p.primary_slot_path = choice.pri_slot;
        p.backup = choice.bk_slot;
        let cand = choice.cand.expect("candidate");
        assert_eq!(cand.hops, path_hops(&[1, 3, 4]));
        assert!(!holds(&p, Some(&cand), &boot, now, 80 * MS));
    }

    #[test]
    fn link_down_keeps_fully_live_backup() {
        let (cfg, mut g) = link_down_fixture();
        let p = link_down_policy(&cfg, &g);
        mark_down(&mut g, 1, 2);
        assert_eq!(
            link_down_targets(&cfg, p, &g, &[2]),
            vec![vec![nid(1), nid(3), nid(4)]]
        );
    }

    #[test]
    fn link_down_skips_backup_crossing_down_remote_edge() {
        let (cfg, mut g) = link_down_fixture();
        let p = link_down_policy(&cfg, &g);
        mark_down(&mut g, 1, 2);
        mark_down(&mut g, 3, 4);
        assert_eq!(
            link_down_targets(&cfg, p, &g, &[2]),
            vec![vec![nid(1), nid(5), nid(4)]]
        );
    }

    #[test]
    fn link_down_skips_backup_with_missing_remote_edge() {
        let (cfg, mut g) = link_down_fixture();
        let p = link_down_policy(&cfg, &g);
        mark_down(&mut g, 1, 2);
        g.edges.remove(&veer_common::EdgeKey::new(nid(3), nid(4)));
        assert_eq!(
            link_down_targets(&cfg, p, &g, &[2]),
            vec![vec![nid(1), nid(5), nid(4)]]
        );
    }

    #[test]
    fn link_down_no_plan_when_every_alternative_crosses_down_edge() {
        let (cfg, mut g) = link_down_fixture();
        let p = link_down_policy(&cfg, &g);
        mark_down(&mut g, 1, 2);
        mark_down(&mut g, 3, 4);
        mark_down(&mut g, 5, 4);
        assert!(link_down_targets(&cfg, p, &g, &[2]).is_empty());
    }

    #[test]
    fn link_down_rejects_backup_first_hop_in_all_down_even_if_edge_unmarked() {
        let (cfg, mut g) = link_down_fixture();
        let p = link_down_policy(&cfg, &g);
        mark_down(&mut g, 1, 2);
        assert_eq!(
            link_down_targets(&cfg, p, &g, &[2, 3]),
            vec![vec![nid(1), nid(5), nid(4)]]
        );
    }

    #[test]
    fn fast_failover_uses_scoped_real_latency_before_unit_cost() {
        let (cfg, mut g) = link_down_fixture();
        let mut p = link_down_policy(&cfg, &g);
        p.backup = None;
        // Unit cost prefers the single 80 ms hop; an unrelated cycle (C = {8, 9}) is active.
        let slow = veer_cspf::GraphEdge {
            delay_ms: 80.0,
            rtt_ms: 160.0,
            ..g.edges[&veer_common::EdgeKey::new(nid(1), nid(5))]
        };
        g.insert_edge(nid(1), nid(4), slow);
        g.negative_cycle = true;
        let c_nodes = BTreeSet::from([nid(8), nid(9)]);
        let all_down = BTreeSet::from([nid(2)]);
        let down_edges = BTreeSet::from([veer_common::EdgeKey::new(nid(1), nid(2))]);
        mark_down(&mut g, 1, 2);
        for objective in [ObjectiveKind::MinLatency, ObjectiveKind::DisjointPair] {
            p.rule.objective = objective;
            let ps = std::slice::from_ref(&p);
            for plans in [
                collect_link_down_plans(&cfg, ps, &g, Some(&c_nodes), &all_down, false),
                collect_urgent_lsa_plans(
                    &cfg,
                    ps,
                    &g,
                    &down_edges,
                    Some(&c_nodes),
                    &all_down,
                    false,
                ),
            ] {
                assert_eq!(plans.len(), 1);
                assert_eq!(
                    plans[0].2.hops,
                    vec![nid(1), nid(5), nid(4)],
                    "{objective:?}"
                );
            }
        }
    }

    #[test]
    fn link_down_solve_avoids_down_first_hop_with_unmarked_edge() {
        let (cfg, mut g) = link_down_fixture();
        let mut p = link_down_policy(&cfg, &g);
        p.backup = None;
        let slow = veer_cspf::GraphEdge {
            delay_ms: 80.0,
            rtt_ms: 160.0,
            ..g.edges[&veer_common::EdgeKey::new(nid(1), nid(5))]
        };
        g.insert_edge(nid(1), nid(4), slow);
        mark_down(&mut g, 1, 2);
        mark_down(&mut g, 3, 4);
        // Peer 5 is down, but 1 -> 5 is still unmarked and on the cheapest path.
        let all_down = BTreeSet::from([nid(2), nid(5)]);
        let c_nodes = BTreeSet::from([nid(8), nid(9)]);
        for (negative_cycle, scope) in [(false, None), (true, Some(&c_nodes))] {
            g.negative_cycle = negative_cycle;
            let targets: Vec<_> = collect_link_down_plans(
                &cfg,
                std::slice::from_ref(&p),
                &g,
                scope,
                &all_down,
                false,
            )
            .into_iter()
            .map(|(_, _, target)| target.hops)
            .collect();
            assert_eq!(
                targets,
                vec![vec![nid(1), nid(4)]],
                "scoped={negative_cycle}"
            );
        }
    }

    #[test]
    fn urgent_lsa_fallback_never_uses_down_first_hop() {
        let (cfg, mut g) = link_down_fixture();
        let p = link_down_policy(&cfg, &g);
        mark_down(&mut g, 2, 4);
        mark_down(&mut g, 3, 4);
        let down_edges = BTreeSet::from([veer_common::EdgeKey::new(nid(2), nid(4))]);
        // Carrier to 5 is down, but 1 -> 5 is still unmarked in the graph.
        let all_down = BTreeSet::from([nid(5)]);
        let plans = collect_urgent_lsa_plans(
            &cfg,
            std::slice::from_ref(&p),
            &g,
            &down_edges,
            None,
            &all_down,
            false,
        );
        assert!(plans.is_empty());

        // A costlier live path must be found rather than the cheaper one via 5.
        let via6 = veer_cspf::GraphEdge {
            delay_ms: 40.0,
            rtt_ms: 80.0,
            ..g.edges[&veer_common::EdgeKey::new(nid(1), nid(5))]
        };
        g.insert_edge(nid(1), nid(6), via6);
        g.insert_edge(nid(6), nid(4), via6);
        let targets: Vec<_> =
            collect_urgent_lsa_plans(&cfg, &[p], &g, &down_edges, None, &all_down, false)
                .into_iter()
                .map(|(_, _, target)| target.hops)
                .collect();
        assert_eq!(targets, vec![vec![nid(1), nid(6), nid(4)]]);
    }
}
