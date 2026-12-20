// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::api::{
    serve_agent_http, AgentExtraCounters, ApiSnapshot, EbpfMetricsSnapshot, LazyApiCache,
    PolicyPathSnapshot, SbfdMetricsSnapshot, SecTickTimingsUs,
};
use crate::compute::{
    eval_path_in_graph, lsa_entries_changed, run_compute_job, ComputeReq, ComputeResp,
    PolicyRuntime, SbfdRuntime, UrgentLsaDamp,
};
use crate::dataplane_sync::{
    apply_failover_2pc, apply_failovers_batch_2pc, compile_policy_route, ensure_neighbor_locators,
    sync_probe_tables,
};
use crate::flex_runtime::{apply_flex_plans, FlexAlgoRuntime, FlexAlgoStatusSnapshot};
use crate::netns_io::{
    check_iface_up, check_nf_hooks_guardrail, now_unix_ms, open_agent_netns_sockets,
    wait_shutdown_signal,
};
use crate::policy_guard::{PolicyGuard, PolicyTuneSnapshot, TuneCommand};
use crate::rx::{handle_rx_frame, RxFrameCtx};
use crate::sbfd::{
    decode_sbfd, encode_sbfd, open_sbfd_reflector_in_netns, open_sbfd_shared_tx_in_netns,
    open_sbfd_tx_pair_in_netns, recv_udp_with_kernel_ts, try_recv_udp_with_kernel_ts, SbfdKey,
    SbfdPacket, SbfdSessionState, SBFD_RECOVERY_HOLD_NS,
};
use crate::shipper::spawn_event_shipper;
use crate::wg_nat::WgNatRuntime;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{Ipv6Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use te_common::{
    encode_edge_lsa_fragments_with_caps, encode_probe_with_key, parse_ipv4_cidr, AbstractPath,
    AgentConfig, EdgeKey, EdgeLsaEntry, NatRole, NodeId, NodeKeyCache, ObjectiveKind, ProbePacket,
    TeEvent, LSA_CAP_FLEX_ALGO, LSA_CAP_WG_NAT, LSA_FLAG_IFACE_DOWN, LSA_FLAG_LINK_DOWN,
    LSA_FLAG_MTU_VERIFIED,
};
use te_cspf::{
    solve_color10_with_fallback, solve_color20_widest_path, solve_color30_disjoint_pair,
    AntiFlapConfig, AntiFlapState, GraphEdge, Proposal, TopologyGraph,
};
use te_dataplane::{create_backend, BackendContext, DesiredRoute, NetnsRouteProgrammer, RouteKey};
use te_probe::clock::{generate_boot_epoch, mono_raw_ns};
use te_probe::gauge::{
    detect_clock_step_on_node, solve_gauge_warm, DirectedObservation, GaugeSolution,
    GaugeWarmState,
};
use te_probe::lsa::LsaDb;
use te_probe::metrics::{Counters, TelemetrySnapshot};
use te_probe::mtu::{run_mtu_probe_for_adj, MtuState};
use te_probe::stats::{IfaceRateTracker, IncomingEdgeStats};
use tokio::net::{TcpListener, UdpSocket};

pub(crate) fn run_agent(cfg_path: PathBuf, rollback_mode: bool) -> Result<(), String> {
    let cfg = AgentConfig::from_file(&cfg_path)?;
    check_nf_hooks_guardrail(cfg.probe.allow_nonzero_nf_hooks)?;

    // Build list of all interfaces we need indices for (sr0 + adj ifaces + mpls carrier ifaces).
    let mut nl_ifaces: Vec<String> = vec![cfg.sr_dev.clone()];
    for adj in &cfg.probe.adjacencies {
        nl_ifaces.push(adj.iface.clone());
    }
    for m in cfg.mpls_neighbors.values() {
        if !nl_ifaces.contains(&m.iface) {
            nl_ifaces.push(m.iface.clone());
        }
    }
    let mut programmer =
        NetnsRouteProgrammer::open(&cfg.probe.netns, cfg.route_proto, &cfg.sr_dev, &nl_ifaces)?;

    if rollback_mode {
        if let Some(ref state_path) = cfg.wg_state_path {
            match WgNatRuntime::rollback_saved_endpoints(&cfg.probe.netns, state_path) {
                Ok(n) if n > 0 => {
                    println!("rollback complete: restored {n} WireGuard peer endpoints from {state_path}");
                }
                Ok(_) => {}
                Err(e) => eprintln!("WARN WireGuard endpoint rollback failed: {e}"),
            }
        }
        let mut protos = vec![cfg.route_proto];
        for fa in &cfg.flex_algos {
            if !protos.contains(&fa.route_proto) {
                protos.push(fa.route_proto);
            }
        }
        let removed = programmer.rollback_protos(&protos)?;
        println!(
            "rollback complete: removed {removed} proto {protos:?} routes/rules/nexthops from netns {}",
            cfg.probe.netns
        );
        return Ok(());
    }

    let start_time_unix_s = now_unix_ms() / 1000;
    let psk = cfg.probe.psk_bytes()?;
    let mut boot_epoch = generate_boot_epoch()?;
    let (std_sockets, mut nl_stats) =
        open_agent_netns_sockets(&cfg.probe.netns, &cfg.probe.adjacencies, cfg.probe.probe_port)?;

    // Protect SID blocks from skb->mark hijacking + blackhole guard.
    let usid_block: Ipv6Addr = format!("{}::", cfg.usid_prefix).parse().map_err(|e| format!("{e}"))?;
    let full_block: Ipv6Addr = format!("{}::", cfg.full_prefix).parse().map_err(|e| format!("{e}"))?;
    programmer.ensure_v6_main_rule(100, usid_block, 32)?;
    programmer.ensure_v6_main_rule(101, full_block, 32)?;
    programmer.ensure_v6_blackhole(usid_block, 32)?;
    programmer.ensure_v6_blackhole(full_block, 32)?;

    // Ensure static neighbor IPv6 locator routes exist (prevents wipe on link flap).
    let mut locator_repair_errors = ensure_neighbor_locators(&mut programmer, &cfg);

    // Pre-derive S-BFD BLAKE3 key ONCE at startup (Mythos M3).
    let sbfd_key = SbfdKey::from_psk(&psk);

    // Optional automatic fwmark -> policy table rules (proto-owned for clean rollback).
    let mut sbfd_init_specs: Vec<(usize, NodeId, std::net::Ipv4Addr, std::net::Ipv4Addr, u32, u32)> = Vec::new();
    if cfg.manage_fwmark_rules {
        let mut seen_color_table = BTreeSet::new();
        let mut pref = 800u32;
        for (idx, p) in cfg.policies.iter().enumerate() {
            if seen_color_table.insert((p.color.0, p.table_id)) {
                if let Err(e) = programmer.ensure_v4_fwmark_rule(pref, p.color.0 as u32, p.table_id) {
                    eprintln!("WARN fwmark rule pref={pref} failed: {e}");
                }
                pref += 1;
            }
            if p.objective == ObjectiveKind::DisjointPair {
                if let (Some(pt), Some(bt), Some(dst_ip), Some(src_ip)) = (
                    p.primary_probe_table,
                    p.backup_probe_table,
                    p.fast_probe_dst,
                    p.fast_probe_src,
                ) {
                    let sbfd_i = sbfd_init_specs.len() as u32;
                    let _ = programmer.ensure_v4_fwmark_rule(790 + sbfd_i * 2, pt, pt);
                    let _ = programmer.ensure_v4_fwmark_rule(791 + sbfd_i * 2, bt, bt);
                    sbfd_init_specs.push((idx, p.endpoint, dst_ip, src_ip, pt, bt));
                }
            }
        }
    }

    // Graceful degradation (Mythos M4): optional S-BFD socket failure never aborts te-agent startup!
    let refl_ip = cfg.fast_probe_reflector_ip.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
    let sbfd_refl_std = match open_sbfd_reflector_in_netns(&cfg.probe.netns, &cfg.vrf_name, refl_ip, cfg.fast_probe_port) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("WARN S-BFD reflector disabled: {e}");
            None
        }
    };
    let mut sbfd_tx_pairs = Vec::new();
    for spec in &sbfd_init_specs {
        match open_sbfd_tx_pair_in_netns(&cfg.probe.netns, &cfg.vrf_name, spec.3, spec.4, spec.5) {
            Ok((sp, sb)) => sbfd_tx_pairs.push((*spec, sp, sb)),
            Err(e) => eprintln!("WARN S-BFD session for policy idx={} disabled: {e}", spec.0),
        }
    }

    // Startup reconciliation: record existing routes (DO NOT flush and DO NOT clobber before convergence!).
    let boot_routes = programmer.dump_managed_v4_routes()?;
    let mut desired_keys = BTreeSet::new();
    for p in &cfg.policies {
        let (dst, prefix_len) = parse_ipv4_cidr(&p.dst_prefix)?;
        desired_keys.insert(RouteKey { table_id: p.table_id, dst, prefix_len });
        if let Some(pt) = p.primary_probe_table {
            desired_keys.insert(RouteKey { table_id: pt, dst, prefix_len });
        }
        if let Some(bt) = p.backup_probe_table {
            desired_keys.insert(RouteKey { table_id: bt, dst, prefix_len });
        }
    }
    eprintln!(
        "te-agent startup reconciliation: {} existing proto {} routes, {} configured policies",
        boot_routes.len(), cfg.route_proto, desired_keys.len()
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
    let backend_ctx = BackendContext {
        route_proto: cfg.route_proto,
        sr_dev: cfg.sr_dev.clone(),
        usid_prefix: cfg.usid_prefix.clone(),
        full_prefix: cfg.full_prefix.clone(),
        service_func: cfg.service_func,
        mpls_neighbors,
        mpls_adj_labels,
        mpls_node_labels,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("tokio init failed: {e}"))?;

    rt.block_on(async move {
        let mut adj_sockets: BTreeMap<NodeId, Arc<UdpSocket>> = BTreeMap::new();
        for (peer_id, std_s) in std_sockets {
            adj_sockets.insert(peer_id, Arc::new(UdpSocket::from_std(std_s).map_err(|e| e.to_string())?));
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
        let (rx_tx, mut rx_ch) = tokio::sync::mpsc::channel::<(NodeId, Vec<u8>, i64)>(256);
        for adj in &cfg.probe.adjacencies {
            let sock = Arc::clone(&adj_sockets[&adj.peer_id]);
            let tx = rx_tx.clone();
            let drops = Arc::clone(&rx_drops);
            let peer_id = adj.peer_id;
            let expected_ip = adj.remote_addr;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 9024];
                loop {
                    match recv_udp_with_kernel_ts(&sock, &mut buf).await {
                        Ok((n, src, rx_ns)) => {
                            if src.ip() != expected_ip { continue; }
                            if tx.try_send((peer_id, buf[..n].to_vec(), rx_ns)).is_err() {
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
        drop(rx_tx);

        let mut node_names = BTreeMap::new();
        node_names.insert(cfg.probe.node_id, cfg.probe.node_name.clone());
        let mut adj_map = BTreeMap::new();
        let mut mtu_states = BTreeMap::new();
        let mut counters = Counters::default();
        for adj in &cfg.probe.adjacencies {
            node_names.insert(adj.peer_id, adj.peer_name.clone());
            adj_map.insert(adj.peer_id, adj.clone());
            mtu_states.insert(adj.peer_id, MtuState::new(adj.configured_mtu));
            counters.adj_configured_mtu.insert((adj.peer_id, adj.iface.clone()), adj.configured_mtu);
            counters.adj_effective_mtu.insert((adj.peer_id, adj.iface.clone()), 1280);
            counters.adj_mtu_verified.insert((adj.peer_id, adj.iface.clone()), false);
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
                    }),
                    backup: None,
                    primary_slot_path: None,
                    pri_path_gen: 0,
                    bk_path_gen: 0,
                    using_backup: false,
                    last_desired: None,
                    last_summary: String::new(),
                    last_route_mtu: 0,
                    last_inner_mtu: 0,
                    runtime_switches: 0,
                    frozen: false,
                    degraded: false,
                    in_sync: false,
                }
            })
            .collect();

        let mut incoming: BTreeMap<NodeId, IncomingEdgeStats> = BTreeMap::new();
        let mut tx_seq: BTreeMap<NodeId, u64> = BTreeMap::new();
        let mut rate_trackers: BTreeMap<String, IfaceRateTracker> = BTreeMap::new();
        let mut prev_remote_raw: BTreeMap<EdgeKey, i64> = BTreeMap::new();
        let mut lsa_db = LsaDb::new(cfg.probe.lsa_ttl_s);
        let mut flex_rt = FlexAlgoRuntime::new(&cfg);
        let mut last_flex_snaps: Vec<FlexAlgoStatusSnapshot> = Vec::new();
        let mut wg_nat = WgNatRuntime::new(&cfg);
        let mut wg_nudge_peers: Vec<NodeId> = Vec::new();
        let mut wg_client: Option<te_dataplane::WgNetlinkClient> = if cfg.nat_role != NatRole::Disabled {
            match te_dataplane::WgNetlinkClient::open(&cfg.probe.netns) {
                Ok(c) => Some(c),
                Err(e) => {
                    eprintln!("WARN WireGuard genl unavailable (NAT traversal disabled): {e}");
                    None
                }
            }
        } else {
            None
        };
        let allow_full_wg_ip = cfg
            .probe
            .metrics_bind
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|sa| sa.ip().is_loopback());
        // Opus P1-7: v0.2.0 nodes unconditionally advertise MsgType 5..=8 relay capability
        // so non-participating v0.2.0 core relays never block cluster-wide gating.
        let lsa_caps: u8 = LSA_CAP_FLEX_ALGO | LSA_CAP_WG_NAT;
        let mut lsa_seq: u64 = 0;
        let mut mtu_seq: u32 = 0;
        let mut startup_ticks: u64 = 0;
        let mut last_lsa_sec: u64 = 0;
        let mut last_sent_entries: Vec<EdgeLsaEntry> = Vec::new();
        let mut reconciled_orphans = false;
        let mut events: VecDeque<TeEvent> = VecDeque::with_capacity(64);
        let mut events_gen: u64 = 0;
        let mut verify_errors: u64 = 0;
        let mut apply_errors: u64 = 0;
        let mut lsa_encode_errors: u64 = 0;
        let mut sbfd_stall_skips: u64 = 0;
        let mut compute_offload_drops: u64 = 0;
        let mut topology_gen: u64 = 0;
        let mut prev_down_peers: BTreeSet<NodeId> = BTreeSet::new();
        let mut silent_down_peers: BTreeSet<NodeId> = BTreeSet::new();
        let mut consecutive_stall_skips: u32 = 0;
        let mut probe_stall_grace_until_ns: i64 = 0;
        let mut nf_frozen = false;

        // P0-6: Pre-derive local & neighbor BLAKE3 keys once at startup.
        let mut key_cache = NodeKeyCache::new();
        let my_auth_key = key_cache.get_or_derive(&psk, cfg.probe.node_id);
        for adj in &cfg.probe.adjacencies {
            let _ = key_cache.get_or_derive(&psk, adj.peer_id);
        }

        // P0-7: Cached eBPF map reader (refreshed every 5 s instead of every 1 s).
        let mut ebpf_reader: Option<te_ebpf::EbpfReader> = cfg
            .ebpf_pin_dir
            .as_ref()
            .map(|dir| te_ebpf::EbpfReader::new(dir.clone(), cfg.end_bpf_pin_path.clone()));
        let mut cached_ebpf_snap: Option<EbpfMetricsSnapshot> = None;

        // P0-8: Per-phase timings & sliding 60 s max stall tracking.
        let mut timings_us = SecTickTimingsUs::default();
        let mut tick_max_window: VecDeque<(u64, u64)> = VecDeque::with_capacity(64);
        let mut stall_max_window: VecDeque<(u64, u64)> = VecDeque::with_capacity(64);
        let mut last_sbfd_tick_ns: u64 = mono_raw_ns().max(0) as u64;
        let mut sbfd_stall_grace_until_ns: u64 = 0;
        let mut last_probe_tick_ns: u64 = mono_raw_ns().max(0) as u64;
        let mut sbfd_tick_count: u64 = 0;
        let pri_timeout_ns = cfg.fast_probe_timeout_ms.saturating_mul(1_000_000);
        let bk_timeout_ns = (cfg.fast_probe_interval_ms.saturating_mul(5).saturating_mul(3))
            .max(cfg.fast_probe_timeout_ms.saturating_mul(3))
            .saturating_mul(1_000_000);
        let probe_silent_thr_ns = (cfg.probe.probe_interval_ms.saturating_mul(3)).max(300) as i64 * 1_000_000;
        let lsa_ttl_cfg = cfg.lsa_flood_ttl.clamp(1, 16);

        // P2-5: Optional off-thread compute worker (`te-compute`) keeping gauge/CSPF off the reactor.
        let mut inline_warm = GaugeWarmState::default();
        let mut compute_tx_opt: Option<std::sync::mpsc::SyncSender<ComputeReq>> = None;
        let mut compute_rx_opt: Option<tokio::sync::mpsc::Receiver<ComputeResp>> = None;
        if cfg.offload_compute_thread {
            let (creq_tx, creq_rx) = std::sync::mpsc::sync_channel::<ComputeReq>(1);
            let (cresp_tx, cresp_rx) = tokio::sync::mpsc::channel::<ComputeResp>(2);
            match std::thread::Builder::new()
                .name("te-compute".to_string())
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
                    eprintln!("WARN te-compute thread spawn failed (using inline compute): {e}");
                }
            }
        }

        // P0-2: Non-blocking `RTMGRP_LINK` AsyncFd for sub-5ms local interface down/up events.
        #[cfg(target_os = "linux")]
        let link_ev_async: Option<tokio::io::unix::AsyncFd<std::os::unix::io::OwnedFd>> = {
            use std::os::unix::io::FromRawFd;
            match te_dataplane::netlink::open_link_events_in_netns(&cfg.probe.netns) {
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

        if let Some(refl_std) = sbfd_refl_std {
            let refl_sock = Arc::new(UdpSocket::from_std(refl_std).map_err(|e| e.to_string())?);
            let key_r = sbfd_key;
            let my_id = cfg.probe.node_id;
            tokio::spawn(async move {
                let mut buf = [0u8; 128];
                loop {
                    match refl_sock.recv_from(&mut buf).await {
                        Ok((n, src)) => {
                            if let Some(pkt) = decode_sbfd(&buf[..n], &key_r) {
                                if !pkt.is_reply && pkt.dst == my_id {
                                    let reply = SbfdPacket {
                                        is_reply: true,
                                        path_slot: pkt.path_slot,
                                        src: my_id,
                                        dst: pkt.src,
                                        seq: pkt.seq,
                                        tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                                    };
                                    let wire = encode_sbfd(&reply, &key_r);
                                    let _ = refl_sock.send_to(&wire, src).await;
                                }
                            }
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    }
                }
            });
        }

        // P2-4: Deduplicate S-BFD sessions sharing identical `(endpoint, dst_ip, pt, bt)`.
        let mut sbfd_sessions: Vec<SbfdRuntime> = Vec::new();
        let mut sbfd_dedup: BTreeMap<(NodeId, std::net::Ipv4Addr, u32, u32), usize> = BTreeMap::new();
        let now_boot_u = mono_raw_ns().max(0) as u64;
        for ((pidx, dst_id, dst_ip, src_ip, pt, bt), sp_std, sb_std) in sbfd_tx_pairs {
            let dkey = (dst_id, dst_ip, pt, bt);
            if let Some(&existing_idx) = sbfd_dedup.get(&dkey) {
                sbfd_sessions[existing_idx].policy_indices.push(pidx);
                drop(sp_std);
                drop(sb_std);
                continue;
            }
            let sp_clone = sp_std.try_clone().map_err(|e| e.to_string())?;
            let sb_clone = sb_std.try_clone().map_err(|e| e.to_string())?;
            let tx_pri = Arc::new(UdpSocket::from_std(sp_std).map_err(|e| e.to_string())?);
            let tx_bk = Arc::new(UdpSocket::from_std(sb_std).map_err(|e| e.to_string())?);
            let state = Arc::new(std::sync::Mutex::new(SbfdSessionState::new(
                cfg.probe.node_id,
                dst_id,
                now_boot_u,
            )));
            let shared_tx_std = if cfg.sbfd_shared_socket {
                match open_sbfd_shared_tx_in_netns(&cfg.probe.netns, &cfg.vrf_name, src_ip) {
                    Ok(s_std) => match s_std.try_clone() {
                        Ok(s_clone) => match UdpSocket::from_std(s_std) {
                            Ok(s_async) => {
                                let s_arc = Arc::new(s_async);
                                let st = Arc::clone(&state);
                                let key_r = sbfd_key;
                                tokio::spawn(async move {
                                    let mut buf = [0u8; 128];
                                    loop {
                                        match recv_udp_with_kernel_ts(&s_arc, &mut buf).await {
                                            Ok((n, _, rx_i64)) => {
                                                let rx_u = rx_i64.max(0) as u64;
                                                if let Some(pkt) = decode_sbfd(&buf[..n], &key_r) {
                                                    st.lock().unwrap().on_reply(&pkt, rx_u);
                                                }
                                            }
                                            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                                        }
                                    }
                                });
                                Some(Arc::new(s_clone))
                            }
                            Err(e) => {
                                eprintln!("WARN sbfd_shared_socket from_std failed: {e}");
                                None
                            }
                        },
                        Err(e) => {
                            eprintln!("WARN sbfd_shared_socket try_clone failed: {e}");
                            None
                        }
                    },
                    Err(e) => {
                        eprintln!("WARN sbfd_shared_socket disabled: {e}");
                        None
                    }
                }
            } else {
                None
            };
            for sock in [&tx_pri, &tx_bk] {
                let s = Arc::clone(sock);
                let st = Arc::clone(&state);
                let key_r = sbfd_key;
                tokio::spawn(async move {
                    let mut buf = [0u8; 128];
                    loop {
                        match recv_udp_with_kernel_ts(&s, &mut buf).await {
                            Ok((n, _, rx_i64)) => {
                                let rx_u = rx_i64.max(0) as u64;
                                if let Some(pkt) = decode_sbfd(&buf[..n], &key_r) {
                                    st.lock().unwrap().on_reply(&pkt, rx_u);
                                }
                            }
                            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                        }
                    }
                });
            }
            sbfd_dedup.insert(dkey, sbfd_sessions.len());
            sbfd_sessions.push(SbfdRuntime {
                policy_indices: vec![pidx],
                dst_id,
                dst_ip,
                tx_pri,
                tx_bk,
                tx_pri_std: Arc::new(sp_clone),
                tx_bk_std: Arc::new(sb_clone),
                shared_tx_std,
                pri_mark: pt,
                bk_mark: bt,
                state,
                seq: 0,
                last_pri_gen: 0,
                last_bk_gen: 0,
                last_eval_deadline_ns: 0,
                backoff_until_ns: 0,
            });
        }

        let mut ebpf_read_errors: u64 = 0;
        let mut urgent_lsa_damp: BTreeMap<NodeId, UrgentLsaDamp> = BTreeMap::new();
        let mut sbfd_tick = tokio::time::interval(Duration::from_millis(cfg.fast_probe_interval_ms));
        sbfd_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut last_local_entries: Vec<EdgeLsaEntry> = Vec::new();
        let mut last_graph = TopologyGraph::new();
        let mut last_solution: Option<GaugeSolution> = None;
        // P0-2: Demote ioctl polling to 1000 ms safety net (RTMGRP_LINK drives sub-5ms detection).
        let mut link_watch_tick = tokio::time::interval(Duration::from_millis(1000));
        link_watch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sec_tick = tokio::time::interval(Duration::from_secs(1));
        sec_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut mtu_tick = tokio::time::interval(Duration::from_secs(cfg.probe.mtu_interval_s.max(10)));
        mtu_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        eprintln!(
            "veerd {} started: node={}({}) backend={} proto={} policies={} epoch={}",
            env!("CARGO_PKG_VERSION"), cfg.probe.node_name, cfg.probe.node_id, cfg.default_backend.as_str(), cfg.route_proto, policies.len(), boot_epoch
        );

        let shutdown = wait_shutdown_signal();
        tokio::pin!(shutdown);

        loop {
            // P0-3 + P0-5: Compute nearest sub-second silent probe deadline & S-BFD failover deadline.
            let now_loop_ns = mono_raw_ns().max(0) as u64;
            let mut next_sbfd_dl: Option<u64> = None;
            for sess in &sbfd_sessions {
                if let Some(d) = sess.state.lock().unwrap().next_failover_deadline_ns(pri_timeout_ns) {
                    if d <= sess.last_eval_deadline_ns {
                        continue;
                    }
                    let d = d.max(sbfd_stall_grace_until_ns).max(sess.backoff_until_ns);
                    next_sbfd_dl = Some(next_sbfd_dl.map_or(d, |cur| cur.min(d)));
                }
            }
            let mut next_silent_dl: Option<i64> = None;
            for st in incoming.values() {
                if let Some(d) = st.silent_deadline_ns(probe_silent_thr_ns) {
                    let d = d.max(probe_stall_grace_until_ns);
                    next_silent_dl = Some(next_silent_dl.map_or(d, |cur| cur.min(d)));
                }
            }
            let sbfd_wait_dur = next_sbfd_dl.map(|d| Duration::from_nanos(d.saturating_sub(now_loop_ns)));
            let silent_wait_dur = next_silent_dl.map(|d| Duration::from_nanos((d - now_loop_ns as i64).max(0) as u64));

            tokio::select! {
                _ = &mut shutdown => {
                    eprintln!("te-agent shutting down cleanly (installed proto {} routes stay intact)", cfg.route_proto);
                    break;
                }
                _ = async {
                    match sbfd_wait_dur {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // P0-5 + P1-1 + P1-4: Immediate S-BFD deadline check with bounded drain, stall guard & backoff.
                    let now_u = mono_raw_ns().max(0) as u64;
                    let mut dbuf = [0u8; 128];
                    for sess in &mut sbfd_sessions {
                        for std_s in [&sess.tx_pri_std, &sess.tx_bk_std] {
                            for _ in 0..64 {
                                let Ok((n, _, rx_i64)) = try_recv_udp_with_kernel_ts(std_s, &mut dbuf) else { break };
                                if let Some(pkt) = decode_sbfd(&dbuf[..n], &sbfd_key) {
                                    sess.state.lock().unwrap().on_reply(&pkt, rx_i64.max(0) as u64);
                                }
                            }
                        }
                        if let Some(ref sstd) = sess.shared_tx_std {
                            for _ in 0..64 {
                                let Ok((n, _, rx_i64)) = try_recv_udp_with_kernel_ts(sstd, &mut dbuf) else { break };
                                if let Some(pkt) = decode_sbfd(&dbuf[..n], &sbfd_key) {
                                    sess.state.lock().unwrap().on_reply(&pkt, rx_i64.max(0) as u64);
                                }
                            }
                        }
                    }
                    let expected_ns = cfg.fast_probe_interval_ms.saturating_mul(1_000_000);
                    let gap_ns = now_u.saturating_sub(last_sbfd_tick_ns);
                    if gap_ns > expected_ns.saturating_mul(2) && consecutive_stall_skips < 5 {
                        consecutive_stall_skips += 1;
                        let stall_us = (gap_ns - expected_ns) / 1000;
                        stall_max_window.push_back((now_u / 1_000_000_000, stall_us));
                        while let Some(&(t, _)) = stall_max_window.front() {
                            if (now_u / 1_000_000_000).saturating_sub(t) > 60 { stall_max_window.pop_front(); } else { break; }
                        }
                        if !sbfd_sessions.is_empty() {
                            sbfd_stall_skips += 1;
                        }
                        last_sbfd_tick_ns = now_u;
                        sbfd_stall_grace_until_ns = now_u.saturating_add(pri_timeout_ns.saturating_mul(2));
                    } else if now_u >= sbfd_stall_grace_until_ns {
                        consecutive_stall_skips = 0;
                        for sess in &mut sbfd_sessions {
                            if now_u < sess.backoff_until_ns {
                                continue;
                            }
                            let (eval_dl, do_failover) = {
                                let mut st = sess.state.lock().unwrap();
                                let _ = st.check_recovery(now_u, pri_timeout_ns, SBFD_RECOVERY_HOLD_NS);
                                let dl = st.next_failover_deadline_ns(pri_timeout_ns).unwrap_or(0);
                                (dl, st.should_failover(now_u, pri_timeout_ns, bk_timeout_ns))
                            };
                            if eval_dl == 0 || eval_dl <= sess.last_eval_deadline_ns {
                                continue;
                            }
                            if do_failover {
                                let mut plans = Vec::new();
                                for &pidx in &sess.policy_indices {
                                    if let (Some(cur), Some(bk)) = (policies[pidx].sm.active.clone(), policies[pidx].backup.clone()) {
                                        if cur.hops != bk.hops {
                                            plans.push((pidx, cur, bk));
                                        }
                                    }
                                }
                                if plans.is_empty() {
                                    sess.state.lock().unwrap().mark_failed_over();
                                    sess.last_eval_deadline_ns = eval_dl;
                                } else {
                                    let mono_s = now_u / 1_000_000_000;
                                    let ok = apply_failovers_batch_2pc(
                                        &mut programmer, &backend_ctx, &cfg, &mut policies, plans,
                                        "fast_e2e_sbfd_failover", mono_s, &mut events, &shipper,
                                        &mut verify_errors, &mut apply_errors, &mut events_gen,
                                    );
                                    if !ok.is_empty() {
                                        sess.state.lock().unwrap().mark_failed_over();
                                        sess.last_eval_deadline_ns = eval_dl;
                                    } else {
                                        sess.backoff_until_ns = now_u.saturating_add(pri_timeout_ns.saturating_mul(2));
                                    }
                                }
                            } else if eval_dl <= now_u {
                                // N4: Only suppress deadlines that have actually passed (never suppress future deadlines!).
                                sess.last_eval_deadline_ns = eval_dl;
                            }
                        }
                    }
                }
                _ = async {
                    match silent_wait_dur {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // P0-3 + P1-3 + N1: Drain queued frames through shared handler & guard against reactor stalls.
                    for _ in 0..256 {
                        let Ok((from_peer, data, rx_ns)) = rx_ch.try_recv() else { break };
                        let mut rctx = RxFrameCtx {
                            cfg: &cfg,
                            psk: &psk,
                            boot_epoch,
                            key_cache: &mut key_cache,
                            counters: &mut counters,
                            incoming: &mut incoming,
                            silent_down_peers: &mut silent_down_peers,
                            prev_down_peers: &prev_down_peers,
                            mtu_states: &mut mtu_states,
                            adj_map: &adj_map,
                            adj_sockets: &adj_sockets,
                            lsa_db: &mut lsa_db,
                            flex_rt: &mut flex_rt,
                            wg_nat: &mut wg_nat,
                            wg_client: wg_client.as_mut(),
                            wg_nudge_peers: &mut wg_nudge_peers,
                            topology_gen: &mut topology_gen,
                            last_graph: &mut last_graph,
                            policies: &mut policies,
                            programmer: &mut programmer,
                            backend_ctx: &backend_ctx,
                            events: &mut events,
                            shipper: &shipper,
                            verify_errors: &mut verify_errors,
                            apply_errors: &mut apply_errors,
                            events_gen: &mut events_gen,
                        };
                        handle_rx_frame(from_peer, data, rx_ns, &mut rctx).await;
                    }
                    for peer_id in wg_nudge_peers.drain(..) {
                        if let Some(adj) = adj_map.get(&peer_id) {
                            let seq = tx_seq.entry(peer_id).or_insert(0);
                            *seq += 1;
                            let pkt = ProbePacket {
                                flags: 0,
                                src: cfg.probe.node_id,
                                dst: adj.peer_id,
                                boot_epoch,
                                seq: *seq,
                                tx_mono_raw_ns: mono_raw_ns(),
                                echo_peer_epoch: 0,
                                echo_seq: 0,
                                echo_dwell_ns: 0,
                            };
                            if let Ok(wire) = encode_probe_with_key(&pkt, &my_auth_key) {
                                let _ = adj_sockets[&peer_id]
                                    .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                    .await;
                            }
                        }
                    }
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
                    let mut newly_silent = Vec::new();
                    for adj in &cfg.probe.adjacencies {
                        if let Some(st) = incoming.get_mut(&adj.peer_id) {
                            if st.check_silent_timeout(now_i, probe_silent_thr_ns) {
                                newly_silent.push(adj.peer_id);
                            }
                        }
                    }
                    silent_down_peers = incoming.iter().filter(|(_, st)| st.link_down).map(|(&id, _)| id).collect();
                    if !newly_silent.is_empty() {
                        topology_gen = topology_gen.wrapping_add(1);
                        let mut all_down = prev_down_peers.clone();
                        for pid in &silent_down_peers { all_down.insert(*pid); }
                        for &pid in &newly_silent {
                            if let Some(ge) = last_graph.edges.get_mut(&EdgeKey::new(cfg.probe.node_id, pid)) {
                                ge.link_down = true;
                            }
                        }
                        let pruned_graph = last_graph.clone();
                        let mut plans = Vec::new();
                        for (pidx, p) in policies.iter().enumerate() {
                            if let Some(cur) = p.sm.active.clone() {
                                if cur.hops.len() >= 2 && all_down.contains(&cur.hops[1]) {
                                    let max_h = create_backend(p.rule.backend.unwrap_or(cfg.default_backend)).max_hops();
                                    let fallback = if p.backup.as_ref().is_some_and(|bk| bk.hops.len() >= 2 && !all_down.contains(&bk.hops[1])) {
                                        p.backup.clone()
                                    } else if p.rule.objective == ObjectiveKind::MinLatency {
                                        solve_color10_with_fallback(&pruned_graph, cfg.probe.node_id, p.rule.endpoint, max_h, p.rule.max_loss_ratio, true).map(|(pa, _)| pa)
                                    } else if p.rule.objective == ObjectiveKind::WidestPath {
                                        solve_color20_widest_path(&pruned_graph, cfg.probe.node_id, p.rule.endpoint, max_h, p.rule.min_capacity_mbps, p.rule.max_loss_ratio, p.rule.use_residual_bw).map(|w| w.path)
                                    } else { None };
                                    if let Some(bk) = fallback {
                                        if bk.hops.len() >= 2 && !all_down.contains(&bk.hops[1]) {
                                            plans.push((pidx, cur, bk));
                                        }
                                    }
                                }
                            }
                        }
                        let mono_s = (now_i / 1_000_000_000).max(0) as u64;
                        if !cfg.flex_algos.is_empty() {
                            for &pid in &newly_silent {
                                flex_rt.on_neighbor_down(&cfg, pid, mono_s);
                            }
                        }
                        let _ = apply_failovers_batch_2pc(
                            &mut programmer, &backend_ctx, &cfg, &mut policies, plans,
                            "fast_silent_probe_failover", mono_s, &mut events, &shipper,
                            &mut verify_errors, &mut apply_errors, &mut events_gen,
                        );
                        // Urgent LSA: damped, set ONLY LSA_FLAG_LINK_DOWN (never LSA_FLAG_IFACE_DOWN on probe silence!).
                        if !last_local_entries.is_empty() {
                            let now_u = now_i.max(0) as u64;
                            let mut should_send = false;
                            for &pid in &newly_silent {
                                let d = urgent_lsa_damp.entry(pid).or_insert(UrgentLsaDamp { last_sent_ns: 0, backoff_s: 1 });
                                let elapsed_s = now_u.saturating_sub(d.last_sent_ns) / 1_000_000_000;
                                if d.last_sent_ns == 0 || elapsed_s >= d.backoff_s {
                                    if elapsed_s >= 30 { d.backoff_s = 1; } else if d.last_sent_ns != 0 { d.backoff_s = (d.backoff_s * 2).min(16); }
                                    d.last_sent_ns = now_u;
                                    should_send = true;
                                }
                            }
                            if should_send {
                                let mut urgent = last_local_entries.clone();
                                for e in &mut urgent {
                                    if newly_silent.contains(&e.peer_id) {
                                        e.flags |= LSA_FLAG_LINK_DOWN;
                                    }
                                }
                                lsa_seq += 1;
                                match encode_edge_lsa_fragments_with_caps(cfg.probe.node_id, lsa_ttl_cfg, boot_epoch, lsa_seq, lsa_caps, &urgent, &my_auth_key) {
                                    Ok(frags) => {
                                        for wire in frags {
                                            for adj in &cfg.probe.adjacencies {
                                                if !all_down.contains(&adj.peer_id) {
                                                    let _ = adj_sockets[&adj.peer_id].send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => lsa_encode_errors += 1,
                                }
                            }
                        }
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
                        continue;
                    }
                    // P2-5: Apply off-thread compute result after re-checking against live down peers.
                    timings_us.gauge = resp.gauge_us;
                    timings_us.cspf = resp.cspf_us;
                    if let Some(ref sol) = resp.solution {
                        if sol.negative_cycle_detected { counters.cycle_inconsistencies += 1; }
                        if sol.negative_cycle_raw_detected { counters.cycle_inconsistencies_raw += 1; }
                    }
                    last_graph = resp.graph;
                    last_solution = resp.solution;
                    let mut all_down = prev_down_peers.clone();
                    for pid in &silent_down_peers { all_down.insert(*pid); }
                    let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                    let all_mtus_verified = cfg.probe.adjacencies.iter().all(|a| mtu_states[&a.peer_id].verified);
                    let converged = all_mtus_verified || startup_ticks >= 8;
                    let mut sbfd_pri_failed_now = vec![false; policies.len()];
                    for sess in &sbfd_sessions {
                        let pf = sess.state.lock().unwrap().primary_failed;
                        for &pidx in &sess.policy_indices {
                            if pidx < sbfd_pri_failed_now.len() {
                                sbfd_pri_failed_now[pidx] = pf;
                            }
                        }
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
                    for (pidx, (cand, new_pri_slot, new_backup, degraded)) in resp.candidates.into_iter().enumerate() {
                        if pidx >= policies.len() { break; }
                        let p = &mut policies[pidx];
                        if !converged && p.sm.active.is_none() && boot_routes.contains_key(&p.route_key) {
                            continue;
                        }
                        // P1-6: Compare ONLY `.hops` so cost/RTT jitter never churns S-BFD path_gen!
                        if new_pri_slot.as_ref().map(|x| &x.hops) != p.primary_slot_path.as_ref().map(|x| &x.hops) {
                            p.pri_path_gen = p.pri_path_gen.wrapping_add(1);
                        }
                        p.primary_slot_path = new_pri_slot;
                        if new_backup.as_ref().map(|x| &x.hops) != p.backup.as_ref().map(|x| &x.hops) {
                            p.bk_path_gen = p.bk_path_gen.wrapping_add(1);
                        }
                        p.backup = new_backup;
                        p.degraded = degraded;
                        p.refresh_using_backup();
                        let (cur_valid, cur_cost, cur_bw) = match &p.sm.active {
                            Some(cur) => match eval_path_in_graph(cur, &last_graph, &all_down) {
                                Some((c, bw)) => (true, Some(c), Some(bw)),
                                None => (false, None, None),
                            },
                            None => (true, None, None),
                        };
                        let safe_cand = cand.filter(|c| c.hops.len() >= 2 && !all_down.contains(&c.hops[1]));
                        match p.sm.propose(
                            mono_s, p.rule.objective, safe_cand, cur_valid, cur_cost, cur_bw,
                            last_graph.negative_cycle || nf_frozen,
                        ) {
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
                                            let _ = &sbfd_pri_failed_now;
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
                        let mut deferred_logs: Vec<(String, String, String, String, TeEvent)> = Vec::new();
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
                                p.in_sync = true;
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
                                };
                                deferred_logs.push((p.rule.name.clone(), kind.as_str().to_string(), s.reason.clone(), s.summary.clone(), ev));
                            } else {
                                verify_errors += 1;
                                policies[s.pidx].in_sync = false;
                            }
                        }
                        for (pname, bkind, reason, summary, ev) in deferred_logs {
                            eprintln!("POLICY '{pname}' ({bkind}) [{reason}]: {summary}");
                            shipper.try_ship(ev.clone());
                            events.push_back(ev);
                            while events.len() > 64 { events.pop_front(); }
                            events_gen = events_gen.wrapping_add(1);
                        }
                    }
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
                        };
                        eprintln!("AUDIT bounded_agent_tune '{}' [{}]: {}", p.rule.name, tcmd.diff_summary, tcmd.req.reason);
                        shipper.try_ship(ev.clone());
                        events.push_back(ev);
                        while events.len() > 64 { events.pop_front(); }
                        events_gen = events_gen.wrapping_add(1);
                    }
                }
                Some((from_peer, data, rx_ns)) = rx_ch.recv() => {
                    let mut rctx = RxFrameCtx {
                        cfg: &cfg,
                        psk: &psk,
                        boot_epoch,
                        key_cache: &mut key_cache,
                        counters: &mut counters,
                        incoming: &mut incoming,
                        silent_down_peers: &mut silent_down_peers,
                        prev_down_peers: &prev_down_peers,
                        mtu_states: &mut mtu_states,
                        adj_map: &adj_map,
                        adj_sockets: &adj_sockets,
                        lsa_db: &mut lsa_db,
                        flex_rt: &mut flex_rt,
                        wg_nat: &mut wg_nat,
                        wg_client: wg_client.as_mut(),
                        wg_nudge_peers: &mut wg_nudge_peers,
                        topology_gen: &mut topology_gen,
                        last_graph: &mut last_graph,
                        policies: &mut policies,
                        programmer: &mut programmer,
                        backend_ctx: &backend_ctx,
                        events: &mut events,
                        shipper: &shipper,
                        verify_errors: &mut verify_errors,
                        apply_errors: &mut apply_errors,
                        events_gen: &mut events_gen,
                    };
                    handle_rx_frame(from_peer, data, rx_ns, &mut rctx).await;
                    for peer_id in wg_nudge_peers.drain(..) {
                        if let Some(adj) = adj_map.get(&peer_id) {
                            let seq = tx_seq.entry(peer_id).or_insert(0);
                            *seq += 1;
                            let pkt = ProbePacket {
                                flags: 0,
                                src: cfg.probe.node_id,
                                dst: adj.peer_id,
                                boot_epoch,
                                seq: *seq,
                                tx_mono_raw_ns: mono_raw_ns(),
                                echo_peer_epoch: 0,
                                echo_seq: 0,
                                echo_dwell_ns: 0,
                            };
                            if let Ok(wire) = encode_probe_with_key(&pkt, &my_auth_key) {
                                let _ = adj_sockets[&peer_id]
                                    .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                    .await;
                            }
                        }
                    }
                }
                _ = sbfd_tick.tick() => {
                    let now_u = mono_raw_ns().max(0) as u64;
                    let tick_gap_ns = now_u.saturating_sub(last_sbfd_tick_ns);
                    last_sbfd_tick_ns = now_u;
                    let expected_ns = cfg.fast_probe_interval_ms.saturating_mul(1_000_000);
                    if tick_gap_ns > expected_ns {
                        let stall_us = (tick_gap_ns - expected_ns) / 1000;
                        stall_max_window.push_back((now_u / 1_000_000_000, stall_us));
                        while let Some(&(t, _)) = stall_max_window.front() {
                            if (now_u / 1_000_000_000).saturating_sub(t) > 60 { stall_max_window.pop_front(); } else { break; }
                        }
                    }
                    // P1-1: Reactor stall guard — skip death判定 if thread stalled > 2× interval (capped at 5).
                    let stalled = tick_gap_ns > expected_ns.saturating_mul(2) && consecutive_stall_skips < 5;
                    if stalled && !sbfd_sessions.is_empty() {
                        consecutive_stall_skips += 1;
                        sbfd_stall_skips += 1;
                        sbfd_stall_grace_until_ns = now_u.saturating_add(pri_timeout_ns.saturating_mul(2));
                    } else if !stalled {
                        consecutive_stall_skips = 0;
                    }
                    sbfd_tick_count = sbfd_tick_count.wrapping_add(1);
                    let send_backup = sbfd_tick_count.is_multiple_of(5);
                    let mut dbuf = [0u8; 128];

                    for sess in &mut sbfd_sessions {
                        let Some(&rep_pidx) = sess.policy_indices.first() else { continue };
                        let (pri_gen, bk_gen) = (policies[rep_pidx].pri_path_gen, policies[rep_pidx].bk_path_gen);
                        if policies[rep_pidx].primary_slot_path.is_none() || policies[rep_pidx].backup.is_none() {
                            continue;
                        }
                        {
                            let mut st = sess.state.lock().unwrap();
                            if pri_gen != sess.last_pri_gen {
                                st.on_primary_path_changed(now_u);
                                sess.last_pri_gen = pri_gen;
                            }
                            if bk_gen != sess.last_bk_gen {
                                st.on_backup_path_changed();
                                sess.last_bk_gen = bk_gen;
                            }
                        }
                        sess.seq += 1;
                        let target_addr = SocketAddrV4::new(sess.dst_ip, cfg.fast_probe_port);
                        let p_pkt = SbfdPacket {
                            is_reply: false, path_slot: 0, src: cfg.probe.node_id,
                            dst: sess.dst_id, seq: sess.seq, tx_mono_raw_ns: now_u as i64,
                        };
                        let p_wire = encode_sbfd(&p_pkt, &sbfd_key);
                        if send_backup {
                            let b_pkt = SbfdPacket {
                                is_reply: false, path_slot: 1, src: cfg.probe.node_id,
                                dst: sess.dst_id, seq: sess.seq, tx_mono_raw_ns: now_u as i64,
                            };
                            let b_wire = encode_sbfd(&b_pkt, &sbfd_key);
                            #[cfg(target_os = "linux")]
                            if let Some(ref sstd) = sess.shared_tx_std {
                                use std::os::unix::io::AsRawFd;
                                let batch = [
                                    (p_wire, target_addr, sess.pri_mark),
                                    (b_wire, target_addr, sess.bk_mark),
                                ];
                                let _ = crate::sbfd::send_sbfd_batch_marked(sstd.as_raw_fd(), &batch);
                            } else {
                                let _ = sess.tx_pri.send_to(&p_wire, target_addr).await;
                                let _ = sess.tx_bk.send_to(&b_wire, target_addr).await;
                            }
                            #[cfg(not(target_os = "linux"))]
                            {
                                let _ = sess.tx_pri.send_to(&p_wire, target_addr).await;
                                let _ = sess.tx_bk.send_to(&b_wire, target_addr).await;
                            }
                        } else {
                            let _ = sess.tx_pri.send_to(&p_wire, target_addr).await;
                        }

                        // P1-1: Bounded drain sockets before evaluating death.
                        for std_s in [&sess.tx_pri_std, &sess.tx_bk_std] {
                            for _ in 0..64 {
                                let Ok((n, _, rx_i64)) = try_recv_udp_with_kernel_ts(std_s, &mut dbuf) else { break };
                                if let Some(pkt) = decode_sbfd(&dbuf[..n], &sbfd_key) {
                                    sess.state.lock().unwrap().on_reply(&pkt, rx_i64.max(0) as u64);
                                }
                            }
                        }
                        if let Some(ref sstd) = sess.shared_tx_std {
                            for _ in 0..64 {
                                let Ok((n, _, rx_i64)) = try_recv_udp_with_kernel_ts(sstd, &mut dbuf) else { break };
                                if let Some(pkt) = decode_sbfd(&dbuf[..n], &sbfd_key) {
                                    sess.state.lock().unwrap().on_reply(&pkt, rx_i64.max(0) as u64);
                                }
                            }
                        }
                        if stalled || now_u < sbfd_stall_grace_until_ns {
                            continue;
                        }
                        let do_failover = {
                            let mut st = sess.state.lock().unwrap();
                            let _ = st.check_recovery(now_u, pri_timeout_ns, SBFD_RECOVERY_HOLD_NS);
                            st.should_failover(now_u, pri_timeout_ns, bk_timeout_ns)
                        };
                        if do_failover {
                            let mut plans = Vec::new();
                            for &pidx in &sess.policy_indices {
                                if let (Some(cur), Some(bk)) = (policies[pidx].sm.active.clone(), policies[pidx].backup.clone()) {
                                    if cur.hops != bk.hops {
                                        plans.push((pidx, cur, bk));
                                    }
                                }
                            }
                            if plans.is_empty() {
                                sess.state.lock().unwrap().mark_failed_over();
                            } else {
                                let mono_s = now_u / 1_000_000_000;
                                let ok = apply_failovers_batch_2pc(
                                    &mut programmer, &backend_ctx, &cfg, &mut policies, plans,
                                    "fast_e2e_sbfd_failover", mono_s, &mut events, &shipper,
                                    &mut verify_errors, &mut apply_errors, &mut events_gen,
                                );
                                if !ok.is_empty() {
                                    sess.state.lock().unwrap().mark_failed_over();
                                }
                            }
                        }
                    }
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
                                    let _ = te_dataplane::netlink::parse_link_event_frame(&buf[..n as usize]);
                                }
                                guard.clear_ready();
                                return;
                            }
                        }
                    }
                    std::future::pending::<()>().await;
                } => {
                    // P0-2: Immediate RTMGRP_LINK event -> re-check watched interfaces right away!
                    let mut down_now = BTreeSet::new();
                    for adj in &cfg.probe.adjacencies {
                        if check_iface_up(&adj_sockets[&adj.peer_id], &adj.iface) == Some(false) {
                            down_now.insert(adj.peer_id);
                        }
                    }
                    if down_now != prev_down_peers {
                        let newly_down: Vec<NodeId> = down_now.iter().copied().filter(|pid| !prev_down_peers.contains(pid)).collect();
                        let newly_up: Vec<NodeId> = prev_down_peers.iter().copied().filter(|pid| !down_now.contains(pid)).collect();
                        eprintln!("LINK_CHANGE [rtmgrp]: newly_down={newly_down:?} newly_up={newly_up:?}");
                        topology_gen = topology_gen.wrapping_add(1);
                        if !newly_up.is_empty() {
                            locator_repair_errors += ensure_neighbor_locators(&mut programmer, &cfg);
                        }
                        let mut all_down = down_now.clone();
                        for pid in &silent_down_peers { all_down.insert(*pid); }
                        let mut pruned_graph = last_graph.clone();
                        for &pid in &all_down {
                            if let Some(ge) = pruned_graph.edges.get_mut(&EdgeKey::new(cfg.probe.node_id, pid)) { ge.link_down = true; }
                        }
                        let mut plans = Vec::new();
                        for (pidx, p) in policies.iter().enumerate() {
                            if let Some(cur) = p.sm.active.clone() {
                                if cur.hops.len() >= 2 && all_down.contains(&cur.hops[1]) {
                                    let max_h = create_backend(p.rule.backend.unwrap_or(cfg.default_backend)).max_hops();
                                    let fallback = if p.backup.as_ref().is_some_and(|bk| bk.hops.len() >= 2 && !all_down.contains(&bk.hops[1])) {
                                        p.backup.clone()
                                    } else if p.rule.objective == ObjectiveKind::MinLatency {
                                        solve_color10_with_fallback(&pruned_graph, cfg.probe.node_id, p.rule.endpoint, max_h, p.rule.max_loss_ratio, true).map(|(pa, _)| pa)
                                    } else if p.rule.objective == ObjectiveKind::WidestPath {
                                        solve_color20_widest_path(&pruned_graph, cfg.probe.node_id, p.rule.endpoint, max_h, p.rule.min_capacity_mbps, p.rule.max_loss_ratio, p.rule.use_residual_bw).map(|w| w.path)
                                    } else { None };
                                    if let Some(bk) = fallback {
                                        if bk.hops.len() >= 2 && !all_down.contains(&bk.hops[1]) {
                                            plans.push((pidx, cur, bk));
                                        }
                                    }
                                }
                            }
                        }
                        let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        if !cfg.flex_algos.is_empty() {
                            for &pid in &newly_down {
                                flex_rt.on_neighbor_down(&cfg, pid, mono_s);
                            }
                        }
                        let _ = apply_failovers_batch_2pc(
                            &mut programmer, &backend_ctx, &cfg, &mut policies, plans,
                            "fast_link_down_failover", mono_s, &mut events, &shipper,
                            &mut verify_errors, &mut apply_errors, &mut events_gen,
                        );
                        if !newly_down.is_empty() && !last_local_entries.is_empty() {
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
                                let mut urgent = last_local_entries.clone();
                                for e in &mut urgent {
                                    if newly_down.contains(&e.peer_id) {
                                        // P0-1: Admin/carrier down -> bidirectional pruning flag!
                                        e.flags |= LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;
                                    }
                                }
                                lsa_seq += 1;
                                match encode_edge_lsa_fragments_with_caps(cfg.probe.node_id, lsa_ttl_cfg, boot_epoch, lsa_seq, lsa_caps, &urgent, &my_auth_key) {
                                    Ok(frags) => {
                                        for wire in frags {
                                            for adj in &cfg.probe.adjacencies {
                                                if !down_now.contains(&adj.peer_id) {
                                                    let _ = adj_sockets[&adj.peer_id].send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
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
                }
                _ = link_watch_tick.tick() => {
                    let mut down_now = BTreeSet::new();
                    for adj in &cfg.probe.adjacencies {
                        // Only treat explicit false as down (ignore transient ioctl error — Mythos M3).
                        if check_iface_up(&adj_sockets[&adj.peer_id], &adj.iface) == Some(false) {
                            down_now.insert(adj.peer_id);
                        }
                    }
                    if down_now != prev_down_peers {
                        let newly_down: Vec<NodeId> = down_now.iter().copied().filter(|pid| !prev_down_peers.contains(pid)).collect();
                        let newly_up: Vec<NodeId> = prev_down_peers.iter().copied().filter(|pid| !down_now.contains(pid)).collect();
                        eprintln!("LINK_CHANGE [poll]: newly_down={newly_down:?} newly_up={newly_up:?}");
                        topology_gen = topology_gen.wrapping_add(1);
                        // If any peer came back UP, restore static IPv6 locator routes immediately!
                        if !newly_up.is_empty() {
                            locator_repair_errors += ensure_neighbor_locators(&mut programmer, &cfg);
                        }
                        // Clone graph and mark all newly down outgoing edges before Color 10/20 recompute (Mythos M5!).
                        let mut pruned_graph = last_graph.clone();
                        for &pid in &down_now {
                            if let Some(ge) = pruned_graph.edges.get_mut(&EdgeKey::new(cfg.probe.node_id, pid)) {
                                ge.link_down = true;
                            }
                        }
                        let mono_s = (mono_raw_ns() / 1_000_000_000).max(0) as u64;
                        if !cfg.flex_algos.is_empty() {
                            for &pid in &newly_down {
                                flex_rt.on_neighbor_down(&cfg, pid, mono_s);
                            }
                        }
                        for p in &mut policies {
                            if let Some(cur) = p.sm.active.clone() {
                                if cur.hops.len() >= 2 && down_now.contains(&cur.hops[1]) {
                                    let max_h = create_backend(p.rule.backend.unwrap_or(cfg.default_backend)).max_hops();
                                    let fallback = if p.backup.as_ref().is_some_and(|bk| bk.hops.len() >= 2 && !down_now.contains(&bk.hops[1])) {
                                        p.backup.clone()
                                    } else if p.rule.objective == ObjectiveKind::MinLatency {
                                        solve_color10_with_fallback(
                                            &pruned_graph, cfg.probe.node_id, p.rule.endpoint,
                                            max_h, p.rule.max_loss_ratio, true,
                                        ).map(|(path, _)| path)
                                    } else if p.rule.objective == ObjectiveKind::WidestPath {
                                        solve_color20_widest_path(
                                            &pruned_graph, cfg.probe.node_id, p.rule.endpoint,
                                            max_h, p.rule.min_capacity_mbps, p.rule.max_loss_ratio, p.rule.use_residual_bw,
                                        ).map(|w| w.path)
                                    } else {
                                        None
                                    };
                                    if let Some(bk) = fallback {
                                        if bk.hops.len() >= 2 && !down_now.contains(&bk.hops[1])
                                            && apply_failover_2pc(
                                                &mut programmer, &backend_ctx, &cfg, p, &cur, &bk,
                                                "fast_link_down_failover", mono_s, &mut events, &shipper, &mut verify_errors, &mut apply_errors,
                                            )
                                        {
                                            events_gen = events_gen.wrapping_add(1);
                                        }
                                    }
                                }
                            }
                        }
                        // Urgent LSA ONLY on UP->DOWN transitions, with per-peer exponential damping,
                        // and NEVER clearing LINK_DOWN flags of other peers (Mythos M6!).
                        if !newly_down.is_empty() && !last_local_entries.is_empty() {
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
                                let mut urgent = last_local_entries.clone();
                                for e in &mut urgent {
                                    if newly_down.contains(&e.peer_id) {
                                        // P0-1: Admin/carrier down sets IFACE_DOWN for bidirectional pruning.
                                        e.flags |= LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;
                                    }
                                }
                                lsa_seq += 1;
                                match encode_edge_lsa_fragments_with_caps(cfg.probe.node_id, lsa_ttl_cfg, boot_epoch, lsa_seq, lsa_caps, &urgent, &my_auth_key) {
                                    Ok(frags) => {
                                        for wire in frags {
                                            for adj in &cfg.probe.adjacencies {
                                                if !down_now.contains(&adj.peer_id) {
                                                    let _ = adj_sockets[&adj.peer_id]
                                                        .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                                        .await;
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
                    for adj in &cfg.probe.adjacencies {
                        let next_seq = tx_seq.get(&adj.peer_id).copied().unwrap_or(0) + 1;
                        let now_tx = mono_raw_ns();
                        let (echo_epoch, echo_seq, echo_dwell) = incoming
                            .get(&adj.peer_id)
                            .filter(|s| s.last_seq > 0 && s.peer_epoch > 0)
                            .map(|s| (s.peer_epoch, s.last_seq, now_tx.saturating_sub(s.last_packet_rx_raw_ns).max(0) as u64))
                            .unwrap_or((0, 0, 0));
                        let pkt = ProbePacket {
                            flags: 0, src: cfg.probe.node_id, dst: adj.peer_id, boot_epoch,
                            seq: next_seq, tx_mono_raw_ns: now_tx,
                            echo_peer_epoch: echo_epoch, echo_seq, echo_dwell_ns: echo_dwell,
                        };
                        if let Ok(wire) = encode_probe_with_key(&pkt, &my_auth_key) {
                            if adj_sockets[&adj.peer_id].send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await.is_ok() {
                                tx_seq.insert(adj.peer_id, next_seq);
                                incoming.entry(adj.peer_id)
                                    .or_insert_with(|| IncomingEdgeStats::new(cfg.probe.ewma_alpha, cfg.probe.probe_interval_ms))
                                    .record_tx(next_seq, now_tx);
                            }
                        }
                    }
                }
                _ = mtu_tick.tick() => {
                    for adj in &cfg.probe.adjacencies {
                        let st = mtu_states.get_mut(&adj.peer_id).unwrap();
                        run_mtu_probe_for_adj(&adj_sockets[&adj.peer_id], cfg.probe.node_id, boot_epoch, &psk, adj, st, &mut mtu_seq).await;
                        counters.adj_effective_mtu.insert((adj.peer_id, adj.iface.clone()), st.effective_mtu);
                        counters.adj_mtu_verified.insert((adj.peer_id, adj.iface.clone()), st.verified);
                    }
                }
                _ = sec_tick.tick() => {
                    let t_sec_start = Instant::now();
                    startup_ticks += 1;
                    let now_ns = mono_raw_ns();
                    let mono_s = (now_ns / 1_000_000_000).max(0) as u64;
                    lsa_db.expire(now_ns);
                    flex_rt.expire(now_ns);
                    wg_nat.expire(now_ns);

                    if startup_ticks.is_multiple_of(30) {
                        nf_frozen = check_nf_hooks_guardrail(cfg.probe.allow_nonzero_nf_hooks).is_err();
                    }
                    if startup_ticks <= 12 && startup_ticks.is_multiple_of(2) {
                        for adj in &cfg.probe.adjacencies {
                            let st = mtu_states.get_mut(&adj.peer_id).unwrap();
                            if !st.verified {
                                run_mtu_probe_for_adj(&adj_sockets[&adj.peer_id], cfg.probe.node_id, boot_epoch, &psk, adj, st, &mut mtu_seq).await;
                                counters.adj_effective_mtu.insert((adj.peer_id, adj.iface.clone()), st.effective_mtu);
                                counters.adj_mtu_verified.insert((adj.peer_id, adj.iface.clone()), st.verified);
                            }
                        }
                    }

                    let link_bytes = nl_stats.dump_bytes().unwrap_or_default();
                    let mut iface_rx_mbps = BTreeMap::new();
                    for adj in &cfg.probe.adjacencies {
                        if let Some(&(rx_b, _)) = link_bytes.get(&adj.iface) {
                            let r = rate_trackers.entry(adj.iface.clone()).or_default().update(rx_b, now_ns);
                            iface_rx_mbps.insert(adj.iface.clone(), r);
                        }
                    }

                    let mut local_entries = Vec::new();
                    let mut observations = BTreeMap::new();
                    let mut indep_rtts = BTreeMap::new();
                    let mut tick_deltas = BTreeMap::new();
                    let ttl_ns = (cfg.probe.lsa_ttl_s as i64).saturating_mul(1_000_000_000);
                    let mut any_newly_down = false;

                    for adj in &cfg.probe.adjacencies {
                        let Some(st) = incoming.get_mut(&adj.peer_id) else { continue };
                        let was_down = st.link_down;
                        st.tick_1s(now_ns);
                        if !was_down && st.link_down { any_newly_down = true; }
                        let Some(sn) = st.snapshot(now_ns) else { continue };
                        if now_ns.saturating_sub(sn.last_rx_ns) > ttl_ns { continue; }
                        if let Some(td) = st.last_tick_delta_ns {
                            tick_deltas.insert(EdgeKey::new(adj.peer_id, cfg.probe.node_id), td);
                        }
                        if let Some(irtt) = sn.indep_rtt_ns {
                            indep_rtts.insert(EdgeKey::new(adj.peer_id, cfg.probe.node_id), irtt);
                        }
                        let rx_used = iface_rx_mbps.get(&adj.iface).copied().unwrap_or(0.0);
                        let residual = (adj.capacity_mbps - rx_used).max(0.0);
                        let mtu_st = &mtu_states[&adj.peer_id];
                        let mut flags = 0u16;
                        if prev_down_peers.contains(&adj.peer_id) {
                            flags |= LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;
                        } else if sn.link_down {
                            flags |= LSA_FLAG_LINK_DOWN;
                        }
                        if mtu_st.verified { flags |= LSA_FLAG_MTU_VERIFIED; }

                        observations.insert(EdgeKey::new(adj.peer_id, cfg.probe.node_id), DirectedObservation {
                            raw_offset_ns: sn.raw_offset_ns, baseline_offset_ns: sn.baseline_offset_ns,
                            p95_offset_ns: sn.p95_offset_ns, jitter_ms: sn.jitter_ms,
                            loss_short: sn.loss_short, loss_long: sn.loss_long,
                            capacity_mbps: adj.capacity_mbps, residual_mbps: residual,
                            effective_mtu: mtu_st.effective_mtu, mtu_verified: mtu_st.verified,
                            link_down: (flags & LSA_FLAG_LINK_DOWN) != 0,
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
                            effective_mtu: mtu_st.effective_mtu,
                            attr_gen16: flex_rt.local_attr_gen16(&cfg),
                            indep_rtt_us: sn.indep_rtt_ns.map(|ns| (ns / 1000).clamp(0, u32::MAX as i64) as u32).unwrap_or(0),
                        });
                    }

                    for (origin, e) in lsa_db.all_entries() {
                        let key = EdgeKey::new(e.peer_id, origin);
                        if key.dst == cfg.probe.node_id { continue; }
                        if let Some(known_ep) = lsa_db.current_epoch(e.peer_id) {
                            if e.peer_epoch < known_ep { continue; }
                        }
                        if key.src == cfg.probe.node_id {
                            if let Some(&prev) = prev_remote_raw.get(&key) {
                                tick_deltas.insert(key, e.raw_offset_ns.saturating_sub(prev));
                            }
                            prev_remote_raw.insert(key, e.raw_offset_ns);
                        }
                        if e.indep_rtt_us > 0 {
                            indep_rtts.entry(key).or_insert((e.indep_rtt_us as i64).saturating_mul(1000));
                        }
                        observations.entry(key).or_insert(DirectedObservation {
                            raw_offset_ns: e.raw_offset_ns, baseline_offset_ns: e.baseline_offset_ns,
                            p95_offset_ns: e.p95_offset_ns, jitter_ms: e.jitter_us as f64 / 1000.0,
                            loss_short: e.loss_short_ppm as f64 / 1_000_000.0,
                            loss_long: e.loss_long_ppm as f64 / 1_000_000.0,
                            capacity_mbps: e.capacity_mbps_x10 as f64 / 10.0,
                            residual_mbps: e.residual_mbps_x10 as f64 / 10.0,
                            effective_mtu: e.effective_mtu,
                            mtu_verified: (e.flags & LSA_FLAG_MTU_VERIFIED) != 0,
                            link_down: (e.flags & LSA_FLAG_LINK_DOWN) != 0,
                        });
                    }

                    if detect_clock_step_on_node(cfg.probe.node_id, &tick_deltas) {
                        if let Ok(new_ep) = generate_boot_epoch() {
                            boot_epoch = new_ep.max(boot_epoch + 1);
                            for st in incoming.values_mut() { st.reset_filters(); }
                            inline_warm.reset_node_history(cfg.probe.node_id);
                            *counters.clock_event_resets.entry(cfg.probe.node_id).or_insert(0) += 1;
                        }
                    }

                    last_local_entries = local_entries.clone();
                    // P2-3: Incremental fragmented LSA flooding (or full refresh every <= lsa_ttl_s / 2).
                    let delta_changed = lsa_entries_changed(&last_sent_entries, &local_entries);
                    let effective_lsa_refresh_s = cfg.lsa_full_refresh_s.min((cfg.probe.lsa_ttl_s / 2).max(1));
                    let need_refresh = startup_ticks.saturating_sub(last_lsa_sec) >= effective_lsa_refresh_s;
                    if !local_entries.is_empty() && (any_newly_down || delta_changed || need_refresh) {
                        last_lsa_sec = startup_ticks;
                        last_sent_entries = local_entries.clone();
                        lsa_seq += 1;
                        match encode_edge_lsa_fragments_with_caps(
                            cfg.probe.node_id, lsa_ttl_cfg, boot_epoch, lsa_seq, lsa_caps, &local_entries, &my_auth_key,
                        ) {
                            Ok(frags) => {
                                for wire in frags {
                                    for adj in &cfg.probe.adjacencies {
                                        let _ = adj_sockets[&adj.peer_id]
                                            .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                            .await;
                                    }
                                }
                            }
                            Err(_) => lsa_encode_errors += 1,
                        }
                    }

                    let t_gauge_start = Instant::now();
                    silent_down_peers = incoming.iter().filter(|(_, st)| st.link_down).map(|(&id, _)| id).collect();
                    let mut all_down_now = prev_down_peers.clone();
                    for pid in &silent_down_peers { all_down_now.insert(*pid); }
                    let mut sbfd_pri_failed_vec = vec![false; policies.len()];
                    for sess in &sbfd_sessions {
                        let pf = sess.state.lock().unwrap().primary_failed;
                        for &pidx in &sess.policy_indices {
                            if pidx < sbfd_pri_failed_vec.len() {
                                sbfd_pri_failed_vec[pidx] = pf;
                            }
                        }
                    }
                    let mut solution = last_solution.clone();
                    let mut graph = last_graph.clone();
                    let mut dispatched_offload = false;
                    if let Some(ref ctx_tx) = compute_tx_opt {
                        let policy_specs: Vec<_> = policies
                            .iter()
                            .enumerate()
                            .map(|(pidx, p)| {
                                let mh = create_backend(p.rule.backend.unwrap_or(cfg.default_backend)).max_hops();
                                (
                                    pidx,
                                    p.rule.endpoint,
                                    p.rule.objective,
                                    mh,
                                    p.rule.max_loss_ratio,
                                    p.rule.min_capacity_mbps,
                                    p.rule.use_residual_bw,
                                    p.sm.active.is_none(),
                                )
                            })
                            .collect();
                        if ctx_tx.try_send(ComputeReq {
                            topology_gen,
                            my_id: cfg.probe.node_id,
                            admin_down: prev_down_peers.clone(),
                            silent_down: silent_down_peers.clone(),
                            observations: observations.clone(),
                            indep_rtts: indep_rtts.clone(),
                            policy_specs,
                            sbfd_pri_failed: sbfd_pri_failed_vec.clone(),
                        }).is_ok() {
                            dispatched_offload = true;
                        } else {
                            compute_offload_drops += 1;
                        }
                    }
                    if !dispatched_offload {
                        solution = solve_gauge_warm(&observations, &indep_rtts, &mut inline_warm);
                        graph = TopologyGraph::new();
                        if let Some(ref sol) = solution {
                            if sol.negative_cycle_detected { counters.cycle_inconsistencies += 1; }
                            if sol.negative_cycle_raw_detected { counters.cycle_inconsistencies_raw += 1; }
                            graph.negative_cycle = sol.negative_cycle_detected;
                            for (&k, e) in &sol.edges {
                                graph.insert_edge(k.src, k.dst, GraphEdge {
                                    delay_ms: e.delay_ms, jitter_ms: e.jitter_ms, loss_ratio: e.loss_long,
                                    rtt_ms: e.rtt_ms.unwrap_or(0.0), capacity_mbps: e.capacity_mbps,
                                    residual_mbps: e.residual_mbps, effective_mtu: e.effective_mtu,
                                    mtu_verified: e.mtu_verified,
                                    link_down: e.link_down || (k.src == cfg.probe.node_id && all_down_now.contains(&k.dst)),
                                });
                            }
                        }
                        last_graph = graph.clone();
                        last_solution = solution.clone();
                        timings_us.gauge = t_gauge_start.elapsed().as_micros() as u64;
                    }
                    let t_nl_start = Instant::now();

                    // Startup convergence gate (Mythos C3): protect pre-existing kernel routes until
                    // all adjacencies verify MTU (or 8s grace expires).
                    let all_mtus_verified = cfg.probe.adjacencies.iter().all(|a| mtu_states[&a.peer_id].verified);
                    let converged = all_mtus_verified || startup_ticks >= 8;

                    // Orphan route cleanup once converged!
                    // (Locator routes are repaired on startup and down->up transitions, not clobbered every 10 s.)
                    if converged && !reconciled_orphans {
                        reconciled_orphans = true;
                        for (key, obs) in &boot_routes {
                            if !desired_keys.contains(key) {
                                eprintln!("RECONCILE: deleting orphan proto {} route {:?}", cfg.route_proto, key);
                                let _ = programmer.delete_route_with_scope(key, obs.scope);
                            }
                        }
                    }

                    // Periodic 10s dataplane audit & self-healing (Mythos C2).
                    let kernel_snapshot = if startup_ticks.is_multiple_of(10) {
                        programmer.dump_managed_v4_routes().ok()
                    } else {
                        None
                    };

                    let mut path_snaps = Vec::with_capacity(policies.len());
                    for (pidx, p) in policies.iter_mut().enumerate() {
                        let kind = p.rule.backend.unwrap_or(cfg.default_backend);
                        let backend = create_backend(kind);
                        let max_hops = backend.max_hops();

                        let sbfd_pri_failed = sbfd_pri_failed_vec.get(pidx).copied().unwrap_or(false);

                        // If pre-existing route exists during cold start, hold off rewriting until converged.
                        if !converged && p.sm.active.is_none() && boot_routes.contains_key(&p.route_key) {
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

                        // P2-5: When compute is offloaded to `te-compute`, skip inline CSPF here and only run
                        // periodic self-healing + snapshot publication on the reactor thread.
                        if dispatched_offload {
                            if let Some(ref active) = p.sm.active {
                                if let Ok(desired) = compile_policy_route(backend.as_ref(), &backend_ctx, &p.rule, p.rule.table_id, p.route_key.dst, p.route_key.prefix_len, active) {
                                    let audit_missing = kernel_snapshot
                                        .as_ref()
                                        .is_some_and(|ks| !ks.contains_key(&p.route_key));
                                    let need_heal = !p.in_sync || audit_missing || desired.route_mtu != p.last_route_mtu;
                                    if need_heal && !nf_frozen {
                                        if audit_missing {
                                            eprintln!("AUDIT: self-healing missing route for policy '{}'", p.rule.name);
                                        }
                                        if programmer.install_route(&desired).is_ok() && programmer.verify_route(&desired).is_ok() {
                                            p.in_sync = true;
                                            p.last_summary = backend.human_summary(&desired);
                                            p.last_route_mtu = desired.route_mtu;
                                            p.last_inner_mtu = desired.inner_mtu;
                                            p.last_desired = Some(desired);
                                        } else {
                                            apply_errors += 1;
                                            p.in_sync = false;
                                        }
                                    }
                                    if kernel_snapshot.is_some() {
                                        sync_probe_tables(&mut programmer, backend.as_ref(), &backend_ctx, p, nf_frozen);
                                    }
                                }
                            }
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
                        let (cur_valid, cur_cost, cur_bw) = match &p.sm.active {
                            Some(cur) => match eval_path_in_graph(cur, &graph, &prev_down_peers) {
                                Some((c, bw)) => (true, Some(c), Some(bw)),
                                None => (false, None, None),
                            },
                            None => (true, None, None),
                        };

                        let (cand, new_pri_slot, new_backup, degraded) = match p.rule.objective {
                            ObjectiveKind::MinLatency => match solve_color10_with_fallback(
                                &graph, cfg.probe.node_id, p.rule.endpoint, max_hops, p.rule.max_loss_ratio, !cur_valid,
                            ) {
                                Some((path, deg)) => (Some(path), None, None, deg),
                                None => (None, None, None, true),
                            },
                            ObjectiveKind::WidestPath => match solve_color20_widest_path(
                                &graph, cfg.probe.node_id, p.rule.endpoint, max_hops,
                                p.rule.min_capacity_mbps, p.rule.max_loss_ratio, p.rule.use_residual_bw,
                            ) {
                                Some(w) => (Some(w.path), None, None, w.degraded),
                                None => (None, None, None, true),
                            },
                            ObjectiveKind::DisjointPair => match solve_color30_disjoint_pair(
                                &graph, cfg.probe.node_id, p.rule.endpoint, max_hops, p.rule.max_loss_ratio,
                            ) {
                                Some(pair) => {
                                    let deg = pair.backup.is_none();
                                    let pri_slot = Some(pair.primary.clone());
                                    if sbfd_pri_failed {
                                        // Suppress oscillation back to silent-blackholed primary until 10 s recovery hold passes (Mythos M2).
                                        (pair.backup.clone().or_else(|| Some(pair.primary.clone())), pri_slot, pair.backup, deg)
                                    } else {
                                        (Some(pair.primary), pri_slot, pair.backup, deg)
                                    }
                                }
                                None => (None, None, None, true),
                            },
                            ObjectiveKind::FlexAlgo => {
                                if !nf_frozen {
                                    if let Some(aid) = p.rule.flex_algo {
                                        let ready = last_flex_snaps.iter().any(|s| {
                                            s.algo == aid
                                                && s.capability_ready
                                                && s.participants.contains(&p.rule.endpoint.get())
                                        });
                                        if !ready {
                                            // Do not leak IPv4 Flex policy into Algo 0 while gate/participant is not ready (Opus P0-4).
                                            p.in_sync = false;
                                        } else if let Some(fa) = cfg.flex_algos.iter().find(|f| f.algo == aid) {
                                            let sf = p.rule.service_func.unwrap_or(cfg.service_func);
                                            let min_mtu = cfg
                                                .probe
                                                .adjacencies
                                                .iter()
                                                .map(|a| {
                                                    mtu_states
                                                        .get(&a.peer_id)
                                                        .filter(|m| m.verified)
                                                        .map(|m| m.effective_mtu)
                                                        .unwrap_or(a.configured_mtu)
                                                })
                                                .min()
                                                .unwrap_or(1420);
                                            if let Ok(desired) = te_dataplane::compile_flex_policy_route(
                                                &backend_ctx, &fa.ula_prefix, p.rule.table_id,
                                                p.route_key.dst, p.route_key.prefix_len, p.rule.endpoint, sf, min_mtu,
                                            ) {
                                                let changed = p.last_desired.as_ref() != Some(&desired);
                                                if changed || !p.in_sync {
                                                    match programmer.install_route(&desired).and_then(|()| programmer.verify_route(&desired)) {
                                                        Ok(()) => {
                                                            p.last_summary = format!("flex-algo {} -> {}", fa.algo, fa.ula_prefix);
                                                            p.last_route_mtu = desired.route_mtu;
                                                            p.last_inner_mtu = desired.inner_mtu;
                                                            p.last_desired = Some(desired);
                                                            p.in_sync = true;
                                                        }
                                                        Err(e) => {
                                                            apply_errors += 1;
                                                            p.in_sync = false;
                                                            eprintln!("WARN flex policy '{}': {e}", p.rule.name);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                (None, None, None, false)
                            }
                        };
                        // P1-6: Compare ONLY `.hops` so cost/RTT jitter never churns S-BFD path_gen!
                        if new_pri_slot.as_ref().map(|x| &x.hops) != p.primary_slot_path.as_ref().map(|x| &x.hops) {
                            p.pri_path_gen = p.pri_path_gen.wrapping_add(1);
                        }
                        p.primary_slot_path = new_pri_slot;
                        if new_backup.as_ref().map(|x| &x.hops) != p.backup.as_ref().map(|x| &x.hops) {
                            p.bk_path_gen = p.bk_path_gen.wrapping_add(1);
                        }
                        p.backup = new_backup;
                        p.degraded = degraded;
                        p.refresh_using_backup();

                        // Two-phase commit: propose does NOT mutate `p.sm.active`!
                        let old_hops: Vec<u16> = p.sm.active.as_ref().map(|a| a.hops.iter().map(|h| h.get()).collect()).unwrap_or_default();
                        let proposal = p.sm.propose(
                            mono_s, p.rule.objective, cand, cur_valid, cur_cost, cur_bw,
                            graph.negative_cycle || nf_frozen,
                        );

                        match proposal {
                            Proposal::Install { path: chosen, reason, is_failover, live_old_cost_ms } => {
                                if nf_frozen {
                                    p.frozen = true;
                                } else if let Ok(desired) = compile_policy_route(backend.as_ref(), &backend_ctx, &p.rule, p.rule.table_id, p.route_key.dst, p.route_key.prefix_len, &chosen) {
                                    match programmer.install_route(&desired) {
                                        Ok(()) => match programmer.verify_route(&desired) {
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
                                                p.in_sync = true;
                                                if reason != "initial" {
                                                    p.runtime_switches += 1;
                                                }
                                                eprintln!("POLICY '{}' ({}) [{}]: {}", p.rule.name, kind.as_str(), reason, p.last_summary);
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
                            }
                            Proposal::NoChange => {
                                p.frozen = false;
                                // Refresh MTU on change OR self-heal missing/tampered kernel route!
                                if let Some(ref active) = p.sm.active {
                                    if let Ok(desired) = compile_policy_route(backend.as_ref(), &backend_ctx, &p.rule, p.rule.table_id, p.route_key.dst, p.route_key.prefix_len, active) {
                                        let audit_missing = kernel_snapshot
                                            .as_ref()
                                            .is_some_and(|ks| !ks.contains_key(&p.route_key));
                                        let need_heal = !p.in_sync || audit_missing || desired.route_mtu != p.last_route_mtu;
                                        if need_heal && !nf_frozen {
                                            if audit_missing {
                                                eprintln!("AUDIT: self-healing missing route for policy '{}'", p.rule.name);
                                            }
                                            if programmer.install_route(&desired).is_ok() && programmer.verify_route(&desired).is_ok() {
                                                p.in_sync = true;
                                                p.last_summary = backend.human_summary(&desired);
                                                p.last_route_mtu = desired.route_mtu;
                                                p.last_inner_mtu = desired.inner_mtu;
                                                p.last_desired = Some(desired);
                                            } else {
                                                apply_errors += 1;
                                                p.in_sync = false;
                                            }
                                        }
                                        // Keep Color 30 fixed primary/backup probe tables synced on periodic audit.
                                        if kernel_snapshot.is_some() {
                                            sync_probe_tables(&mut programmer, backend.as_ref(), &backend_ctx, p, nf_frozen);
                                        }
                                    }
                                }
                            }
                        }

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

                    if !cfg.flex_algos.is_empty() {
                        let mut outgoing_delay_us: BTreeMap<NodeId, i32> = BTreeMap::new();
                        if let Some(ref sol) = last_solution {
                            for adj in &cfg.probe.adjacencies {
                                let ek = EdgeKey::new(cfg.probe.node_id, adj.peer_id);
                                if let Some(e) = sol.edges.get(&ek) {
                                    let us = (e.baseline_delay_ms * 1000.0)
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
                        for wire in outbound {
                            for adj in &cfg.probe.adjacencies {
                                let _ = adj_sockets[&adj.peer_id]
                                    .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                    .await;
                            }
                        }
                        let (flex_plans, flex_snaps) = flex_rt.recompute_and_plan(
                            &cfg,
                            &lsa_db,
                            &observations,
                            &indep_rtts,
                            &all_down_now,
                            mono_s,
                        );
                        if !nf_frozen && !flex_plans.is_empty() {
                            flex_rt.dataplane_errors += apply_flex_plans(&mut programmer, &flex_plans);
                        }
                        last_flex_snaps = flex_snaps;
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
                        let (punch_out, nudge_peers) = wg_nat.evaluate_and_act(
                            &cfg,
                            &lsa_db,
                            wg_client.as_mut(),
                            boot_epoch,
                            &my_auth_key,
                            allow_full_wg_ip,
                            mono_s,
                        );
                        wg_out.extend(punch_out);
                        for wire in wg_out {
                            for adj in &cfg.probe.adjacencies {
                                let _ = adj_sockets[&adj.peer_id]
                                    .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                    .await;
                            }
                        }
                        for peer_id in nudge_peers {
                            if let Some(adj) = adj_map.get(&peer_id) {
                                let seq = tx_seq.entry(peer_id).or_insert(0);
                                *seq += 1;
                                let pkt = ProbePacket {
                                    flags: 0,
                                    src: cfg.probe.node_id,
                                    dst: adj.peer_id,
                                    boot_epoch,
                                    seq: *seq,
                                    tx_mono_raw_ns: mono_raw_ns(),
                                    echo_peer_epoch: 0,
                                    echo_seq: 0,
                                    echo_dwell_ns: 0,
                                };
                                if let Ok(wire) = encode_probe_with_key(&pkt, &my_auth_key) {
                                    let _ = adj_sockets[&peer_id]
                                        .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                        .await;
                                }
                            }
                        }
                    }

                    timings_us.netlink = t_nl_start.elapsed().as_micros() as u64;
                    let t_ebpf_start = Instant::now();
                    // P0-7: Refresh cached eBPF counters every 5 s via persistent FDs (EbpfReader).
                    if let Some(ref mut reader) = ebpf_reader {
                        if startup_ticks == 1 || startup_ticks.is_multiple_of(5) {
                            match reader.read_all() {
                                Ok((color_stats, oif_raw, end_bpf)) => {
                                    let oif_named = oif_raw
                                        .into_iter()
                                        .map(|e| {
                                            let name = programmer
                                                .ifname_by_index(e.ifindex)
                                                .unwrap_or_else(|| format!("if{}", e.ifindex));
                                            (name, e.bucket, e.packets, e.bytes)
                                        })
                                        .collect();
                                    cached_ebpf_snap = Some(EbpfMetricsSnapshot {
                                        color_stats,
                                        oif_named,
                                        end_bpf,
                                    });
                                }
                                Err(_) => {
                                    ebpf_read_errors += 1;
                                }
                            }
                        }
                    }
                    let ebpf_snap = cached_ebpf_snap.clone();
                    timings_us.ebpf = t_ebpf_start.elapsed().as_micros() as u64;

                    let now_u_m = mono_raw_ns().max(0) as u64;
                    let mut sbfd_snaps: Vec<SbfdMetricsSnapshot> = Vec::new();
                    for s in &sbfd_sessions {
                        let st = s.state.lock().unwrap();
                        for &pidx in &s.policy_indices {
                            sbfd_snaps.push(SbfdMetricsSnapshot {
                                enabled: true,
                                policy: policies[pidx].rule.name.clone(),
                                primary_up: st.pri.is_alive(now_u_m, pri_timeout_ns),
                                backup_up: st.bk.is_alive(now_u_m, bk_timeout_ns),
                                primary_failed: st.primary_failed,
                                failover_total: st.failover_count,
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

                    let tel = TelemetrySnapshot {
                        node_id: cfg.probe.node_id.get(),
                        node_name: cfg.probe.node_name.clone(),
                        boot_epoch,
                        node_names: node_names.clone(),
                        solution,
                        counters: counters.clone(),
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
                                        let r = te_common::compute_shadow_risk_score(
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
                    let extra = AgentExtraCounters {
                        verify_errors,
                        apply_errors,
                        rx_drops: rx_drops.load(Ordering::Relaxed),
                        ebpf_read_errors,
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
                        sbfd_stall_skips,
                        compute_offload_drops,
                        prometheus_local_edges_only: cfg.prometheus_local_edges_only,
                        shadow_risk_scores,
                        flex_dataplane_errors: flex_rt.dataplane_errors,
                        wg_punch_attempts: wg_nat.punch_attempts,
                        wg_punch_success: wg_nat.punch_success,
                        wg_endpoint_updates: wg_nat.endpoint_updates,
                        wg_netlink_errors: wg_nat.netlink_errors,
                    };
                    let ev_vec: Vec<TeEvent> = events.iter().cloned().collect();
                    api_cache.write().unwrap().publish(ApiSnapshot {
                        generation: 0,
                        events_gen,
                        telemetry: tel,
                        paths: path_snaps,
                        events: ev_vec,
                        extra,
                        ebpf: ebpf_snap,
                        coords: cfg.node_coords.clone(),
                        flex_algos: last_flex_snaps.clone(),
                        wg_peers: wg_nat.last_snapshots.clone(),
                    });
                    timings_us.render = t_pub_start.elapsed().as_micros() as u64;
                }
            }
        }
        Ok(())
    })
}
