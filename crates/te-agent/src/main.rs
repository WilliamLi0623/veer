// SPDX-License-Identifier: MIT OR Apache-2.0
mod api;
mod policy_guard;
mod sbfd;
mod shipper;

use api::{
    build_rendered_api, serve_agent_http, AgentExtraCounters, EbpfMetricsSnapshot,
    PolicyPathSnapshot, RenderedApi, SbfdMetricsSnapshot,
};
use policy_guard::{PolicyGuard, PolicyTuneSnapshot, TuneCommand};
use shipper::{spawn_event_shipper, EventShipperHandle};
use sbfd::{
    decode_sbfd, encode_sbfd, open_sbfd_reflector_in_netns, open_sbfd_tx_pair_in_netns, SbfdKey,
    SbfdPacket, SbfdSessionState, SBFD_RECOVERY_HOLD_NS,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use te_common::{
    decode_packet, decrement_lsa_ttl_in_place, encode_edge_lsa, encode_mtu_probe, encode_probe,
    parse_ipv4_cidr, AbstractPath, AdjConfig, AgentConfig, EdgeKey, EdgeLsaEntry, EdgeLsaPacket,
    MtuProbePacket, NodeId, ObjectiveKind, Packet, ProbePacket, TeEvent, LSA_FLAG_LINK_DOWN,
    LSA_FLAG_MTU_VERIFIED,
};
use te_cspf::{
    solve_color10_with_fallback, solve_color20_widest_path, solve_color30_disjoint_pair,
    AntiFlapConfig, AntiFlapState, GraphEdge, Proposal, TopologyGraph,
};
use te_dataplane::{create_backend, BackendContext, DesiredRoute, NetnsRouteProgrammer, RouteKey};
use te_probe::clock::{generate_boot_epoch, mono_raw_ns};
use te_probe::gauge::{detect_clock_step_on_node, solve_gauge, DirectedObservation};
use te_probe::lsa::LsaDb;
use te_probe::metrics::{Counters, TelemetrySnapshot};
use te_probe::mtu::{run_mtu_probe_for_adj, MtuState};
use te_probe::netlink_stats::NetnsLinkStats;
use te_probe::stats::{IfaceRateTracker, IncomingEdgeStats};
use tokio::net::{TcpListener, UdpSocket};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn check_nf_hooks_guardrail(allow_nonzero: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/net/netfilter/nf_hooks_lwtunnel") {
            let t = raw.trim();
            if t != "0" && !allow_nonzero {
                return Err(format!("guardrail tripped: nf_hooks_lwtunnel={t}"));
            }
        }
    }
    let _ = allow_nonzero;
    Ok(())
}

/// Checks local interface UP/RUNNING via SIOCGIFFLAGS inside netns.
/// Returns `None` on transient ioctl error (never falsely triggers failover — Mythos M3!).
#[cfg(target_os = "linux")]
fn check_iface_up(sock: &UdpSocket, ifname: &str) -> Option<bool> {
    use std::os::unix::io::AsRawFd;
    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; 16],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }
    let mut req = IfReq {
        ifr_name: [0u8; 16],
        ifr_flags: 0,
        _pad: [0u8; 22],
    };
    let bytes = ifname.as_bytes();
    let n = bytes.len().min(15);
    req.ifr_name[..n].copy_from_slice(&bytes[..n]);
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut req) };
    if rc != 0 {
        return None;
    }
    Some((req.ifr_flags as i32 & libc::IFF_UP) != 0 && (req.ifr_flags as i32 & libc::IFF_RUNNING) != 0)
}

#[cfg(not(target_os = "linux"))]
fn check_iface_up(_sock: &UdpSocket, _ifname: &str) -> Option<bool> {
    Some(true)
}

#[cfg(target_os = "linux")]
fn open_agent_netns_sockets(
    netns: &str,
    adjs: &[AdjConfig],
    probe_port: u16,
) -> Result<(BTreeMap<NodeId, std::net::UdpSocket>, NetnsLinkStats), String> {
    let netns = netns.to_string();
    let adjs_owned = adjs.to_vec();
    let handle = std::thread::spawn(move || -> Result<(BTreeMap<NodeId, std::net::UdpSocket>, NetnsLinkStats), String> {
        use std::os::unix::io::AsRawFd;
        let ns_path = format!("/run/netns/{netns}");
        let ns_file = std::fs::File::open(&ns_path)
            .map_err(|e| format!("failed to open {ns_path}: {e}"))?;
        if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(format!("setns failed: {}", std::io::Error::last_os_error()));
        }
        let nl = NetnsLinkStats::open_in_current_netns()?;
        let mut socks = BTreeMap::new();
        for adj in &adjs_owned {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|e| format!("socket({}) failed: {e}", adj.iface))?;
            s.set_reuse_address(true).map_err(|e| e.to_string())?;
            s.set_nonblocking(true).map_err(|e| e.to_string())?;
            let ifb = adj.iface.as_bytes();
            if unsafe {
                libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, ifb.as_ptr() as *const _, ifb.len() as _)
            } != 0
            {
                return Err(format!("SO_BINDTODEVICE({}) failed: {}", adj.iface, std::io::Error::last_os_error()));
            }
            let pmtu_do: libc::c_int = libc::IP_PMTUDISC_DO;
            let _ = unsafe {
                libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, &pmtu_do as *const _ as *const _, std::mem::size_of::<libc::c_int>() as _)
            };
            let ttl_val: libc::c_int = 255;
            let _ = unsafe {
                libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_IP, libc::IP_TTL, &ttl_val as *const _ as *const _, std::mem::size_of::<libc::c_int>() as _)
            };
            s.bind(&SocketAddr::V4(SocketAddrV4::new(adj.local_addr, probe_port)).into())
                .map_err(|e| format!("bind({}) failed: {e}", adj.iface))?;
            socks.insert(adj.peer_id, s.into());
        }
        Ok((socks, nl))
    });
    handle.join().map_err(|_| "netns thread panicked".to_string())?
}

#[cfg(not(target_os = "linux"))]
fn open_agent_netns_sockets(
    _netns: &str,
    adjs: &[AdjConfig],
    probe_port: u16,
) -> Result<(BTreeMap<NodeId, std::net::UdpSocket>, NetnsLinkStats), String> {
    let mut socks = BTreeMap::new();
    for adj in adjs {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
        s.set_nonblocking(true).map_err(|e| e.to_string())?;
        s.bind(&SocketAddr::V4(SocketAddrV4::new(adj.local_addr, probe_port)).into()).map_err(|e| e.to_string())?;
        socks.insert(adj.peer_id, s.into());
    }
    Ok((socks, NetnsLinkStats::open_in_current_netns()?))
}

#[cfg(target_os = "linux")]
async fn wait_shutdown_signal() {
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(not(target_os = "linux"))]
async fn wait_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

struct PolicyRuntime {
    rule: te_common::PolicyRule,
    route_key: RouteKey,
    sm: AntiFlapState,
    primary_slot_path: Option<AbstractPath>,
    backup: Option<AbstractPath>,
    using_backup: bool,
    last_desired: Option<DesiredRoute>,
    last_summary: String,
    last_route_mtu: u32,
    last_inner_mtu: u16,
    runtime_switches: u64,
    frozen: bool,
    degraded: bool,
    in_sync: bool,
}

struct SbfdRuntime {
    policy_idx: usize,
    dst_id: NodeId,
    dst_ip: std::net::Ipv4Addr,
    tx_pri: Arc<UdpSocket>,
    tx_bk: Arc<UdpSocket>,
    state: Arc<std::sync::Mutex<SbfdSessionState>>,
    seq: u64,
    last_pri_hops: Vec<u16>,
    last_bk_hops: Vec<u16>,
}

struct UrgentLsaDamp {
    last_sent_ns: u64,
    backoff_s: u64,
}

fn parse_args() -> Result<(PathBuf, bool), String> {
    let mut cfg = PathBuf::from("/etc/srv6-lab/agent.toml");
    let mut rollback = false;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-c" | "--config" => cfg = PathBuf::from(it.next().ok_or("missing --config path")?),
            "--rollback" => rollback = true,
            "-h" | "--help" => {
                println!("te-agent --config <path/to/agent.toml> [--rollback]");
                std::process::exit(0);
            }
            other => return Err(format!("unknown arg: {other}")),
        }
    }
    Ok((cfg, rollback))
}

fn eval_path_in_graph(path: &AbstractPath, g: &TopologyGraph, down_peers: &BTreeSet<NodeId>) -> Option<(f64, f64)> {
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

fn ensure_neighbor_locators(programmer: &mut NetnsRouteProgrammer, cfg: &AgentConfig) -> u64 {
    if !cfg.manage_locator_routes {
        return 0;
    }
    let mut errs = 0u64;
    for adj in &cfg.probe.adjacencies {
        // Use hexadecimal formatting ({:x}) to match SRv6 locator encoding for NodeId >= 10 (Mythos M10).
        for pfx in [&cfg.usid_prefix, &cfg.full_prefix] {
            match format!("{pfx}:{:x}::", adj.peer_id.get()).parse::<Ipv6Addr>() {
                Ok(p) => {
                    if let Err(e) = programmer.ensure_v6_locator_route(p, 48, &adj.iface) {
                        errs += 1;
                        eprintln!("WARN locator repair failed ({p}/48 dev {}): {e}", adj.iface);
                    }
                }
                Err(e) => {
                    errs += 1;
                    eprintln!("WARN locator parse failed ({pfx}:{:x}::): {e}", adj.peer_id.get());
                }
            }
        }
    }
    errs
}

fn compile_policy_route(
    backend: &dyn te_dataplane::DataplaneBackend,
    base_ctx: &BackendContext,
    rule: &te_common::PolicyRule,
    table_id: u32,
    dst: std::net::Ipv4Addr,
    prefix_len: u8,
    path: &AbstractPath,
) -> Result<DesiredRoute, String> {
    let mut ctx = base_ctx.clone();
    if let Some(sf) = rule.service_func {
        ctx.service_func = sf;
    }
    let mut route = backend.compile(&ctx, table_id, dst, prefix_len, path)?;
    if !rule.service_chain_sids.is_empty() {
        if let te_dataplane::EncapSpec::Seg6 { segs, .. } = &mut route.encap {
            let mut prefix_sids = Vec::with_capacity(rule.service_chain_sids.len());
            for s in &rule.service_chain_sids {
                prefix_sids.push(s.parse::<Ipv6Addr>().map_err(|e| e.to_string())?);
            }
            prefix_sids.append(segs);
            *segs = prefix_sids;
            // Recompute MTU from final segment count after prepending service chain SIDs (Mythos M7).
            let new_cnt = segs.len();
            let real = backend.real_overhead(new_cnt);
            let headroom = backend.kernel_headroom(new_cnt);
            let base = path.min_verified_mtu.max(1280);
            let inner = base.saturating_sub(real);
            route.real_overhead = real;
            route.kernel_headroom = headroom;
            route.inner_mtu = inner;
            route.route_mtu = (inner as u32) + (headroom as u32);
        } else {
            return Err("service_chain_sids requires SRv6 seg6 encap backend".to_string());
        }
    }
    Ok(route)
}

fn sync_probe_tables(
    programmer: &mut NetnsRouteProgrammer,
    backend: &dyn te_dataplane::DataplaneBackend,
    ctx: &BackendContext,
    p: &PolicyRuntime,
    nf_frozen: bool,
) {
    if nf_frozen || p.rule.objective != ObjectiveKind::DisjointPair {
        return;
    }
    if let (Some(pt), Some(bt)) = (p.rule.primary_probe_table, p.rule.backup_probe_table) {
        if let Some(ref pri) = p.primary_slot_path {
            if let Ok(pd) = compile_policy_route(
                backend, ctx, &p.rule, pt, p.route_key.dst, p.route_key.prefix_len, pri,
            ) {
                if let Err(e) = programmer.install_route(&pd) {
                    eprintln!("WARN probe table {pt} install failed for '{}': {e}", p.rule.name);
                }
            }
        }
        if let Some(ref bk) = p.backup {
            if let Ok(bd) = compile_policy_route(
                backend, ctx, &p.rule, bt, p.route_key.dst, p.route_key.prefix_len, bk,
            ) {
                if let Err(e) = programmer.install_route(&bd) {
                    eprintln!("WARN probe table {bt} install failed for '{}': {e}", p.rule.name);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_failover_2pc(
    programmer: &mut NetnsRouteProgrammer,
    backend_ctx: &BackendContext,
    cfg: &AgentConfig,
    p: &mut PolicyRuntime,
    cur: &AbstractPath,
    bk: &AbstractPath,
    reason: &str,
    mono_s: u64,
    events: &mut VecDeque<TeEvent>,
    shipper: &EventShipperHandle,
    verify_errors: &mut u64,
    apply_errors: &mut u64,
) -> bool {
    let kind = p.rule.backend.unwrap_or(cfg.default_backend);
    let backend = create_backend(kind);
    let Ok(desired) = compile_policy_route(
        backend.as_ref(), backend_ctx, &p.rule, p.rule.table_id,
        p.route_key.dst, p.route_key.prefix_len, bk,
    ) else {
        *apply_errors += 1;
        p.in_sync = false;
        return false;
    };
    if let Err(e) = programmer.install_route(&desired) {
        *apply_errors += 1;
        p.in_sync = false;
        eprintln!("ERROR failover install '{}': {e}", p.rule.name);
        return false;
    }
    if let Err(ve) = programmer.verify_route(&desired) {
        // Strict 2PC (Mythos M2): NEVER commit_install when verify_route fails!
        *verify_errors += 1;
        p.in_sync = false;
        eprintln!("ERROR failover verify '{}': {ve}", p.rule.name);
        return false;
    }
    let old_hops = cur.hops.iter().map(|h| h.get()).collect();
    let new_hops = bk.hops.iter().map(|h| h.get()).collect();
    let old_summary = p.last_summary.clone();
    let new_summary = backend.human_summary(&desired);
    p.sm.commit_install(mono_s, bk.clone(), true);
    p.using_backup = p.rule.objective == ObjectiveKind::DisjointPair;
    p.in_sync = true;
    p.last_summary = new_summary.clone();
    p.last_route_mtu = desired.route_mtu;
    p.last_inner_mtu = desired.inner_mtu;
    p.last_desired = Some(desired);
    if reason != "initial" {
        p.runtime_switches += 1;
    }
    eprintln!("POLICY '{}' ({}) [{reason}]: {}", p.rule.name, kind.as_str(), p.last_summary);
    let ev = TeEvent {
        ts_unix_ms: now_unix_ms(),
        node: cfg.probe.node_name.clone(),
        policy: p.rule.name.clone(),
        color: p.rule.color.0,
        backend: kind.as_str().to_string(),
        reason: reason.to_string(),
        old_hops,
        new_hops,
        old_summary,
        new_summary,
        old_cost_ms: Some(cur.cost_ms),
        new_cost_ms: bk.cost_ms,
    };
    shipper.try_ship(ev.clone());
    events.push_back(ev);
    while events.len() > 64 {
        events.pop_front();
    }
    true
}

fn main() -> Result<(), String> {
    let (cfg_path, rollback_mode) = parse_args()?;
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
        let removed = programmer.rollback_all()?;
        println!("rollback complete: removed {removed} proto {} routes/rules from netns {}", cfg.route_proto, cfg.probe.netns);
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

        let api_cache = Arc::new(RwLock::new(Arc::new(RenderedApi::default())));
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
                    match sock.recv_from(&mut buf).await {
                        Ok((n, src)) => {
                            let rx_ns = mono_raw_ns();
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
                    }),
                    backup: None,
                    primary_slot_path: None,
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
        let mut lsa_seq: u64 = 0;
        let mut mtu_seq: u32 = 0;
        let mut startup_ticks: u64 = 0;
        let mut last_lsa_sec: u64 = 0;
        let mut reconciled_orphans = false;
        let mut events: VecDeque<TeEvent> = VecDeque::with_capacity(64);
        let mut verify_errors: u64 = 0;
        let mut apply_errors: u64 = 0;
        let mut prev_down_peers: BTreeSet<NodeId> = BTreeSet::new();
        let mut nf_frozen = false;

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

        let mut sbfd_sessions: Vec<SbfdRuntime> = Vec::new();
        let now_boot_u = mono_raw_ns().max(0) as u64;
        for ((pidx, dst_id, dst_ip, _src_ip, _pt, _bt), sp_std, sb_std) in sbfd_tx_pairs {
            let tx_pri = Arc::new(UdpSocket::from_std(sp_std).map_err(|e| e.to_string())?);
            let tx_bk = Arc::new(UdpSocket::from_std(sb_std).map_err(|e| e.to_string())?);
            let state = Arc::new(std::sync::Mutex::new(SbfdSessionState::new(
                cfg.probe.node_id,
                dst_id,
                now_boot_u,
            )));
            for sock in [&tx_pri, &tx_bk] {
                let s = Arc::clone(sock);
                let st = Arc::clone(&state);
                let key_r = sbfd_key;
                tokio::spawn(async move {
                    let mut buf = [0u8; 128];
                    loop {
                        match s.recv_from(&mut buf).await {
                            Ok((n, _)) => {
                                let rx_u = mono_raw_ns().max(0) as u64;
                                if let Some(pkt) = decode_sbfd(&buf[..n], &key_r) {
                                    st.lock().unwrap().on_reply(&pkt, rx_u);
                                }
                            }
                            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                        }
                    }
                });
            }
            sbfd_sessions.push(SbfdRuntime {
                policy_idx: pidx,
                dst_id,
                dst_ip,
                tx_pri,
                tx_bk,
                state,
                seq: 0,
                last_pri_hops: Vec::new(),
                last_bk_hops: Vec::new(),
            });
        }

        let mut ebpf_read_errors: u64 = 0;
        let mut urgent_lsa_damp: BTreeMap<NodeId, UrgentLsaDamp> = BTreeMap::new();
        let mut sbfd_tick = tokio::time::interval(Duration::from_millis(cfg.fast_probe_interval_ms));
        sbfd_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut last_local_entries: Vec<EdgeLsaEntry> = Vec::new();
        let mut last_graph = TopologyGraph::new();
        let mut link_watch_tick = tokio::time::interval(Duration::from_millis(50));
        link_watch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sec_tick = tokio::time::interval(Duration::from_secs(1));
        sec_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut mtu_tick = tokio::time::interval(Duration::from_secs(cfg.probe.mtu_interval_s.max(10)));
        mtu_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        eprintln!(
            "te-agent 2.1 started: node={}({}) backend={} proto={} policies={} epoch={}",
            cfg.probe.node_name, cfg.probe.node_id, cfg.default_backend.as_str(), cfg.route_proto, policies.len(), boot_epoch
        );

        let shutdown = wait_shutdown_signal();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    eprintln!("te-agent shutting down cleanly (installed proto {} routes stay intact)", cfg.route_proto);
                    break;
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
                    }
                }
                Some((from_peer, data, rx_ns)) = rx_ch.recv() => {
                    let pkt = match decode_packet(&data, &psk) {
                        Ok(p) => p,
                        Err(_) => { counters.auth_failures += 1; continue; }
                    };
                    match pkt {
                        Packet::Probe(p) => {
                            if p.src != from_peer || p.dst != cfg.probe.node_id {
                                counters.auth_failures += 1;
                                continue;
                            }
                            let st = incoming.entry(p.src)
                                .or_insert_with(|| IncomingEdgeStats::new(cfg.probe.ewma_alpha, cfg.probe.probe_interval_ms));
                            let pr = st.epoch_resets;
                            let ps = st.stale_epoch_drops;
                            if !st.record_probe(p.boot_epoch, p.seq, p.tx_mono_raw_ns, rx_ns, boot_epoch, p.echo_peer_epoch, p.echo_seq, p.echo_dwell_ns) {
                                if st.stale_epoch_drops > ps { counters.stale_epoch_drops += 1; } else { counters.replay_drops += 1; }
                            }
                            if st.epoch_resets > pr {
                                *counters.peer_epoch_resets.entry(p.src).or_insert(0) += 1;
                            }
                        }
                        Packet::MtuProbe(mp) => {
                            if mp.src != from_peer || mp.dst != cfg.probe.node_id { continue; }
                            if mp.is_ack {
                                if let Some(st) = mtu_states.get_mut(&mp.src) {
                                    if st.on_ack(boot_epoch, mp.echo_epoch, mp.seq, mp.probe_size) {
                                        let adj = &adj_map[&mp.src];
                                        counters.adj_effective_mtu.insert((adj.peer_id, adj.iface.clone()), st.effective_mtu);
                                        counters.adj_mtu_verified.insert((adj.peer_id, adj.iface.clone()), st.verified);
                                    }
                                }
                            } else if let Some(adj) = adj_map.get(&mp.src) {
                                let ack = MtuProbePacket {
                                    is_ack: true, src: cfg.probe.node_id, dst: mp.src,
                                    boot_epoch, seq: mp.seq, probe_size: mp.probe_size, echo_epoch: mp.boot_epoch,
                                };
                                if let Ok(wire) = encode_mtu_probe(&ack, &psk) {
                                    let _ = adj_sockets[&mp.src].send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
                                }
                            }
                        }
                        Packet::EdgeLsa(lsa) => {
                            if lsa.origin == cfg.probe.node_id { continue; }
                            if lsa_db.accept(lsa.clone(), rx_ns) {
                                let mut fwd = data;
                                if decrement_lsa_ttl_in_place(&mut fwd).is_some() {
                                    for adj in &cfg.probe.adjacencies {
                                        if adj.peer_id != from_peer && adj.peer_id != lsa.origin {
                                            let _ = adj_sockets[&adj.peer_id].send_to(&fwd, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
                                        }
                                    }
                                }
                                // Immediate failover when an incoming LSA reports LINK_DOWN on an active path hop (Mythos M5).
                                let mut down_edges = BTreeSet::new();
                                for e in &lsa.entries {
                                    if (e.flags & LSA_FLAG_LINK_DOWN) != 0 {
                                        down_edges.insert(EdgeKey::new(e.peer_id, lsa.origin));
                                    }
                                }
                                if !down_edges.is_empty() {
                                    for de in &down_edges {
                                        if let Some(ge) = last_graph.edges.get_mut(de) {
                                            ge.link_down = true;
                                        }
                                    }
                                    let mono_s = (rx_ns / 1_000_000_000).max(0) as u64;
                                    for p in &mut policies {
                                        if let Some(cur) = p.sm.active.clone() {
                                            let hit = cur.hops.windows(2).any(|w| down_edges.contains(&EdgeKey::new(w[0], w[1])));
                                            if !hit { continue; }
                                            let bk_ok = p.backup.as_ref().filter(|bk| {
                                                bk.hops.len() >= 2
                                                    && !prev_down_peers.contains(&bk.hops[1])
                                                    && !bk.hops.windows(2).any(|w| down_edges.contains(&EdgeKey::new(w[0], w[1])))
                                            }).cloned();
                                            let cand = bk_ok.or_else(|| {
                                                let max_h = create_backend(p.rule.backend.unwrap_or(cfg.default_backend)).max_hops();
                                                match p.rule.objective {
                                                    ObjectiveKind::MinLatency => solve_color10_with_fallback(
                                                        &last_graph, cfg.probe.node_id, p.rule.endpoint, max_h, p.rule.max_loss_ratio, true,
                                                    ).map(|(pa, _)| pa),
                                                    ObjectiveKind::WidestPath => solve_color20_widest_path(
                                                        &last_graph, cfg.probe.node_id, p.rule.endpoint, max_h,
                                                        p.rule.min_capacity_mbps, p.rule.max_loss_ratio, p.rule.use_residual_bw,
                                                    ).map(|w| w.path),
                                                    ObjectiveKind::DisjointPair => solve_color30_disjoint_pair(
                                                        &last_graph, cfg.probe.node_id, p.rule.endpoint, max_h, p.rule.max_loss_ratio,
                                                    ).map(|pair| pair.primary),
                                                }
                                            });
                                            if let Some(chosen) = cand {
                                                if chosen.hops != cur.hops {
                                                    apply_failover_2pc(
                                                        &mut programmer, &backend_ctx, &cfg, p, &cur, &chosen,
                                                        "urgent_lsa_failover", mono_s, &mut events, &shipper, &mut verify_errors, &mut apply_errors,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ = sbfd_tick.tick() => {
                    let now_u = mono_raw_ns().max(0) as u64;
                    let timeout_ns = cfg.fast_probe_timeout_ms.saturating_mul(1_000_000);
                    for sess in &mut sbfd_sessions {
                        let p = &mut policies[sess.policy_idx];
                        let Some(ref pri_path) = p.primary_slot_path else { continue };
                        let Some(ref bk_path) = p.backup else { continue };
                        let pri_hops: Vec<u16> = pri_path.hops.iter().map(|h| h.get()).collect();
                        let bk_hops: Vec<u16> = bk_path.hops.iter().map(|h| h.get()).collect();
                        {
                            let mut st = sess.state.lock().unwrap();
                            if pri_hops != sess.last_pri_hops {
                                st.on_primary_path_changed(now_u);
                                sess.last_pri_hops = pri_hops;
                            }
                            if bk_hops != sess.last_bk_hops {
                                st.on_backup_path_changed();
                                sess.last_bk_hops = bk_hops;
                            }
                        }
                        // Probe BOTH primary and backup continuously even while using_backup (Mythos M2!).
                        sess.seq += 1;
                        let target_addr = SocketAddrV4::new(sess.dst_ip, cfg.fast_probe_port);
                        let p_pkt = SbfdPacket {
                            is_reply: false, path_slot: 0, src: cfg.probe.node_id,
                            dst: sess.dst_id, seq: sess.seq, tx_mono_raw_ns: now_u as i64,
                        };
                        let b_pkt = SbfdPacket {
                            is_reply: false, path_slot: 1, src: cfg.probe.node_id,
                            dst: sess.dst_id, seq: sess.seq, tx_mono_raw_ns: now_u as i64,
                        };
                        let _ = sess.tx_pri.send_to(&encode_sbfd(&p_pkt, &sbfd_key), target_addr).await;
                        let _ = sess.tx_bk.send_to(&encode_sbfd(&b_pkt, &sbfd_key), target_addr).await;

                        let do_failover = {
                            let mut st = sess.state.lock().unwrap();
                            let _ = st.check_recovery(now_u, timeout_ns, SBFD_RECOVERY_HOLD_NS);
                            st.should_failover(now_u, timeout_ns)
                        };
                        if do_failover {
                            if let (Some(cur), Some(bk)) = (p.sm.active.clone(), p.backup.clone()) {
                                if cur.hops != bk.hops {
                                    let mono_s = now_u / 1_000_000_000;
                                    if apply_failover_2pc(
                                        &mut programmer, &backend_ctx, &cfg, p, &cur, &bk,
                                        "fast_e2e_sbfd_failover", mono_s, &mut events, &shipper, &mut verify_errors, &mut apply_errors,
                                    ) {
                                        sess.state.lock().unwrap().mark_failed_over();
                                    }
                                } else {
                                    sess.state.lock().unwrap().mark_failed_over();
                                }
                            }
                        }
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
                                        if bk.hops.len() >= 2 && !down_now.contains(&bk.hops[1]) {
                                            apply_failover_2pc(
                                                &mut programmer, &backend_ctx, &cfg, p, &cur, &bk,
                                                "fast_link_down_failover", mono_s, &mut events, &shipper, &mut verify_errors, &mut apply_errors,
                                            );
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
                                        e.flags |= LSA_FLAG_LINK_DOWN;
                                    }
                                }
                                lsa_seq += 1;
                                let my_lsa = EdgeLsaPacket {
                                    origin: cfg.probe.node_id, ttl: 4, boot_epoch, lsa_seq, entries: urgent,
                                };
                                if let Ok(wire) = encode_edge_lsa(&my_lsa, &psk) {
                                    for adj in &cfg.probe.adjacencies {
                                        if !down_now.contains(&adj.peer_id) {
                                            let _ = adj_sockets[&adj.peer_id]
                                                .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                                .await;
                                        }
                                    }
                                }
                            }
                        }
                        prev_down_peers = down_now;
                    }
                }
                _ = probe_tick.tick() => {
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
                        if let Ok(wire) = encode_probe(&pkt, &psk) {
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
                    startup_ticks += 1;
                    let now_ns = mono_raw_ns();
                    let mono_s = (now_ns / 1_000_000_000).max(0) as u64;
                    lsa_db.expire(now_ns);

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
                        if sn.link_down || prev_down_peers.contains(&adj.peer_id) { flags |= LSA_FLAG_LINK_DOWN; }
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
                            *counters.clock_event_resets.entry(cfg.probe.node_id).or_insert(0) += 1;
                        }
                    }

                    last_local_entries = local_entries.clone();
                    if !local_entries.is_empty() && (any_newly_down || startup_ticks - last_lsa_sec >= cfg.probe.lsa_interval_s) {
                        last_lsa_sec = startup_ticks;
                        lsa_seq += 1;
                        let my_lsa = EdgeLsaPacket {
                            origin: cfg.probe.node_id, ttl: 4, boot_epoch, lsa_seq, entries: local_entries,
                        };
                        if let Ok(wire) = encode_edge_lsa(&my_lsa, &psk) {
                            for adj in &cfg.probe.adjacencies {
                                let _ = adj_sockets[&adj.peer_id].send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
                            }
                        }
                    }

                    let solution = solve_gauge(&observations, &indep_rtts);
                    let mut graph = TopologyGraph::new();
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
                                link_down: e.link_down || (k.src == cfg.probe.node_id && prev_down_peers.contains(&k.dst)),
                            });
                        }
                    }

                    last_graph = graph.clone();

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

                        let sbfd_pri_failed = sbfd_sessions
                            .iter()
                            .find(|s| s.policy_idx == pidx)
                            .is_some_and(|s| s.state.lock().unwrap().primary_failed);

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
                        };
                        p.primary_slot_path = new_pri_slot;
                        p.backup = new_backup;
                        p.degraded = degraded;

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
                                                p.using_backup = sbfd_pri_failed;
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

                    // Pre-render HTTP responses once per tick (Mythos M6).
                    let tel = TelemetrySnapshot {
                        node_id: cfg.probe.node_id.get(),
                        node_name: cfg.probe.node_name.clone(),
                        boot_epoch,
                        node_names: node_names.clone(),
                        solution,
                        counters: counters.clone(),
                    };
                    // Optional read-only Stage 3 eBPF counters (gracefully omitted if detached; tracks read errors).
                    let ebpf_snap = cfg.ebpf_pin_dir.as_deref().and_then(|dir| {
                        let color_stats = match te_ebpf::read_color_stats(dir) {
                            Ok(v) => v,
                            Err(_) => {
                                ebpf_read_errors += 1;
                                return None;
                            }
                        };
                        let oif_raw = match te_ebpf::read_oif_stats(dir) {
                            Ok(v) => v,
                            Err(_) => {
                                ebpf_read_errors += 1;
                                Vec::new()
                            }
                        };
                        let oif_named = oif_raw
                            .into_iter()
                            .map(|e| {
                                let name = programmer
                                    .ifname_by_index(e.ifindex)
                                    .unwrap_or_else(|| format!("if{}", e.ifindex));
                                (name, e.bucket, e.packets, e.bytes)
                            })
                            .collect();
                        let end_bpf = cfg
                            .end_bpf_pin_path
                            .as_deref()
                            .and_then(|p| te_ebpf::read_end_bpf_stats(p).ok());
                        Some(EbpfMetricsSnapshot {
                            color_stats,
                            oif_named,
                            end_bpf,
                        })
                    });

                    let now_u_m = mono_raw_ns().max(0) as u64;
                    let timeout_ns_m = cfg.fast_probe_timeout_ms.saturating_mul(1_000_000);
                    let sbfd_snaps: Vec<SbfdMetricsSnapshot> = sbfd_sessions
                        .iter()
                        .map(|s| {
                            let st = s.state.lock().unwrap();
                            SbfdMetricsSnapshot {
                                enabled: true,
                                policy: policies[s.policy_idx].rule.name.clone(),
                                primary_up: st.pri.is_alive(now_u_m, timeout_ns_m),
                                backup_up: st.bk.is_alive(now_u_m, timeout_ns_m),
                                primary_failed: st.primary_failed,
                                failover_total: st.failover_count,
                                primary_rtt_ms: st.pri.rtt_ms,
                                backup_rtt_ms: st.bk.rtt_ms,
                                replay_drops: st.pri.replay_drops + st.bk.replay_drops,
                                stale_drops: st.pri.stale_drops + st.bk.stale_drops,
                            }
                        })
                        .collect();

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
                    };
                    let ev_vec: Vec<TeEvent> = events.iter().cloned().collect();
                    let rendered = build_rendered_api(
                        &tel,
                        &path_snaps,
                        &ev_vec,
                        &extra,
                        ebpf_snap.as_ref(),
                        &cfg.node_coords,
                    );
                    *api_cache.write().unwrap() = Arc::new(rendered);
                }
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use te_common::{Color, DataplaneKind, PolicyRule};

    #[test]
    fn service_chain_sids_recomputes_mtu() {
        let ctx = BackendContext {
            route_proto: 199,
            sr_dev: "sr0".to_string(),
            usid_prefix: "fd7e:7e00".to_string(),
            full_prefix: "fd7e:7e0f".to_string(),
            service_func: 0xd010,
            mpls_neighbors: BTreeMap::new(),
            mpls_adj_labels: BTreeMap::new(),
            mpls_node_labels: BTreeMap::new(),
        };
        let rule = PolicyRule {
            name: "sc-test".to_string(),
            endpoint: NodeId::new(4).unwrap(),
            color: Color(10),
            objective: ObjectiveKind::MinLatency,
            dst_prefix: "10.99.4.0/24".to_string(),
            table_id: 1010,
            backend: Some(DataplaneKind::Srv6Full),
            min_capacity_mbps: None,
            max_loss_ratio: 0.02,
            fast_probe_dst: None,
            fast_probe_src: None,
            primary_probe_table: None,
            backup_probe_table: None,
            use_residual_bw: false,
            service_func: None,
            service_chain_sids: vec!["fd7e:7e0f:2::d050".to_string()],
        };
        let path = AbstractPath {
            hops: vec![
                NodeId::new(1).unwrap(),
                NodeId::new(2).unwrap(),
                NodeId::new(4).unwrap(),
            ],
            cost_ms: 80.0,
            path_rtt_ms: 160.0,
            min_capacity_mbps: 300.0,
            min_residual_mbps: 300.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        };
        let backend = create_backend(DataplaneKind::Srv6Full);
        let route = compile_policy_route(
            backend.as_ref(),
            &ctx,
            &rule,
            1010,
            std::net::Ipv4Addr::new(10, 99, 4, 0),
            24,
            &path,
        )
        .unwrap();
        // 1 chain SID + 2 path SIDs = 3 SIDs -> overhead = 40 + 8 + 48 = 96 B, inner = 1420 - 96 = 1324 B.
        assert_eq!(route.real_overhead, 96);
        assert_eq!(route.inner_mtu, 1324);
        assert_eq!(route.route_mtu, 1420);
    }
}
