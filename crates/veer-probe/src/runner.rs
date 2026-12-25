use crate::clock::{generate_boot_epoch, mono_raw_ns};
use crate::gauge::{
    detect_clock_step_on_node, solve_gauge_warm, DirectedObservation, GaugeWarmState,
};
use crate::lsa::LsaDb;
use crate::metrics::{serve_http, Counters, TelemetrySnapshot};
use crate::mtu::{run_mtu_probe_for_adj, MtuState};
use crate::netlink_stats::NetnsLinkStats;
use crate::stats::{IfaceRateTracker, IncomingEdgeStats};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use veer_common::{
    decode_packet_with_cache, decrement_lsa_ttl_in_place, derive_node_key,
    encode_edge_lsa_fragments, encode_mtu_probe, encode_probe, AdjConfig, EdgeKey, EdgeLsaEntry,
    MtuProbePacket, NodeId, NodeKeyCache, Packet, ProbeConfig, ProbePacket, LSA_FLAG_LINK_DOWN,
    LSA_FLAG_MTU_VERIFIED,
};

fn check_nf_hooks_guardrail(allow_nonzero: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/net/netfilter/nf_hooks_lwtunnel") {
            let trimmed = raw.trim();
            if trimmed != "0" && !allow_nonzero {
                return Err(format!(
                    "guardrail tripped: net.netfilter.nf_hooks_lwtunnel={trimmed} (expected 0)"
                ));
            }
        }
    }
    let _ = allow_nonzero;
    Ok(())
}

/// Opens ONE bound UDP socket per adjacency (with SO_BINDTODEVICE + GTSM TTL=255)
/// AND one rtnetlink socket inside `netns` via a dedicated thread calling `setns`.
/// Fixes Mythos Stage 1 C4 (netlink IFLA_STATS64) and M5 (SO_BINDTODEVICE + local_addr).
#[cfg(target_os = "linux")]
fn open_netns_resources(
    netns: &str,
    adjs: &[AdjConfig],
    probe_port: u16,
    so_timestamping: bool,
    probe_dscp: u8,
) -> Result<(BTreeMap<NodeId, std::net::UdpSocket>, NetnsLinkStats), String> {
    let adjs_owned = adjs.to_vec();
    veer_common::run_in_netns(
        netns,
        move || -> Result<(BTreeMap<NodeId, std::net::UdpSocket>, NetnsLinkStats), String> {
            use std::os::unix::io::AsRawFd;
            let nl = NetnsLinkStats::open_in_current_netns()?;
            let mut sockets = BTreeMap::new();
            for adj in &adjs_owned {
                let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                    .map_err(|e| format!("socket({}) failed: {e}", adj.iface))?;
                sock.set_reuse_address(true)
                    .map_err(|e| format!("SO_REUSEADDR({}) failed: {e}", adj.iface))?;
                sock.set_nonblocking(true)
                    .map_err(|e| format!("set_nonblocking({}) failed: {e}", adj.iface))?;

                // Bind strictly to the adjacency interface (Mythos M5).
                let if_bytes = adj.iface.as_bytes();
                let rc = unsafe {
                    libc::setsockopt(
                        sock.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_BINDTODEVICE,
                        if_bytes.as_ptr() as *const libc::c_void,
                        if_bytes.len() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return Err(format!(
                        "SO_BINDTODEVICE({}) failed: {}",
                        adj.iface,
                        std::io::Error::last_os_error()
                    ));
                }

                // DF bit for strict MTU probing
                let pmtu_do: libc::c_int = libc::IP_PMTUDISC_DO;
                let _ = unsafe {
                    libc::setsockopt(
                        sock.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_MTU_DISCOVER,
                        &pmtu_do as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };

                // GTSM: send TTL=255 so probes are strictly single-hop adjacency scoped.
                let ttl_val: libc::c_int = 255;
                let _ = unsafe {
                    libc::setsockopt(
                        sock.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_TTL,
                        &ttl_val as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                veer_common::apply_control_qos(sock.as_raw_fd(), probe_dscp);

                if so_timestamping {
                    let flags: libc::c_uint =
                        libc::SOF_TIMESTAMPING_RX_SOFTWARE | libc::SOF_TIMESTAMPING_SOFTWARE;
                    let _ = unsafe {
                        libc::setsockopt(
                            sock.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_TIMESTAMPING,
                            &flags as *const _ as *const libc::c_void,
                            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                        )
                    };
                }

                let bind_addr = SocketAddrV4::new(adj.local_addr, probe_port);
                sock.bind(&SocketAddr::V4(bind_addr).into())
                    .map_err(|e| format!("bind({bind_addr}) on {} failed: {e}", adj.iface))?;
                sockets.insert(adj.peer_id, sock.into());
            }
            Ok((sockets, nl))
        },
    )
}

#[cfg(not(target_os = "linux"))]
fn open_netns_resources(
    _netns: &str,
    adjs: &[AdjConfig],
    probe_port: u16,
    _so_timestamping: bool,
    _probe_dscp: u8,
) -> Result<(BTreeMap<NodeId, std::net::UdpSocket>, NetnsLinkStats), String> {
    let mut sockets = BTreeMap::new();
    for adj in adjs {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("socket() failed: {e}"))?;
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        let bind_addr = SocketAddrV4::new(adj.local_addr, probe_port);
        sock.bind(&SocketAddr::V4(bind_addr).into())
            .map_err(|e| e.to_string())?;
        sockets.insert(adj.peer_id, sock.into());
    }
    Ok((sockets, NetnsLinkStats::open_in_current_netns()?))
}

/// Properly aligned control message buffer for SO_TIMESTAMPING (eliminates UB from Mythos M6).
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct AlignedCmsg([u8; 256]);

#[cfg(target_os = "linux")]
async fn recv_with_timestamp(
    sock: &UdpSocket,
    buf: &mut [u8],
    use_so_ts: bool,
) -> std::io::Result<(usize, SocketAddr, i64)> {
    if !use_so_ts {
        let (n, src) = sock.recv_from(buf).await?;
        return Ok((n, src, mono_raw_ns()));
    }
    loop {
        sock.readable().await?;
        match sock.try_io(tokio::io::Interest::READABLE, || {
            use std::os::unix::io::AsRawFd;
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut addr_storage: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut cmsg_buf = AlignedCmsg([0u8; 256]);
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            hdr.msg_name = &mut addr_storage as *mut _ as *mut libc::c_void;
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
            hdr.msg_controllen = cmsg_buf.0.len() as _;

            let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut hdr, 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if (hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "truncated recvmsg",
                ));
            }
            if hdr.msg_namelen < std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
                || addr_storage.sin_family as i32 != libc::AF_INET
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unexpected sockaddr family",
                ));
            }
            let fallback_rx = mono_raw_ns();
            let mut rx_ns = fallback_rx;
            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
            while !cmsg.is_null() {
                unsafe {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPING
                    {
                        let min_len = libc::CMSG_LEN(
                            (3 * std::mem::size_of::<libc::timespec>()) as libc::c_uint,
                        ) as usize;
                        if (*cmsg).cmsg_len as usize >= min_len {
                            let ts_ptr = libc::CMSG_DATA(cmsg) as *const libc::timespec;
                            let sw: libc::timespec = std::ptr::read_unaligned(ts_ptr);
                            if sw.tv_sec != 0 || sw.tv_nsec != 0 {
                                let sw_rt = (sw.tv_sec as i64)
                                    .saturating_mul(1_000_000_000)
                                    .saturating_add(sw.tv_nsec as i64);
                                rx_ns = crate::clock::realtime_to_mono_raw_ns(sw_rt);
                            }
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
                }
            }
            let ip = std::net::Ipv4Addr::from(u32::from_be(addr_storage.sin_addr.s_addr));
            let port = u16::from_be(addr_storage.sin_port);
            Ok((
                n as usize,
                SocketAddr::V4(SocketAddrV4::new(ip, port)),
                rx_ns,
            ))
        }) {
            Ok(v) => return Ok(v),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn recv_with_timestamp(
    sock: &UdpSocket,
    buf: &mut [u8],
    _use_so_ts: bool,
) -> std::io::Result<(usize, SocketAddr, i64)> {
    let (n, src) = sock.recv_from(buf).await?;
    Ok((n, src, mono_raw_ns()))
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

pub fn run_probe_daemon(cfg_path: PathBuf, override_so_ts: bool) -> Result<(), String> {
    let mut cfg = ProbeConfig::from_file(&cfg_path)?;
    if override_so_ts {
        cfg.so_timestamping = true;
    }
    check_nf_hooks_guardrail(cfg.allow_nonzero_nf_hooks)?;

    let psk = cfg.psk_bytes()?;
    let mut boot_epoch = generate_boot_epoch()?;
    let (std_sockets, mut nl_stats) = open_netns_resources(
        &cfg.netns,
        &cfg.adjacencies,
        cfg.probe_port,
        cfg.so_timestamping,
        cfg.probe_dscp,
    )?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("failed to build tokio current_thread runtime: {e}"))?;

    rt.block_on(async move {
        let mut adj_sockets: BTreeMap<NodeId, Arc<UdpSocket>> = BTreeMap::new();
        for (peer_id, std_s) in std_sockets {
            let s = UdpSocket::from_std(std_s)
                .map_err(|e| format!("UdpSocket::from_std({peer_id}) failed: {e}"))?;
            adj_sockets.insert(peer_id, Arc::new(s));
        }
        let http_listener = TcpListener::bind(&cfg.metrics_bind)
            .await
            .map_err(|e| format!("failed to bind metrics {}: {e}", cfg.metrics_bind))?;

        let mut node_names = BTreeMap::new();
        node_names.insert(cfg.node_id, cfg.node_name.clone());
        let mut adj_map = BTreeMap::new();
        let mut mtu_states = BTreeMap::new();
        let mut counters = Counters::default();
        for adj in &cfg.adjacencies {
            node_names.insert(adj.peer_id, adj.peer_name.clone());
            adj_map.insert(adj.peer_id, adj.clone());
            mtu_states.insert(adj.peer_id, MtuState::new(adj.configured_mtu));
            counters
                .adj_configured_mtu
                .insert((adj.peer_id, adj.iface.clone()), adj.configured_mtu);
            counters
                .adj_effective_mtu
                .insert((adj.peer_id, adj.iface.clone()), 1280);
            counters
                .adj_mtu_verified
                .insert((adj.peer_id, adj.iface.clone()), false);
        }

        let shared_state = Arc::new(RwLock::new(TelemetrySnapshot {
            node_id: cfg.node_id.get(),
            node_name: cfg.node_name.clone(),
            boot_epoch,
            node_names: node_names.clone(),
            solution: None,
            counters: counters.clone(),
            transports: Vec::new(),
        }));
        let http_state = Arc::clone(&shared_state);
        tokio::spawn(async move {
            let _ = serve_http(http_listener, http_state).await;
        });

        // Multiplex all per-adjacency sockets onto one bounded mpsc channel.
        let (rx_tx, mut rx_ch) =
            tokio::sync::mpsc::channel::<(NodeId, Vec<u8>, i64)>(256);
        for adj in &cfg.adjacencies {
            let sock = Arc::clone(&adj_sockets[&adj.peer_id]);
            let tx = rx_tx.clone();
            let peer_id = adj.peer_id;
            let expected_ip = adj.remote_addr;
            let use_so_ts = cfg.so_timestamping;
            let rx_buf_len = (adj.configured_mtu as usize).saturating_add(64).max(1500);
            tokio::spawn(async move {
                let mut buf = vec![0u8; rx_buf_len];
                loop {
                    let Ok((n, src_addr, rx_ns)) = recv_with_timestamp(&sock, &mut buf, use_so_ts).await else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    // Strict source IP check matching configured adjacency (Mythos M5).
                    if src_addr.ip() != expected_ip {
                        continue;
                    }
                    let _ = tx.try_send((peer_id, buf[..n].to_vec(), rx_ns));
                }
            });
        }
        drop(rx_tx);

        eprintln!(
            "te-probe v2 started: node={}({}) netns={} port={} metrics={} epoch={} so_ts={}",
            cfg.node_name, cfg.node_id, cfg.netns, cfg.probe_port, cfg.metrics_bind, boot_epoch, cfg.so_timestamping
        );

        let mut incoming: BTreeMap<NodeId, IncomingEdgeStats> = BTreeMap::new();
        let mut tx_seq: BTreeMap<NodeId, u64> = BTreeMap::new();
        let mut rate_trackers: BTreeMap<String, IfaceRateTracker> = BTreeMap::new();
        let mut prev_remote_raw: BTreeMap<EdgeKey, i64> = BTreeMap::new();
        if let Some(w) = veer_common::scale::max_nodes_over_lsa_cap_warning(cfg.max_nodes) {
            eprintln!("WARN {w}");
        }
        let caps = veer_common::scale::FloodCapacities::derive(cfg.max_nodes);
        let mut lsa_db = LsaDb::with_limits(cfg.lsa_ttl_s, caps.lsa_origins, cfg.flood_evict_after_s);
        let mut key_cache = NodeKeyCache::new();
        let mut lsa_seq: u64 = 0;
        let mut mtu_seq: u32 = 0;
        let mut startup_ticks: u64 = 0;
        let mut last_lsa_sec: u64 = 0;
        let mut gauge_warm = GaugeWarmState::default();

        let mut probe_tick = tokio::time::interval(Duration::from_millis(cfg.probe_interval_ms));
        probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sec_tick = tokio::time::interval(Duration::from_secs(1));
        sec_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut mtu_tick = tokio::time::interval(Duration::from_secs(cfg.mtu_interval_s.max(10)));
        mtu_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let shutdown = wait_shutdown_signal();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    eprintln!("te-probe v2 shutting down cleanly");
                    break;
                }
                Some((from_peer, data, rx_ns)) = rx_ch.recv() => {
                    let pkt = match decode_packet_with_cache(&data, &psk, &mut key_cache) {
                        Ok(p) => p,
                        Err(_) => {
                            counters.auth_failures += 1;
                            continue;
                        }
                    };
                    match pkt {
                        Packet::Probe(p) => {
                            // Strictly enforce adjacency binding (Mythos M5).
                            if p.src != from_peer || p.dst != cfg.node_id {
                                counters.auth_failures += 1;
                                continue;
                            }
                            let st = incoming
                                .entry(p.src)
                                .or_insert_with(|| IncomingEdgeStats::new(cfg.ewma_alpha, cfg.probe_interval_ms));
                            let prev_resets = st.epoch_resets;
                            let prev_stale = st.stale_epoch_drops;
                            if !st.record_probe(
                                p.boot_epoch,
                                p.seq,
                                p.tx_mono_raw_ns,
                                rx_ns,
                                boot_epoch,
                                p.echo_peer_epoch,
                                p.echo_seq,
                                p.echo_dwell_ns,
                            ) {
                                if st.stale_epoch_drops > prev_stale {
                                    counters.stale_epoch_drops += 1;
                                } else {
                                    counters.replay_drops += 1;
                                }
                            }
                            if st.epoch_resets > prev_resets {
                                *counters.peer_epoch_resets.entry(p.src).or_insert(0) += 1;
                            }
                        }
                        Packet::MtuProbe(mp) => {
                            if mp.src != from_peer || mp.dst != cfg.node_id {
                                continue;
                            }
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
                                    is_ack: true,
                                    src: cfg.node_id,
                                    dst: mp.src,
                                    boot_epoch,
                                    seq: mp.seq,
                                    probe_size: mp.probe_size,
                                    echo_epoch: mp.boot_epoch,
                                };
                                if let Ok(wire) = encode_mtu_probe(&ack, &psk) {
                                    let _ = adj_sockets[&mp.src]
                                        .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                        .await;
                                }
                            }
                        }
                        Packet::EdgeLsa(lsa) => {
                            if lsa.origin == cfg.node_id {
                                continue;
                            }
                            if lsa_db.accept(lsa.clone(), rx_ns) {
                                // Relay raw bytes with TTL decremented in-place (origin MAC untouched!),
                                // skipping the neighbor we received it from (fixes Mythos M5/Minor).
                                let mut fwd_buf = data;
                                if decrement_lsa_ttl_in_place(&mut fwd_buf).is_some() {
                                    for adj in &cfg.adjacencies {
                                        if adj.peer_id != from_peer && adj.peer_id != lsa.origin {
                                            let _ = adj_sockets[&adj.peer_id]
                                                .send_to(&fwd_buf, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                                .await;
                                        }
                                    }
                                }
                            }
                        }
                        Packet::FlexAlgo(_)
                        | Packet::EdgeAttr(_)
                        | Packet::EdgeTransport(_)
                        | Packet::EndpointObserve(_)
                        | Packet::PunchCoord(_) => {
                            // Standalone te-probe ignores Flex-Algo/EdgeAttr/EdgeTransport/WG-NAT adverts (handled by te-agent).
                        }
                    }
                }
                _ = probe_tick.tick() => {
                    for adj in &cfg.adjacencies {
                        let next_seq = tx_seq.get(&adj.peer_id).copied().unwrap_or(0) + 1;
                        let now_tx = mono_raw_ns();
                        let (echo_epoch, echo_seq, echo_dwell) = incoming
                            .get(&adj.peer_id)
                            .filter(|s| s.last_seq > 0 && s.peer_epoch > 0)
                            .map(|s| {
                                let dwell = now_tx.saturating_sub(s.last_packet_rx_raw_ns).max(0) as u64;
                                (s.peer_epoch, s.last_seq, dwell)
                            })
                            .unwrap_or((0, 0, 0));
                        let pkt = ProbePacket {
                            flags: 0,
                            src: cfg.node_id,
                            dst: adj.peer_id,
                            active_tx_id: 0,
                            probe_tx_id: 0,
                            boot_epoch,
                            seq: next_seq,
                            tx_mono_raw_ns: now_tx,
                            echo_peer_epoch: echo_epoch,
                            echo_seq,
                            echo_dwell_ns: echo_dwell,
                        };
                        if let Ok(wire) = encode_probe(&pkt, &psk) {
                            // Only advance seq & record TX history if send_to succeeded (Mythos M2!).
                            if adj_sockets[&adj.peer_id]
                                .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                .await
                                .is_ok()
                            {
                                tx_seq.insert(adj.peer_id, next_seq);
                                incoming
                                    .entry(adj.peer_id)
                                    .or_insert_with(|| IncomingEdgeStats::new(cfg.ewma_alpha, cfg.probe_interval_ms))
                                    .record_tx(next_seq, now_tx);
                            }
                        }
                    }
                }
                _ = mtu_tick.tick() => {
                    for adj in &cfg.adjacencies {
                        let st = mtu_states.get_mut(&adj.peer_id).unwrap();
                        run_mtu_probe_for_adj(&adj_sockets[&adj.peer_id], cfg.node_id, boot_epoch, &psk, adj, st, &mut mtu_seq).await;
                        counters.adj_effective_mtu.insert((adj.peer_id, adj.iface.clone()), st.effective_mtu);
                        counters.adj_mtu_verified.insert((adj.peer_id, adj.iface.clone()), st.verified);
                    }
                }
                _ = sec_tick.tick() => {
                    startup_ticks += 1;
                    let now_ns = mono_raw_ns();
                    lsa_db.expire(now_ns);
                    if startup_ticks.is_multiple_of(10) {
                        let _ = lsa_db.evict_silent(now_ns);
                    }

                    // Periodically re-verify nf_hooks_lwtunnel guardrail
                    if startup_ticks.is_multiple_of(60) {
                        if let Err(e) = check_nf_hooks_guardrail(cfg.allow_nonzero_nf_hooks) {
                            eprintln!("ERROR: {e}");
                        }
                    }

                    // Fast startup DF MTU retries until verified (fixes slow initial convergence!)
                    if startup_ticks <= 12 && startup_ticks.is_multiple_of(2) {
                        for adj in &cfg.adjacencies {
                            let st = mtu_states.get_mut(&adj.peer_id).unwrap();
                            if !st.verified {
                                run_mtu_probe_for_adj(&adj_sockets[&adj.peer_id], cfg.node_id, boot_epoch, &psk, adj, st, &mut mtu_seq).await;
                                counters.adj_effective_mtu.insert((adj.peer_id, adj.iface.clone()), st.effective_mtu);
                                counters.adj_mtu_verified.insert((adj.peer_id, adj.iface.clone()), st.verified);
                            }
                        }
                    }

                    // Read true per-interface RX bytes from netns-bound rtnetlink socket (fixes Mythos C4!).
                    let link_bytes = nl_stats.dump_bytes().unwrap_or_default();
                    let mut iface_rx_mbps: BTreeMap<String, f64> = BTreeMap::new();
                    for adj in &cfg.adjacencies {
                        if let Some(rx_b) = link_bytes.get(&adj.iface).map(|c| c.rx_bytes) {
                            let r = rate_trackers
                                .entry(adj.iface.clone())
                                .or_default()
                                .update(rx_b, now_ns);
                            iface_rx_mbps.insert(adj.iface.clone(), r);
                        }
                    }

                    let mut local_entries = Vec::new();
                    let mut observations: BTreeMap<EdgeKey, DirectedObservation> = BTreeMap::new();
                    let mut indep_rtts: BTreeMap<EdgeKey, i64> = BTreeMap::new();
                    let mut tick_deltas: BTreeMap<EdgeKey, i64> = BTreeMap::new();
                    let ttl_ns = (cfg.lsa_ttl_s as i64).saturating_mul(1_000_000_000);
                    let mut any_newly_down = false;

                    for adj in &cfg.adjacencies {
                        let Some(st) = incoming.get_mut(&adj.peer_id) else { continue };
                        let was_down = st.link_down;
                        st.tick_1s(now_ns);
                        if !was_down && st.link_down {
                            any_newly_down = true;
                        }
                        let Some(sn) = st.snapshot(now_ns) else { continue };
                        if now_ns.saturating_sub(sn.last_rx_ns) > ttl_ns {
                            continue;
                        }
                        if let Some(td) = st.last_tick_delta_ns {
                            tick_deltas.insert(EdgeKey::new(adj.peer_id, cfg.node_id), td);
                        }
                        if let Some(irtt) = sn.indep_rtt_ns {
                            indep_rtts.insert(EdgeKey::new(adj.peer_id, cfg.node_id), irtt);
                        }
                        let rx_used = iface_rx_mbps.get(&adj.iface).copied().unwrap_or(0.0);
                        let residual = (adj.capacity_mbps - rx_used).max(0.0);
                        let mtu_st = &mtu_states[&adj.peer_id];
                        let mut flags = 0u16;
                        if sn.link_down { flags |= LSA_FLAG_LINK_DOWN; }
                        if mtu_st.verified { flags |= LSA_FLAG_MTU_VERIFIED; }

                        observations.insert(
                            EdgeKey::new(adj.peer_id, cfg.node_id),
                            DirectedObservation {
                                raw_offset_ns: sn.raw_offset_ns,
                                baseline_offset_ns: sn.baseline_offset_ns,
                                p95_offset_ns: sn.p95_offset_ns,
                                jitter_ms: sn.jitter_ms,
                                loss_short: sn.loss_short,
                                loss_long: sn.loss_long,
                                capacity_mbps: adj.capacity_mbps,
                                residual_mbps: residual,
                                effective_mtu: mtu_st.effective_mtu,
                                mtu_verified: mtu_st.verified,
                                link_down: sn.link_down,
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
                            loss_short_ppm: (sn.loss_short * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32,
                            capacity_mbps_x10: (adj.capacity_mbps * 10.0).round().clamp(0.0, u16::MAX as f64) as u16,
                            residual_mbps_x10: (residual * 10.0).round().clamp(0.0, u16::MAX as f64) as u16,
                            effective_mtu: mtu_st.effective_mtu,
                            attr_gen16: 0,
                            indep_rtt_us: sn
                                .indep_rtt_ns
                                .map(|ns| (ns / 1000).clamp(0, u32::MAX as i64) as u32)
                                .unwrap_or(0),
                        });
                    }

                    // Merge remote LSA observations & collect outgoing tick deltas for clock-step detection (Mythos M1/M4).
                    for (origin, e) in lsa_db.all_entries() {
                        let key = EdgeKey::new(e.peer_id, origin);
                        if key.dst == cfg.node_id {
                            continue;
                        }
                        // Reject stale observations whose peer_epoch lags the origin's known epoch
                        if let Some(known_ep) = lsa_db.current_epoch(e.peer_id) {
                            if e.peer_epoch < known_ep {
                                continue;
                            }
                        }
                        if key.src == cfg.node_id {
                            if let Some(&prev) = prev_remote_raw.get(&key) {
                                tick_deltas.insert(key, e.raw_offset_ns.saturating_sub(prev));
                            }
                            prev_remote_raw.insert(key, e.raw_offset_ns);
                        }
                        if e.indep_rtt_us > 0 {
                            indep_rtts
                                .entry(key)
                                .or_insert((e.indep_rtt_us as i64).saturating_mul(1000));
                        }
                        observations.entry(key).or_insert(DirectedObservation {
                            raw_offset_ns: e.raw_offset_ns,
                            baseline_offset_ns: e.baseline_offset_ns,
                            p95_offset_ns: e.p95_offset_ns,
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

                    // Detect local clock-step (+delta in / -delta out) and bump boot_epoch so peers reset cleanly (Mythos M1).
                    if detect_clock_step_on_node(cfg.node_id, &tick_deltas) {
                        if let Ok(new_ep) = generate_boot_epoch() {
                            boot_epoch = new_ep.max(boot_epoch + 1);
                            for st in incoming.values_mut() {
                                st.reset_filters();
                            }
                            gauge_warm.reset_node_history(cfg.node_id);
                            *counters.clock_event_resets.entry(cfg.node_id).or_insert(0) += 1;
                            eprintln!("WARN: local clock step detected; bumped boot_epoch={boot_epoch}");
                        }
                    }

                    // Honor configured lsa_interval_s (and flood immediately on link_down transition).
                    if !local_entries.is_empty() && (any_newly_down || startup_ticks - last_lsa_sec >= cfg.lsa_interval_s) {
                        last_lsa_sec = startup_ticks;
                        lsa_seq += 1;
                        let my_key = derive_node_key(&psk, cfg.node_id);
                        if let Ok(frags) = encode_edge_lsa_fragments(cfg.node_id, 4, boot_epoch, lsa_seq, &local_entries, &my_key) {
                            for wire in frags {
                                for adj in &cfg.adjacencies {
                                    let _ = adj_sockets[&adj.peer_id]
                                        .send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port))
                                        .await;
                                }
                            }
                        }
                    }

                    let solution = solve_gauge_warm(&observations, &indep_rtts, &mut gauge_warm);
                    if let Some(ref sol) = solution {
                        if sol.negative_cycle_detected {
                            counters.cycle_inconsistencies += 1;
                        }
                        if sol.negative_cycle_raw_detected {
                            counters.cycle_inconsistencies_raw += 1;
                        }
                    }

                    let mut snap = shared_state.write().unwrap();
                    snap.boot_epoch = boot_epoch;
                    snap.solution = solution.map(Arc::new);
                    snap.counters = counters.clone();
                }
            }
        }
        Ok(())
    })
}
