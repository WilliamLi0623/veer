mod clock;
mod gauge;
mod lsa;
mod metrics;
mod mtu;
mod stats;

use clock::mono_raw_ns;
use gauge::{detect_clock_step_nodes, solve_gauge, DirectedObservation};
use lsa::LsaDb;
use metrics::{serve_http, Counters, TelemetrySnapshot};
use mtu::{run_mtu_round, MtuState};
use socket2::{Domain, Protocol, Socket, Type};
use stats::{IfaceRateTracker, IncomingEdgeStats};
use std::collections::BTreeMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use te_common::{
    decode_packet, encode_edge_lsa, encode_mtu_probe, encode_probe, encode_train, EdgeKey,
    EdgeLsaEntry, EdgeLsaPacket, MtuProbePacket, NodeId, Packet, ProbeConfig, ProbePacket,
    TrainPacket,
};
use tokio::net::{TcpListener, UdpSocket};

fn random_nonzero_epoch() -> u16 {
    let mut b = [0u8; 2];
    let _ = getrandom::getrandom(&mut b);
    let v = u16::from_be_bytes(b);
    if v == 0 { 1 } else { v }
}

/// Checks /proc/sys/net/netfilter/nf_hooks_lwtunnel on Linux (must stay 0 per ADR-001).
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

/// Opens a non-blocking UDP socket bound inside `netns` via a dedicated thread calling `setns`.
/// The calling thread stays in root netns so `/metrics` binds cleanly on Tailscale.
#[cfg(target_os = "linux")]
fn open_netns_udp_and_iface_stats(
    netns: &str,
    bind_addr: SocketAddrV4,
    so_timestamping: bool,
    ifaces: Vec<String>,
) -> Result<(std::net::UdpSocket, BTreeMap<String, std::fs::File>), String> {
    let netns = netns.to_string();
    let handle = std::thread::spawn(move || -> Result<(std::net::UdpSocket, BTreeMap<String, std::fs::File>), String> {
        let ns_path = format!("/run/netns/{netns}");
        let ns_file = std::fs::File::open(&ns_path)
            .map_err(|e| format!("failed to open {ns_path}: {e}"))?;
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) };
        if rc != 0 {
            return Err(format!(
                "setns({ns_path}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("socket() failed: {e}"))?;
        sock.set_reuse_address(true)
            .map_err(|e| format!("SO_REUSEADDR failed: {e}"))?;
        sock.set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking failed: {e}"))?;

        // Enable DF (IP_PMTUDISC_DO) so MTU probes fail cleanly with EMSGSIZE instead of fragmenting.
        let pmtu_do: libc::c_int = libc::IP_PMTUDISC_DO;
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                &pmtu_do as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            eprintln!(
                "WARN: setsockopt IP_MTU_DISCOVER=DO failed: {}",
                std::io::Error::last_os_error()
            );
        }

        if so_timestamping {
            // SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE
            let flags: libc::c_uint = (1 << 3) | (1 << 4);
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_TIMESTAMPING,
                    &flags as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                eprintln!(
                    "WARN: setsockopt SO_TIMESTAMPING failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }

        sock.bind(&SocketAddr::V4(bind_addr).into())
            .map_err(|e| format!("bind({bind_addr}) inside netns {netns} failed: {e}"))?;

        // Best-effort keep open handles to interface rx/tx_bytes counters inside netns.
        let mut files = BTreeMap::new();
        for iface in ifaces {
            let rxp = format!("/sys/class/net/{iface}/statistics/rx_bytes");
            let txp = format!("/sys/class/net/{iface}/statistics/tx_bytes");
            if let Ok(f) = std::fs::File::open(&rxp) {
                files.insert(format!("{iface}:rx"), f);
            }
            if let Ok(f) = std::fs::File::open(&txp) {
                files.insert(format!("{iface}:tx"), f);
            }
        }

        Ok((sock.into(), files))
    });

    handle
        .join()
        .map_err(|_| "netns helper thread panicked".to_string())?
}

#[cfg(not(target_os = "linux"))]
fn open_netns_udp_and_iface_stats(
    _netns: &str,
    bind_addr: SocketAddrV4,
    _so_timestamping: bool,
    _ifaces: Vec<String>,
) -> Result<(std::net::UdpSocket, BTreeMap<String, std::fs::File>), String> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("socket() failed: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;
    sock.bind(&SocketAddr::V4(bind_addr).into())
        .map_err(|e| format!("bind({bind_addr}) failed: {e}"))?;
    Ok((sock.into(), BTreeMap::new()))
}

#[cfg(target_os = "linux")]
fn read_sysfs_u64(file: &mut std::fs::File) -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut buf = [0u8; 64];
    file.seek(SeekFrom::Start(0)).ok()?;
    let n = file.read(&mut buf).ok()?;
    std::str::from_utf8(&buf[..n]).ok()?.trim().parse().ok()
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
fn read_sysfs_u64(_file: &mut std::fs::File) -> Option<u64> {
    None
}

/// Receives a UDP packet on Linux with optional SO_TIMESTAMPING extraction via recvmsg.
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
            let mut cmsg_buf = [0u8; 256];
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            hdr.msg_name = &mut addr_storage as *mut _ as *mut libc::c_void;
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            hdr.msg_controllen = cmsg_buf.len() as _;

            let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut hdr, 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let fallback_rx = mono_raw_ns();
            let mut rx_ns = fallback_rx;
            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
            while !cmsg.is_null() {
                unsafe {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPING
                    {
                        let ts_ptr = libc::CMSG_DATA(cmsg) as *const libc::timespec;
                        // Index 0 = software timestamp (realtime domain)
                        let sw = *ts_ptr;
                        if sw.tv_sec != 0 || sw.tv_nsec != 0 {
                            let sw_rt = (sw.tv_sec as i64)
                                .saturating_mul(1_000_000_000)
                                .saturating_add(sw.tv_nsec as i64);
                            rx_ns = clock::realtime_to_mono_raw_ns(sw_rt);
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
                }
            }
            let ip = std::net::Ipv4Addr::from(u32::from_be(addr_storage.sin_addr.s_addr));
            let port = u16::from_be(addr_storage.sin_port);
            Ok((n as usize, SocketAddr::V4(SocketAddrV4::new(ip, port)), rx_ns))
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

fn parse_args() -> Result<(PathBuf, bool), String> {
    let mut cfg_path: Option<PathBuf> = None;
    let mut override_so_ts = false;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                let p = it.next().ok_or_else(|| "missing value for --config".to_string())?;
                cfg_path = Some(PathBuf::from(p));
            }
            "--so-timestamping" => override_so_ts = true,
            "-h" | "--help" => {
                println!("te-probe --config <path/to/probe.toml> [--so-timestamping]");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok((
        cfg_path.unwrap_or_else(|| PathBuf::from("/etc/srv6-lab/probe.toml")),
        override_so_ts,
    ))
}

fn main() -> Result<(), String> {
    let (cfg_path, override_so_ts) = parse_args()?;
    let mut cfg = ProbeConfig::from_file(&cfg_path)?;
    if override_so_ts {
        cfg.so_timestamping = true;
    }
    check_nf_hooks_guardrail(cfg.allow_nonzero_nf_hooks)?;

    let psk = cfg.psk_bytes()?;
    let boot_epoch = random_nonzero_epoch();
    let ifaces: Vec<String> = cfg.adjacencies.iter().map(|a| a.iface.clone()).collect();
    let probe_bind = SocketAddrV4::new(cfg.probe_bind, cfg.probe_port);

    let (std_udp, mut sysfs_files) =
        open_netns_udp_and_iface_stats(&cfg.netns, probe_bind, cfg.so_timestamping, ifaces)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("failed to build tokio current_thread runtime: {e}"))?;

    rt.block_on(async move {
        let udp = UdpSocket::from_std(std_udp)
            .map_err(|e| format!("UdpSocket::from_std failed: {e}"))?;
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
                .insert((adj.peer_id, adj.iface.clone()), adj.configured_mtu.min(1500));
        }

        let shared_state = Arc::new(RwLock::new(TelemetrySnapshot {
            node_id: cfg.node_id.get(),
            node_name: cfg.node_name.clone(),
            boot_epoch,
            node_names: node_names.clone(),
            solution: None,
            counters: counters.clone(),
        }));

        let http_state = Arc::clone(&shared_state);
        tokio::spawn(async move {
            let _ = serve_http(http_listener, http_state).await;
        });

        eprintln!(
            "te-probe started: node={}({}) netns={} probe={} metrics={} epoch={} so_ts={}",
            cfg.node_name,
            cfg.node_id,
            cfg.netns,
            probe_bind,
            cfg.metrics_bind,
            boot_epoch,
            cfg.so_timestamping
        );

        let mut incoming: BTreeMap<NodeId, IncomingEdgeStats> = BTreeMap::new();
        let mut tx_seq: BTreeMap<NodeId, u64> = BTreeMap::new();
        let mut rate_trackers: BTreeMap<String, IfaceRateTracker> = BTreeMap::new();
        let mut lsa_db = LsaDb::new(cfg.lsa_ttl_s);
        let mut lsa_seq: u64 = 0;
        let mut mtu_seq: u32 = 0;
        let mut train_id: u32 = 0;

        let mut probe_tick = tokio::time::interval(Duration::from_millis(cfg.probe_interval_ms));
        probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sec_tick = tokio::time::interval(Duration::from_secs(1));
        sec_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut mtu_tick = tokio::time::interval(Duration::from_secs(cfg.mtu_interval_s.max(10)));
        mtu_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut train_tick = tokio::time::interval(Duration::from_secs(cfg.train_interval_s.max(15)));
        train_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut recv_buf = vec![0u8; 9200];

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    eprintln!("te-probe shutting down on ctrl-c");
                    break;
                }
                res = recv_with_timestamp(&udp, &mut recv_buf, cfg.so_timestamping) => {
                    let Ok((n, _src_addr, rx_ns)) = res else { continue };
                    let pkt = match decode_packet(&recv_buf[..n], &psk) {
                        Ok(p) => p,
                        Err(_) => {
                            counters.auth_failures += 1;
                            continue;
                        }
                    };
                    match pkt {
                        Packet::Probe(p) => {
                            if p.dst != cfg.node_id { continue; }
                            let st = incoming
                                .entry(p.src)
                                .or_insert_with(|| IncomingEdgeStats::new(cfg.ewma_alpha));
                            let prev_resets = st.epoch_resets;
                            if !st.record_probe(p.boot_epoch, p.seq, p.tx_mono_raw_ns, rx_ns) {
                                counters.replay_drops += 1;
                            }
                            if st.epoch_resets > prev_resets {
                                *counters.peer_epoch_resets.entry(p.src).or_insert(0) += 1;
                            }
                        }
                        Packet::Train(t) => {
                            if t.dst != cfg.node_id { continue; }
                            let st = incoming
                                .entry(t.src)
                                .or_insert_with(|| IncomingEdgeStats::new(cfg.ewma_alpha));
                            st.record_train_pkt(t.train_id, usize::from(t.total_len), rx_ns);
                        }
                        Packet::MtuProbe(mp) => {
                            if mp.dst != cfg.node_id { continue; }
                            if mp.is_ack {
                                if let Some(st) = mtu_states.get_mut(&mp.src) {
                                    st.on_ack(mp.seq, mp.probe_size);
                                    if let Some(adj) = adj_map.get(&mp.src) {
                                        counters
                                            .adj_effective_mtu
                                            .insert((adj.peer_id, adj.iface.clone()), st.effective_mtu);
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
                                };
                                if let Ok(wire) = encode_mtu_probe(&ack, &psk) {
                                    let _ = udp.send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
                                }
                            }
                        }
                        Packet::EdgeLsa(mut lsa) => {
                            if lsa.origin == cfg.node_id { continue; }
                            if lsa_db.accept(lsa.clone(), rx_ns) && lsa.ttl > 1 {
                                lsa.ttl -= 1;
                                if let Ok(wire) = encode_edge_lsa(&lsa, &psk) {
                                    for adj in &cfg.adjacencies {
                                        if adj.peer_id != lsa.origin {
                                            let _ = udp.send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ = probe_tick.tick() => {
                    for adj in &cfg.adjacencies {
                        let seq_entry = tx_seq.entry(adj.peer_id).or_insert(0);
                        *seq_entry += 1;
                        let (echo_seq, echo_off, echo_cnt, echo_epoch) = incoming
                            .get(&adj.peer_id)
                            .and_then(|s| s.snapshot())
                            .map(|sn| (sn.last_seq, sn.last_raw_ns, sn.rx_count as u32, sn.peer_epoch))
                            .unwrap_or((0, 0, 0, 0));
                        let pkt = ProbePacket {
                            flags: 0,
                            src: cfg.node_id,
                            dst: adj.peer_id,
                            boot_epoch,
                            seq: *seq_entry,
                            tx_mono_raw_ns: mono_raw_ns(),
                            echo_seq,
                            echo_raw_offset_ns: echo_off,
                            echo_rx_count: echo_cnt,
                            echo_peer_epoch: echo_epoch,
                            reserved: 0,
                        };
                        if let Ok(wire) = encode_probe(&pkt, &psk) {
                            let _ = udp.send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
                        }
                    }
                }
                _ = mtu_tick.tick() => {
                    run_mtu_round(&udp, cfg.node_id, boot_epoch, &psk, &cfg.adjacencies, &mut mtu_states, &mut mtu_seq).await;
                    for adj in &cfg.adjacencies {
                        if let Some(st) = mtu_states.get(&adj.peer_id) {
                            counters
                                .adj_effective_mtu
                                .insert((adj.peer_id, adj.iface.clone()), st.effective_mtu);
                        }
                    }
                }
                _ = train_tick.tick() => {
                    train_id = train_id.wrapping_add(1).max(1);
                    for adj in &cfg.adjacencies {
                        let target = SocketAddrV4::new(adj.remote_addr, adj.remote_port);
                        let pkt_len = (adj.configured_mtu.saturating_sub(28) as usize).min(1200);
                        for idx in 0..20u8 {
                            let tp = TrainPacket {
                                src: cfg.node_id,
                                dst: adj.peer_id,
                                boot_epoch,
                                train_id,
                                idx,
                                count: 20,
                                tx_mono_raw_ns: mono_raw_ns(),
                                total_len: pkt_len as u16,
                            };
                            if let Ok(wire) = encode_train(&tp, pkt_len, &psk) {
                                let _ = udp.send_to(&wire, target).await;
                            }
                        }
                    }
                }
                _ = sec_tick.tick() => {
                    let now_ns = mono_raw_ns();
                    lsa_db.expire(now_ns);

                    // Update interface byte utilization trackers
                    let mut iface_util_mbps: BTreeMap<String, f64> = BTreeMap::new();
                    for adj in &cfg.adjacencies {
                        let mut total_rate = 0.0;
                        for dir in ["rx", "tx"] {
                            let key = format!("{}:{dir}", adj.iface);
                            if let Some(f) = sysfs_files.get_mut(&key) {
                                if let Some(b) = read_sysfs_u64(f) {
                                    let r = rate_trackers.entry(key).or_default().update(b, now_ns);
                                    if r > total_rate {
                                        total_rate = r;
                                    }
                                }
                            }
                        }
                        iface_util_mbps.insert(adj.iface.clone(), total_rate);
                    }

                    // 1s linear EWMA update on all local incoming edges + build local LSA
                    let mut local_entries = Vec::new();
                    let mut observations: BTreeMap<EdgeKey, DirectedObservation> = BTreeMap::new();
                    let mut tick_deltas: BTreeMap<EdgeKey, i64> = BTreeMap::new();
                    let ttl_ns = (cfg.lsa_ttl_s as i64).saturating_mul(1_000_000_000);

                    for adj in &cfg.adjacencies {
                        let Some(st) = incoming.get_mut(&adj.peer_id) else { continue };
                        st.tick_1s();
                        let Some(sn) = st.snapshot() else { continue };
                        if now_ns.saturating_sub(sn.last_rx_ns) > ttl_ns {
                            continue;
                        }
                        if let Some(td) = st.last_tick_delta_ns {
                            tick_deltas.insert(EdgeKey::new(adj.peer_id, cfg.node_id), td);
                        }
                        let used = iface_util_mbps.get(&adj.iface).copied().unwrap_or(0.0);
                        let residual = (adj.capacity_mbps - used).max(0.0);
                        let eff_mtu = mtu_states
                            .get(&adj.peer_id)
                            .map(|m| m.effective_mtu)
                            .unwrap_or(adj.configured_mtu);
                        if sn.train_est_mbps > 0.0 {
                            counters
                                .adj_train_est_mbps
                                .insert((adj.peer_id, cfg.node_id), sn.train_est_mbps);
                        }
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
                                effective_mtu: eff_mtu,
                            },
                        );
                        local_entries.push(EdgeLsaEntry {
                            peer_id: adj.peer_id,
                            peer_epoch: sn.peer_epoch,
                            raw_offset_ns: sn.raw_offset_ns,
                            baseline_offset_ns: sn.baseline_offset_ns,
                            jitter_us: (sn.jitter_ms * 1000.0).round().clamp(0.0, u32::MAX as f64) as u32,
                            loss_ppm: (sn.loss_long * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32,
                            capacity_mbps_x10: (adj.capacity_mbps * 10.0).round().clamp(0.0, u32::MAX as f64) as u32,
                            residual_mbps_x10: (residual * 10.0).round().clamp(0.0, u32::MAX as f64) as u32,
                            effective_mtu: eff_mtu,
                            flags: 0,
                        });
                    }

                    // Flood local LSA to all neighbors (TTL=4 covers 4-8 node mesh)
                    if !local_entries.is_empty() {
                        lsa_seq += 1;
                        let my_lsa = EdgeLsaPacket {
                            origin: cfg.node_id,
                            boot_epoch,
                            lsa_seq,
                            ttl: 4,
                            entries: local_entries,
                        };
                        if let Ok(wire) = encode_edge_lsa(&my_lsa, &psk) {
                            for adj in &cfg.adjacencies {
                                let _ = udp.send_to(&wire, SocketAddrV4::new(adj.remote_addr, adj.remote_port)).await;
                            }
                        }
                    }

                    // Merge remote LSA observations (never overwrite fresher local incoming observation)
                    for (origin, e) in lsa_db.all_entries() {
                        let key = EdgeKey::new(e.peer_id, origin);
                        if key.dst == cfg.node_id {
                            continue;
                        }
                        observations.entry(key).or_insert(DirectedObservation {
                            raw_offset_ns: e.raw_offset_ns,
                            baseline_offset_ns: e.baseline_offset_ns,
                            p95_offset_ns: e.raw_offset_ns,
                            jitter_ms: e.jitter_us as f64 / 1000.0,
                            loss_short: e.loss_ppm as f64 / 1_000_000.0,
                            loss_long: e.loss_ppm as f64 / 1_000_000.0,
                            capacity_mbps: e.capacity_mbps_x10 as f64 / 10.0,
                            residual_mbps: e.residual_mbps_x10 as f64 / 10.0,
                            effective_mtu: e.effective_mtu,
                        });
                    }

                    // Clock-step signature check (+delta in / -delta out on local node)
                    for stepped_node in detect_clock_step_nodes(&tick_deltas) {
                        if stepped_node == cfg.node_id {
                            for st in incoming.values_mut() {
                                st.reset_filters();
                            }
                            *counters.clock_event_resets.entry(stepped_node).or_insert(0) += 1;
                        }
                    }

                    let solution = solve_gauge(&observations, cfg.node_id);
                    if let Some(ref sol) = solution {
                        if sol.negative_cycle_detected {
                            counters.cycle_inconsistencies += 1;
                        }
                        if sol.negative_cycle_raw_detected {
                            counters.cycle_inconsistencies_raw += 1;
                        }
                    }

                    let mut snap = shared_state.write().unwrap();
                    snap.solution = solution;
                    snap.counters = counters.clone();
                }
            }
        }
        Ok(())
    })
}
