// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::api::{ControlPlaneCounters, ControlTxPath};
#[cfg(target_os = "linux")]
use crate::sbfd::enable_so_timestampns;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use veer_common::{AdjConfig, NodeId, TransportId};
use veer_probe::netlink_stats::NetnsLinkStats;
use tokio::net::UdpSocket;

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn check_nf_hooks_guardrail(allow_nonzero: bool) -> Result<(), String> {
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
pub(crate) fn check_iface_up(sock: &UdpSocket, ifname: &str) -> Option<bool> {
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
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENODEV) {
            return Some(false);
        }
        eprintln!("WARN check_iface_up({ifname}) ioctl failed: {e}");
        return None;
    }
    Some((req.ifr_flags as i32 & libc::IFF_UP) != 0 && (req.ifr_flags as i32 & libc::IFF_RUNNING) != 0)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn check_iface_up(_sock: &UdpSocket, _ifname: &str) -> Option<bool> {
    Some(true)
}

pub(crate) type TransportSocketMap = BTreeMap<(NodeId, TransportId), std::net::UdpSocket>;

#[cfg(target_os = "linux")]
pub(crate) fn open_agent_netns_sockets(
    ns: &veer_common::NetnsHandle,
    adjs: &[AdjConfig],
    probe_port: u16,
    probe_dscp: u8,
) -> Result<(TransportSocketMap, NetnsLinkStats), String> {
    let adjs_owned = adjs.to_vec();
    ns.run(move || -> Result<(TransportSocketMap, NetnsLinkStats), String> {
        use std::os::unix::io::AsRawFd;
        let nl = NetnsLinkStats::open_in_current_netns()?;
        let mut socks = BTreeMap::new();
        for adj in &adjs_owned {
            for tx in adj.resolved_transports() {
                let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                    .map_err(|e| format!("socket({}) failed: {e}", tx.iface))?;
                s.set_reuse_address(true).map_err(|e| e.to_string())?;
                s.set_nonblocking(true).map_err(|e| e.to_string())?;
                let ifb = tx.iface.as_bytes();
                if unsafe {
                    libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, ifb.as_ptr() as *const _, ifb.len() as _)
                } != 0
                {
                    return Err(format!("SO_BINDTODEVICE({}) failed: {}", tx.iface, std::io::Error::last_os_error()));
                }
                let pmtu_do: libc::c_int = libc::IP_PMTUDISC_DO;
                let _ = unsafe {
                    libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, &pmtu_do as *const _ as *const _, std::mem::size_of::<libc::c_int>() as _)
                };
                let ttl_val: libc::c_int = 255;
                let _ = unsafe {
                    libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_IP, libc::IP_TTL, &ttl_val as *const _ as *const _, std::mem::size_of::<libc::c_int>() as _)
                };
                veer_common::apply_control_qos(s.as_raw_fd(), probe_dscp);
                // P1-1: Kernel RX timestamps eliminate userspace scheduling jitter from probe latency/jitter.
                let _ = enable_so_timestampns(s.as_raw_fd());
                s.bind(&SocketAddr::V4(SocketAddrV4::new(tx.local_addr, probe_port)).into())
                    .map_err(|e| format!("bind({}) failed: {e}", tx.iface))?;
                socks.insert((adj.peer_id, tx.id), s.into());
            }
        }
        Ok((socks, nl))
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn open_agent_netns_sockets(
    _ns: &veer_common::NetnsHandle,
    adjs: &[AdjConfig],
    probe_port: u16,
    _probe_dscp: u8,
) -> Result<(TransportSocketMap, NetnsLinkStats), String> {
    let mut socks = BTreeMap::new();
    for adj in adjs {
        for tx in adj.resolved_transports() {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
            s.set_nonblocking(true).map_err(|e| e.to_string())?;
            s.bind(&SocketAddr::V4(SocketAddrV4::new(tx.local_addr, probe_port)).into()).map_err(|e| e.to_string())?;
            socks.insert((adj.peer_id, tx.id), s.into());
        }
    }
    Ok((socks, NetnsLinkStats::open_in_current_netns()?))
}

/// Selects the live control-plane transport(s) for `adj`:
/// - Picks the lowest-ID transport that is admin-UP, locally non-silent, and not reported
///   remote-down by the peer (`EdgeTransportDb`).
/// - If `active_outbound[peer]` is a different live transport, ALSO sends on `active_outbound`
///   so unidirectional primary blackholes cannot drop LSAs or MsgType 9 feedback.
/// - If all transports appear down/silent, tries all admin-UP transports (fallback: primary).
pub(crate) fn select_control_transports(
    my_id: NodeId,
    adj: &AdjConfig,
    down_txs: &BTreeSet<(NodeId, TransportId)>,
    incoming: &BTreeMap<(NodeId, TransportId), veer_probe::stats::IncomingEdgeStats>,
    edge_tx_db: &crate::transport_runtime::EdgeTransportDb,
    active_outbound: &BTreeMap<NodeId, TransportId>,
) -> Vec<veer_common::ResolvedTransport> {
    let resolved = adj.resolved_transports();
    if resolved.is_empty() {
        return Vec::new();
    }
    let is_live = |t: &veer_common::ResolvedTransport| {
        let key = (adj.peer_id, t.id);
        !down_txs.contains(&key)
            && !incoming.get(&key).is_some_and(|s| s.link_down)
            && !edge_tx_db.is_outgoing_tx_remote_down(my_id, adj.peer_id, t.id)
    };
    let mut chosen = Vec::with_capacity(2);
    if let Some(first_live) = resolved.iter().find(|t| is_live(t)) {
        chosen.push(first_live.clone());
        if let Some(&act_id) = active_outbound.get(&adj.peer_id) {
            if act_id != first_live.id {
                if let Some(act_tx) = resolved.iter().find(|t| t.id == act_id && is_live(t)) {
                    chosen.push(act_tx.clone());
                }
            }
        }
    } else {
        for t in &resolved {
            if !down_txs.contains(&(adj.peer_id, t.id)) {
                chosen.push(t.clone());
            }
        }
        if chosen.is_empty() {
            chosen.push(resolved[0].clone());
        }
    }
    chosen
}

/// Sends a control frame (LSA, FlexAlgo, EdgeAttr, WG-NAT, EdgeTransport) to `adj`
/// over the live control-plane transport(s) selected by `select_control_transports`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_control_to_peer(
    my_id: NodeId,
    adj: &AdjConfig,
    adj_sockets: &BTreeMap<(NodeId, TransportId), Arc<UdpSocket>>,
    down_txs: &BTreeSet<(NodeId, TransportId)>,
    incoming: &BTreeMap<(NodeId, TransportId), veer_probe::stats::IncomingEdgeStats>,
    edge_tx_db: &crate::transport_runtime::EdgeTransportDb,
    active_outbound: &BTreeMap<NodeId, TransportId>,
    wire: &[u8],
    path: ControlTxPath,
    ctrl_counters: &mut ControlPlaneCounters,
) {
    for tx in select_control_transports(my_id, adj, down_txs, incoming, edge_tx_db, active_outbound) {
        if let Some(sock) = adj_sockets.get(&(adj.peer_id, tx.id)) {
            if let Ok(sent) = sock
                .send_to(wire, SocketAddrV4::new(tx.remote_addr, tx.remote_port))
                .await
            {
                ctrl_counters.record_tx_wire(wire, path, sent);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn wait_shutdown_signal() {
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
pub(crate) async fn wait_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Platform-portable SIGHUP listener for live signed registry reload (`W5 #6`).
#[cfg(target_os = "linux")]
pub(crate) struct SighupWatcher(Option<tokio::signal::unix::Signal>);

#[cfg(target_os = "linux")]
impl SighupWatcher {
    pub(crate) fn new() -> Self {
        Self(tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok())
    }

    pub(crate) async fn recv(&mut self) {
        match self.0 {
            Some(ref mut s) => {
                let _ = s.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct SighupWatcher;

#[cfg(not(target_os = "linux"))]
impl SighupWatcher {
    pub(crate) fn new() -> Self {
        Self
    }

    pub(crate) async fn recv(&mut self) {
        std::future::pending::<()>().await
    }
}

/// Deduplicated socket bind table with bijective `src_ip -> NodeId` demultiplexing per bind spec.
/// Prevents silent unicast drops when multiple peers share the same `(iface, local_addr, port)`.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct PeerTransportMap {
    pub(crate) bind_specs: Vec<(String, Ipv4Addr, u16)>,
    pub(crate) peer_by_src: Vec<BTreeMap<Ipv4Addr, NodeId>>,
    pub(crate) bind_index_for_peer: BTreeMap<NodeId, usize>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl PeerTransportMap {
    pub(crate) fn build(adjs: &[AdjConfig], probe_port: u16) -> Result<Self, String> {
        let mut bind_specs: Vec<(String, Ipv4Addr, u16)> = Vec::new();
        let mut bind_lookup: BTreeMap<(String, Ipv4Addr, u16), usize> = BTreeMap::new();
        let mut peer_by_src: Vec<BTreeMap<Ipv4Addr, NodeId>> = Vec::new();
        let mut bind_index_for_peer: BTreeMap<NodeId, usize> = BTreeMap::new();

        for adj in adjs {
            let key = (adj.iface.clone(), adj.local_addr, probe_port);
            let idx = if let Some(&existing) = bind_lookup.get(&key) {
                existing
            } else {
                let next = bind_specs.len();
                bind_specs.push(key.clone());
                bind_lookup.insert(key, next);
                peer_by_src.push(BTreeMap::new());
                next
            };
            if let Some(prev) = peer_by_src[idx].insert(adj.remote_addr, adj.peer_id) {
                return Err(format!(
                    "duplicate remote_addr {} on ({}, {}, {}) shared by peer {} and peer {}",
                    adj.remote_addr, adj.iface, adj.local_addr, probe_port, prev, adj.peer_id
                ));
            }
            bind_index_for_peer.insert(adj.peer_id, idx);
        }

        Ok(Self {
            bind_specs,
            peer_by_src,
            bind_index_for_peer,
        })
    }

    pub(crate) fn resolve_peer(&self, bind_idx: usize, src_ip: Ipv4Addr) -> Option<NodeId> {
        self.peer_by_src.get(bind_idx)?.get(&src_ip).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_adj(peer_id: u16, iface: &str, local: &str, remote: &str) -> AdjConfig {
        AdjConfig {
            peer_id: NodeId::new(peer_id).unwrap(),
            peer_name: format!("n{peer_id}"),
            iface: iface.to_string(),
            local_addr: local.parse().unwrap(),
            remote_addr: remote.parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 100.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: None,
            peer_nat_role: veer_common::NatRole::Disabled,
            transport_mode: veer_common::TransportMode::PrimaryOnly,
            underlay: veer_common::UnderlayFamily::Unknown,
            bias_ms: 0.0,
            transports: Vec::new(),
        }
    }

    #[test]
    fn peer_transport_map_dedups_and_enforces_bijection() {
        // Distinct per-peer interfaces -> 1 socket per peer.
        let distinct = vec![
            mk_adj(2, "wg-sjc", "10.98.12.1", "10.98.12.2"),
            mk_adj(3, "wg-tyo", "10.98.13.1", "10.98.13.3"),
        ];
        let m1 = PeerTransportMap::build(&distinct, 52010).unwrap();
        assert_eq!(m1.bind_specs.len(), 2);
        assert_eq!(m1.resolve_peer(0, "10.98.12.2".parse().unwrap()), Some(NodeId::new(2).unwrap()));
        assert_eq!(m1.resolve_peer(1, "10.98.13.3".parse().unwrap()), Some(NodeId::new(3).unwrap()));
        assert_eq!(m1.resolve_peer(0, "10.98.13.3".parse().unwrap()), None);

        // Shared interface with distinct remote IPs -> 1 shared socket with exact demux.
        let shared = vec![
            mk_adj(2, "wg0", "10.98.0.1", "10.98.0.2"),
            mk_adj(3, "wg0", "10.98.0.1", "10.98.0.3"),
        ];
        let m2 = PeerTransportMap::build(&shared, 52010).unwrap();
        assert_eq!(m2.bind_specs.len(), 1);
        assert_eq!(m2.bind_index_for_peer[&NodeId::new(2).unwrap()], 0);
        assert_eq!(m2.bind_index_for_peer[&NodeId::new(3).unwrap()], 0);
        assert_eq!(m2.resolve_peer(0, "10.98.0.2".parse().unwrap()), Some(NodeId::new(2).unwrap()));
        assert_eq!(m2.resolve_peer(0, "10.98.0.3".parse().unwrap()), Some(NodeId::new(3).unwrap()));

        // Duplicate remote_addr on same bind spec -> rejected.
        let dup = vec![
            mk_adj(2, "wg0", "10.98.0.1", "10.98.0.2"),
            mk_adj(3, "wg0", "10.98.0.1", "10.98.0.2"),
        ];
        assert!(PeerTransportMap::build(&dup, 52010).is_err());
    }

    #[test]
    fn select_control_transports_avoids_silent_primary_and_dual_sends_active() {
        let mut adj = mk_adj(2, "wg-t1", "10.98.12.1", "10.98.12.2");
        adj.transport_mode = veer_common::TransportMode::PerDirection;
        adj.transports.push(veer_common::TransportConfig {
            id: TransportId::new(2).unwrap(),
            name: "v6".to_string(),
            iface: "wg-t2".to_string(),
            local_addr: "10.98.212.1".parse().unwrap(),
            remote_addr: "10.98.212.2".parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1400,
            local_addr6: None,
            remote_addr6: None,
            underlay: veer_common::UnderlayFamily::Ipv6,
            bias_ms: 0.0,
            capacity_mbps: None,
            wg_public_key: None,
            peer_nat_role: None,
        });
        let me = NodeId::new(1).unwrap();
        let peer = adj.peer_id;
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let down = BTreeSet::new(); // both WG interfaces stay UP/RUNNING
        let mut incoming = BTreeMap::new();
        let mut s1 = veer_probe::stats::IncomingEdgeStats::new(0.2, 50);
        s1.link_down = true; // ISP blackhole on primary (iface still UP!)
        let mut s2 = veer_probe::stats::IncomingEdgeStats::new(0.2, 50);
        s2.link_down = false;
        incoming.insert((peer, t1), s1);
        incoming.insert((peer, t2), s2);
        let db = crate::transport_runtime::EdgeTransportDb::new(10);
        let mut active = BTreeMap::new();
        active.insert(peer, t2);

        // Silently dead primary -> control plane switches cleanly to tx2!
        let picked = select_control_transports(me, &adj, &down, &incoming, &db, &active);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].id, t2);

        // Both live but active_outbound=tx2 -> dual-sends on [tx1, tx2] so unidirectional
        // primary blackhole cannot drop control traffic.
        incoming.get_mut(&(peer, t1)).unwrap().link_down = false;
        let picked2 = select_control_transports(me, &adj, &down, &incoming, &db, &active);
        assert_eq!(picked2.len(), 2);
        assert_eq!(picked2[0].id, t1);
        assert_eq!(picked2[1].id, t2);
    }
}
