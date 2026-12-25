// SPDX-License-Identifier: MIT OR Apache-2.0
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use veer_common::{
    encode_endpoint_observe_with_key, encode_punch_coord_with_key, parse_wg_key_32,
    wg_pubkey_hash16, AgentConfig, EndpointObservePacket, FloodDb, NatRole, NodeId,
    PunchCoordPacket, UnderlayFamily, LSA_CAP_WG_NAT,
};
use veer_dataplane::{WgDeviceInfo, WgNetlinkClient};
use veer_probe::lsa::LsaDb;

const OBS_DAMP_S: u64 = 3;
const OBS_HEARTBEAT_S: u64 = 15;
const OBS_MAX_HANDSHAKE_AGE_S: u32 = 180;
const FRESH_HANDSHAKE_GUARD_S: u32 = 30;
const RX_STALL_MIN_S: u64 = 3;
/// Four of the slowest probe interval the config allows (5 s).
const RX_STALL_MAX_S: u64 = 20;
const PUNCH_RATE_WINDOW_S: u64 = 600;
const PUNCH_RATE_MAX: u32 = 4;
const PUNCH_BACKOFF_STEPS_S: [u64; 3] = [30, 60, 300];
const PUNCH_WINDOW_MS: u16 = 3000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NatClassification {
    Unknown,
    StaticPublic,
    ConeEim,
    Symmetric,
}

impl NatClassification {
    pub fn as_metric_value(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::StaticPublic => 1,
            Self::ConeEim => 2,
            Self::Symmetric => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WgPeerStatusSnapshot {
    pub peer_id: u16,
    pub peer_name: String,
    pub iface: String,
    pub nat_type: NatClassification,
    pub reflector_count: usize,
    pub endpoint: Option<String>,
    pub last_handshake_age_s: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SavedEndpointState {
    entries: BTreeMap<String, String>,
}

pub(crate) trait WgDeviceOps {
    fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String>;
    fn set_peer_endpoint(
        &mut self,
        ifname: &str,
        pubkey: &[u8; 32],
        endpoint: SocketAddr,
    ) -> Result<(), String>;
}

impl WgDeviceOps for WgNetlinkClient {
    fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String> {
        WgNetlinkClient::get_device(self, ifname)
    }

    fn set_peer_endpoint(
        &mut self,
        ifname: &str,
        pubkey: &[u8; 32],
        endpoint: SocketAddr,
    ) -> Result<(), String> {
        WgNetlinkClient::set_peer_endpoint(self, ifname, pubkey, endpoint)
    }
}

/// Returns full endpoint string only when explicitly allowed (loopback API); otherwise redacts IP.
pub(crate) fn redact_endpoint(ep: Option<SocketAddr>, allow_full: bool) -> Option<String> {
    ep.map(|addr| {
        if allow_full {
            addr.to_string()
        } else {
            "<redacted>".to_string()
        }
    })
}

fn reflector_ip_hash12(node_id: NodeId, ip: IpAddr) -> [u8; 12] {
    let mut h = blake3::Hasher::new_derive_key("veer/v2/reflector-ip");
    h.update(&node_id.get().to_be_bytes());
    match ip {
        IpAddr::V4(v4) => h.update(&v4.octets()),
        IpAddr::V6(v6) => h.update(&v6.octets()),
    };
    let mut out = [0u8; 12];
    out.copy_from_slice(&h.finalize().as_bytes()[..12]);
    out
}

fn ip_matches_underlay(ip: IpAddr, family: UnderlayFamily) -> bool {
    match family {
        UnderlayFamily::Unknown => true,
        UnderlayFamily::Ipv4 => ip.is_ipv4(),
        UnderlayFamily::Ipv6 => ip.is_ipv6(),
    }
}

/// The shortest time a tunnel's receive counter must stand still before it counts as not
/// receiving: four of our own probe intervals. Probes are not reflected, so what keeps the counter
/// moving is mostly the peer's own traffic; `RxProgress` stretches the window to its cadence.
fn rx_stall_window_s(probe_interval_ms: u64) -> u64 {
    probe_interval_ms
        .saturating_mul(4)
        .div_ceil(1000)
        .max(RX_STALL_MIN_S)
}

/// What one tunnel's `rx_bytes` has done so far.
#[derive(Debug, Clone, Copy)]
struct RxProgress {
    rx_bytes: u64,
    /// The second `rx_bytes` was first seen at this value.
    since_s: u64,
    /// Seconds between the latest advances. A peer probing slower than we do shows up here.
    gaps_s: [u64; 4],
}

impl RxProgress {
    fn window_s(&self, min_s: u64) -> u64 {
        let gap_s = self.gaps_s.into_iter().max().unwrap_or(0);
        // A one-second gap is just the tick spacing and says nothing about the peer.
        if gap_s <= 1 {
            min_s
        } else {
            min_s.max(gap_s.saturating_mul(4).min(RX_STALL_MAX_S))
        }
    }
}

pub(crate) struct WgNatRuntime {
    /// Keyed by `(origin, (target_node, pubkey_hash))` so multi-transport peers with distinct
    /// per-transport WireGuard keys never overwrite each other's reflector observations.
    pub(crate) observations: FloodDb<(NodeId, [u8; 16]), EndpointObservePacket>,
    /// Keyed by `(origin, (dst_node, initiator_pubkey_hash))` to isolate per-transport punches
    /// while remaining bounded against cardinality exhaustion.
    pub(crate) punch_seen: FloodDb<(NodeId, [u8; 16]), PunchCoordPacket>,
    obs_seq: u64,
    punch_seq: u64,
    punch_id_seq: u64,
    last_obs_sent: BTreeMap<(NodeId, String), (u64, SocketAddr)>,
    last_punch_s: BTreeMap<(NodeId, String), u64>,
    punch_backoff_idx: BTreeMap<(NodeId, String), usize>,
    last_consensus_ep: BTreeMap<(NodeId, String), SocketAddr>,
    punch_window_counts: BTreeMap<(NodeId, String), (u64, u32)>,
    rx_progress: BTreeMap<(NodeId, String), RxProgress>,
    saved_originals: BTreeMap<String, SocketAddr>,
    state_load_error: Option<String>,
    pub(crate) punch_attempts: u64,
    pub(crate) punch_success: u64,
    pub(crate) endpoint_updates: u64,
    pub(crate) netlink_errors: u64,
    pub(crate) last_snapshots: Vec<WgPeerStatusSnapshot>,
}

fn load_saved_originals(
    state_path: Option<&str>,
) -> (BTreeMap<String, SocketAddr>, Option<String>) {
    let Some(path) = state_path else {
        return (BTreeMap::new(), None);
    };
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (BTreeMap::new(), None),
        Err(e) => {
            return (
                BTreeMap::new(),
                Some(format!("read wg state '{path}': {e}")),
            )
        }
    };
    let st: SavedEndpointState = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return (
                BTreeMap::new(),
                Some(format!("parse wg state '{path}': {e}")),
            )
        }
    };
    let mut map = BTreeMap::new();
    for (k, v) in st.entries {
        match v.parse::<SocketAddr>() {
            Ok(ep) => {
                map.insert(k, ep);
            }
            Err(e) => {
                return (
                    BTreeMap::new(),
                    Some(format!(
                        "invalid endpoint '{v}' for '{k}' in wg state '{path}': {e}"
                    )),
                );
            }
        }
    }
    (map, None)
}

impl WgNatRuntime {
    pub(crate) fn new(cfg: &AgentConfig) -> Self {
        let ttl_s = cfg.probe.lsa_ttl_s.max(60);
        let caps = veer_common::scale::FloodCapacities::derive(cfg.probe.max_nodes);
        let evict_s = cfg.probe.flood_evict_after_s;
        let (saved_originals, state_load_error) =
            load_saved_originals(cfg.wg_state_path.as_deref());
        if let Some(ref err) = state_load_error {
            eprintln!(
                "WARN wg state load failed (endpoint mutations blocked until resolved): {err}"
            );
        }
        Self {
            observations: FloodDb::with_eviction(ttl_s, caps.wg_observe, evict_s),
            punch_seen: FloodDb::with_eviction(ttl_s, caps.wg_punch, evict_s),
            obs_seq: 0,
            punch_seq: 0,
            punch_id_seq: 0,
            last_obs_sent: BTreeMap::new(),
            last_punch_s: BTreeMap::new(),
            punch_backoff_idx: BTreeMap::new(),
            last_consensus_ep: BTreeMap::new(),
            punch_window_counts: BTreeMap::new(),
            rx_progress: BTreeMap::new(),
            saved_originals,
            state_load_error,
            punch_attempts: 0,
            punch_success: 0,
            endpoint_updates: 0,
            netlink_errors: 0,
            last_snapshots: Vec::new(),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn accept_observe(&mut self, pkt: &EndpointObservePacket, now_ns: i64) -> bool {
        self.accept_observe_detailed(pkt, now_ns).is_accepted()
    }

    pub(crate) fn accept_observe_detailed(
        &mut self,
        pkt: &EndpointObservePacket,
        now_ns: i64,
    ) -> veer_common::FloodAcceptOutcome {
        self.observations.accept_detailed(
            pkt.origin,
            (pkt.target_node, pkt.pubkey_hash),
            pkt.boot_epoch,
            pkt.seq,
            *pkt,
            now_ns,
        )
    }

    #[allow(dead_code)]
    pub(crate) fn accept_punch_coord(&mut self, pkt: &PunchCoordPacket, now_ns: i64) -> bool {
        self.accept_punch_coord_detailed(pkt, now_ns).is_accepted()
    }

    pub(crate) fn accept_punch_coord_detailed(
        &mut self,
        pkt: &PunchCoordPacket,
        now_ns: i64,
    ) -> veer_common::FloodAcceptOutcome {
        self.punch_seen.accept_detailed(
            pkt.origin,
            (pkt.dst_node, pkt.initiator_pubkey_hash),
            pkt.boot_epoch,
            pkt.seq,
            *pkt,
            now_ns,
        )
    }

    pub(crate) fn expire(&mut self, now_ns: i64) {
        self.observations.expire(now_ns);
        self.punch_seen.expire(now_ns);
    }

    pub(crate) fn evict_silent(&mut self, now_ns: i64) -> usize {
        self.observations.evict_silent(now_ns) + self.punch_seen.evict_silent(now_ns)
    }

    pub(crate) fn purge_origin(&mut self, origin: NodeId) {
        self.observations.purge_origin(origin);
        self.punch_seen.purge_origin(origin);
    }

    /// Requires at least 2 distinct reflectors (by `reflector_ip_hash`) matching `expected_pk_hash`
    /// and `underlay` address family. Same IP + identical port => `ConeEim`; same IP + differing
    /// ports => `Symmetric`.
    pub(crate) fn classify_and_consensus(
        &self,
        target: NodeId,
        expected_pk_hash: [u8; 16],
        underlay: UnderlayFamily,
    ) -> (NatClassification, Option<SocketAddr>, usize) {
        let mut by_reflector: BTreeMap<[u8; 12], SocketAddr> = BTreeMap::new();
        for (&(_, (t, _)), pkt) in self.observations.iter() {
            if t != target {
                continue;
            }
            if pkt.handshake_age_s as u32 > OBS_MAX_HANDSHAKE_AGE_S {
                continue;
            }
            if pkt.pubkey_hash != expected_pk_hash {
                continue;
            }
            if !ip_matches_underlay(pkt.observed_ip, underlay) {
                continue;
            }
            let ep = SocketAddr::from((pkt.observed_ip, pkt.observed_port));
            by_reflector.entry(pkt.reflector_ip_hash).or_insert(ep);
        }
        let n = by_reflector.len();
        if n < 2 {
            return (NatClassification::Unknown, None, n);
        }
        let mut eps = by_reflector.values().copied();
        let first = eps.next().unwrap();
        let mut all_same_ep = true;
        let mut all_same_ip = true;
        for ep in eps {
            if ep != first {
                all_same_ep = false;
            }
            if ep.ip() != first.ip() {
                all_same_ip = false;
            }
        }
        if all_same_ep {
            (NatClassification::ConeEim, Some(first), n)
        } else if all_same_ip {
            (NatClassification::Symmetric, None, n)
        } else {
            (NatClassification::Unknown, None, n)
        }
    }

    /// Records this tick's receive counter and reports whether it has stood still for the window,
    /// which is at least `min_window_s`. A first sample, or a counter that moved either way (a
    /// recreated device restarts at zero), starts a new window.
    fn rx_stalled(
        &mut self,
        key: &(NodeId, String),
        rx_bytes: u64,
        mono_s: u64,
        min_window_s: u64,
    ) -> bool {
        let fresh = RxProgress {
            rx_bytes,
            since_s: mono_s,
            gaps_s: [0; 4],
        };
        let Some(seen) = self.rx_progress.get_mut(key) else {
            self.rx_progress.insert(key.clone(), fresh);
            return false;
        };
        let still_s = mono_s.saturating_sub(seen.since_s);
        if rx_bytes == seen.rx_bytes {
            return still_s >= seen.window_s(min_window_s);
        }
        if rx_bytes > seen.rx_bytes {
            seen.gaps_s.rotate_left(1);
            seen.gaps_s[3] = still_s;
            seen.rx_bytes = rx_bytes;
            seen.since_s = mono_s;
        } else {
            *seen = fresh;
        }
        false
    }

    fn check_and_record_punch_rate(&mut self, peer: NodeId, iface: &str, mono_s: u64) -> bool {
        let key = (peer, iface.to_string());
        if let Some(&prev_ep_s) = self.last_punch_s.get(&key) {
            let step_idx = self
                .punch_backoff_idx
                .get(&key)
                .copied()
                .unwrap_or(1)
                .saturating_sub(1);
            let base = PUNCH_BACKOFF_STEPS_S[step_idx.min(PUNCH_BACKOFF_STEPS_S.len() - 1)];
            let jitter = (peer.get() as u64) % 5;
            if mono_s < prev_ep_s.saturating_add(base + jitter) {
                return false;
            }
        }
        let entry = self
            .punch_window_counts
            .entry(key.clone())
            .or_insert((mono_s, 0));
        if mono_s.saturating_sub(entry.0) >= PUNCH_RATE_WINDOW_S {
            *entry = (mono_s, 0);
        }
        if entry.1 >= PUNCH_RATE_MAX {
            return false;
        }
        entry.1 += 1;
        self.last_punch_s.insert(key.clone(), mono_s);
        let next_idx = (self.punch_backoff_idx.get(&key).copied().unwrap_or(0) + 1)
            .min(PUNCH_BACKOFF_STEPS_S.len());
        self.punch_backoff_idx.insert(key, next_idx);
        true
    }

    pub(crate) fn persist_original_if_needed(
        &mut self,
        state_path: Option<&str>,
        ifname: &str,
        pk_str: &str,
        original: Option<SocketAddr>,
    ) -> Result<(), String> {
        if let Some(ref err) = self.state_load_error {
            return Err(format!(
                "refusing wg endpoint mutation due to corrupt/unreadable state file: {err}"
            ));
        }
        let Some(orig_ep) = original else {
            return Ok(());
        };
        let key = format!("{ifname}:{pk_str}");
        if self.saved_originals.contains_key(&key) {
            return Ok(());
        }
        let Some(path) = state_path else {
            return Err("wg_state_path is required before mutating peer endpoint".to_string());
        };
        let mut next = self.saved_originals.clone();
        next.insert(key, orig_ep);
        let st = SavedEndpointState {
            entries: next
                .iter()
                .map(|(k, v)| (k.clone(), v.to_string()))
                .collect(),
        };
        let json = serde_json::to_string(&st).map_err(|e| format!("serialize wg state: {e}"))?;
        let tmp_path = format!("{path}.tmp");
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| format!("open wg state tmp '{tmp_path}': {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            f.write_all(json.as_bytes())
                .map_err(|e| format!("write wg state tmp '{tmp_path}': {e}"))?;
            f.sync_all()
                .map_err(|e| format!("fsync wg state tmp '{tmp_path}': {e}"))?;
        }
        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename wg state '{tmp_path}' -> '{path}': {e}"))?;
        self.saved_originals = next;
        Ok(())
    }

    /// Restores any pre-mutation WireGuard peer endpoints recorded before `--rollback`. The state
    /// file is removed only when every entry was restored; anything less is an error.
    pub(crate) fn rollback_saved_endpoints(
        ns: &veer_common::NetnsHandle,
        state_path: &str,
    ) -> Result<usize, String> {
        Self::restore_saved_endpoints(state_path, || WgNetlinkClient::open_with_handle(ns))
    }

    fn restore_saved_endpoints<C: WgDeviceOps>(
        state_path: &str,
        open: impl FnOnce() -> Result<C, String>,
    ) -> Result<usize, String> {
        let raw = match std::fs::read_to_string(state_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(format!("read wg state '{state_path}': {e}")),
        };
        let st: SavedEndpointState = serde_json::from_str(&raw)
            .map_err(|e| format!("parse wg state '{state_path}': {e}"))?;
        let mut client = open()?;
        let mut restored = 0usize;
        let mut skipped = 0usize;
        let mut failed = 0usize;
        let mut last_err = String::new();
        for (key, ep_str) in &st.entries {
            let Some((ifname, pk_str)) = key.split_once(':') else {
                skipped += 1;
                continue;
            };
            let Ok(pk) = parse_wg_key_32(pk_str) else {
                skipped += 1;
                continue;
            };
            let Ok(ep) = ep_str.parse::<SocketAddr>() else {
                skipped += 1;
                continue;
            };
            match client.set_peer_endpoint(ifname, &pk, ep) {
                Ok(()) => restored += 1,
                Err(e) => {
                    failed += 1;
                    eprintln!("WARN wg rollback failed for {ifname}: {e}");
                    last_err = e;
                }
            }
        }
        if skipped > 0 || failed > 0 {
            let last = if last_err.is_empty() {
                String::new()
            } else {
                format!(" (last error: {last_err})")
            };
            return Err(format!(
                "restored {restored}, failed {failed}, skipped {skipped}{last}; state file '{state_path}' kept, \
                 rerun --rollback after fixing the cause or delete the file if those peers need no restore"
            ));
        }
        let _ = std::fs::remove_file(state_path);
        Ok(restored)
    }

    /// Polls WireGuard devices on `static-public` reflector nodes and emits signed `EndpointObserve` frames.
    pub(crate) fn poll_reflector_observations(
        &mut self,
        cfg: &AgentConfig,
        wg_client: &mut WgNetlinkClient,
        boot_epoch: u64,
        my_auth_key: &[u8; 32],
        mono_s: u64,
    ) -> Vec<Vec<u8>> {
        if cfg.nat_role != NatRole::StaticPublic {
            return Vec::new();
        }
        let ifaces: Vec<String> = if !cfg.wg_reflector_ifaces.is_empty() {
            cfg.wg_reflector_ifaces.clone()
        } else {
            let mut uniq = BTreeSet::new();
            for adj in &cfg.probe.adjacencies {
                for tx in adj.resolved_transports() {
                    uniq.insert(tx.iface);
                }
            }
            uniq.into_iter().collect()
        };
        let mut dev_map: BTreeMap<String, WgDeviceInfo> = BTreeMap::new();
        for ifname in &ifaces {
            match wg_client.get_device(ifname) {
                Ok(dev) => {
                    dev_map.insert(ifname.clone(), dev);
                }
                Err(_) => self.netlink_errors += 1,
            }
        }
        let ttl = cfg.lsa_flood_ttl.clamp(1, 16);
        let mut out = Vec::new();
        for adj in &cfg.probe.adjacencies {
            for tx in adj.resolved_transports() {
                if tx.peer_nat_role != NatRole::NatDynamic {
                    continue;
                }
                let Some(ref pk_str) = tx.wg_public_key else {
                    continue;
                };
                let Ok(pk) = parse_wg_key_32(pk_str) else {
                    continue;
                };
                let Some(dev) = dev_map.get(&tx.iface) else {
                    continue;
                };
                let Some(peer) = dev.peers.get(&pk) else {
                    continue;
                };
                let Some(ep) = peer.endpoint else { continue };
                let Some(age_s) = peer.last_handshake_age_s else {
                    continue;
                };
                if age_s > OBS_MAX_HANDSHAKE_AGE_S {
                    continue;
                }
                let obs_key = (adj.peer_id, tx.iface.clone());
                let due = match self.last_obs_sent.get(&obs_key).copied() {
                    None => true,
                    Some((prev_s, prev_ep)) => {
                        let elapsed = mono_s.saturating_sub(prev_s);
                        (prev_ep != ep && elapsed >= OBS_DAMP_S) || elapsed >= OBS_HEARTBEAT_S
                    }
                };
                if !due {
                    continue;
                }
                self.last_obs_sent.insert(obs_key, (mono_s, ep));
                self.obs_seq += 1;
                let pkt = EndpointObservePacket {
                    origin: cfg.probe.node_id,
                    ttl,
                    target_node: adj.peer_id,
                    boot_epoch,
                    seq: self.obs_seq,
                    observed_ip: ep.ip(),
                    observed_port: ep.port(),
                    handshake_age_s: age_s.min(u16::MAX as u32) as u16,
                    pubkey_hash: wg_pubkey_hash16(&pk),
                    reflector_ip_hash: reflector_ip_hash12(
                        cfg.probe.node_id,
                        IpAddr::V4(tx.local_addr),
                    ),
                };
                if let Ok(wire) = encode_endpoint_observe_with_key(&pkt, my_auth_key) {
                    out.push(wire);
                }
            }
        }
        out
    }

    /// Evaluates NAT classifications, applies safe endpoint updates (strict Opus P0-5 guards),
    /// initiates `PunchCoord` when `my_id < peer_id`, and returns `(outbound_frames, nudge_peers)`.
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)]
    pub(crate) fn evaluate_and_act(
        &mut self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        wg_client: Option<&mut WgNetlinkClient>,
        boot_epoch: u64,
        my_auth_key: &[u8; 32],
        allow_full_ip: bool,
        allow_writes: bool,
        mono_s: u64,
    ) -> (Vec<Vec<u8>>, Vec<NodeId>) {
        let mut dev_cache = BTreeMap::new();
        self.evaluate_and_act_with_cache(
            cfg,
            lsa_db,
            wg_client,
            &mut dev_cache,
            boot_epoch,
            my_auth_key,
            allow_full_ip,
            allow_writes,
            mono_s,
        )
    }

    /// Variant sharing a per-tick `GET_DEVICE` `dev_cache` with `PqkRuntime` (`v0.7.0` PR 5).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_and_act_with_cache(
        &mut self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        wg_client: Option<&mut WgNetlinkClient>,
        dev_cache: &mut BTreeMap<String, WgDeviceInfo>,
        boot_epoch: u64,
        my_auth_key: &[u8; 32],
        allow_full_ip: bool,
        allow_writes: bool,
        mono_s: u64,
    ) -> (Vec<Vec<u8>>, Vec<NodeId>) {
        self.evaluate_and_act_with_ops_and_cache(
            cfg,
            lsa_db,
            wg_client,
            dev_cache,
            boot_epoch,
            my_auth_key,
            allow_full_ip,
            allow_writes,
            mono_s,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn evaluate_and_act_with_ops<C: WgDeviceOps>(
        &mut self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        wg_client: Option<&mut C>,
        boot_epoch: u64,
        my_auth_key: &[u8; 32],
        allow_full_ip: bool,
        allow_writes: bool,
        mono_s: u64,
    ) -> (Vec<Vec<u8>>, Vec<NodeId>) {
        let mut dev_cache = BTreeMap::new();
        self.evaluate_and_act_with_ops_and_cache(
            cfg,
            lsa_db,
            wg_client,
            &mut dev_cache,
            boot_epoch,
            my_auth_key,
            allow_full_ip,
            allow_writes,
            mono_s,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_and_act_with_ops_and_cache<C: WgDeviceOps>(
        &mut self,
        cfg: &AgentConfig,
        lsa_db: &LsaDb,
        wg_client: Option<&mut C>,
        dev_cache: &mut BTreeMap<String, WgDeviceInfo>,
        boot_epoch: u64,
        my_auth_key: &[u8; 32],
        allow_full_ip: bool,
        allow_writes: bool,
        mono_s: u64,
    ) -> (Vec<Vec<u8>>, Vec<NodeId>) {
        if cfg.nat_role == NatRole::Disabled {
            return (Vec::new(), Vec::new());
        }
        let has_remote_origins = lsa_db
            .all_entries()
            .any(|(origin, _)| origin != cfg.probe.node_id);
        let cap_ready = !has_remote_origins || lsa_db.all_origins_support(LSA_CAP_WG_NAT);

        let mut client_opt = wg_client;
        if let Some(ref mut client) = client_opt {
            let mut uniq = BTreeSet::new();
            for adj in &cfg.probe.adjacencies {
                for tx in adj.resolved_transports() {
                    if tx.wg_public_key.is_some() {
                        uniq.insert(tx.iface);
                    }
                }
            }
            for ifname in uniq {
                if dev_cache.contains_key(&ifname) {
                    continue;
                }
                match client.get_device(&ifname) {
                    Ok(dev) => {
                        dev_cache.insert(ifname, dev);
                    }
                    Err(_) => self.netlink_errors += 1,
                }
            }
        }

        let mut outbound = Vec::new();
        let mut nudge = Vec::new();
        let mut snaps = Vec::with_capacity(cfg.probe.adjacencies.len());
        let rx_window_s = rx_stall_window_s(cfg.probe.probe_interval_ms);

        for adj in &cfg.probe.adjacencies {
            for tx in adj.resolved_transports() {
                let mut nat_type = if tx.peer_nat_role == NatRole::StaticPublic {
                    NatClassification::StaticPublic
                } else {
                    NatClassification::Unknown
                };
                let mut reflector_count = 0usize;
                let mut kernel_ep = None;
                let mut hs_age = None;
                let mut rx_b = 0u64;
                let mut tx_b = 0u64;
                let scope_key = (adj.peer_id, tx.iface.clone());

                if let Some(ref pk_str) = tx.wg_public_key {
                    if let Ok(pk) = parse_wg_key_32(pk_str) {
                        let pk_hash = wg_pubkey_hash16(&pk);
                        let peer_observed = dev_cache.get(&tx.iface).and_then(|d| d.peers.get(&pk));
                        if let Some(peer) = peer_observed {
                            kernel_ep = peer.endpoint;
                            hs_age = peer.last_handshake_age_s;
                            rx_b = peer.rx_bytes;
                            tx_b = peer.tx_bytes;
                        }
                        if tx.peer_nat_role == NatRole::NatDynamic {
                            let (cls, consensus_ep, rcnt) =
                                self.classify_and_consensus(adj.peer_id, pk_hash, tx.underlay);
                            nat_type = cls;
                            reflector_count = rcnt;
                            if let Some(ep) = consensus_ep {
                                if self.last_consensus_ep.insert(scope_key.clone(), ep) != Some(ep)
                                {
                                    self.punch_backoff_idx.remove(&scope_key);
                                }
                            }
                            let is_fresh = hs_age.is_some_and(|a| a < FRESH_HANDSHAKE_GUARD_S);
                            // A healthy tunnel's handshake is usually older than the guard above.
                            // While it still receives, the kernel has already roamed to a source
                            // that works, so neither overwrite it nor ask the peer to punch.
                            let rx_stalled = peer_observed.is_some()
                                && self.rx_stalled(&scope_key, rx_b, mono_s, rx_window_s);
                            if allow_writes
                                && cap_ready
                                && cfg.wg_endpoint_writes()
                                && rx_stalled
                                && !is_fresh
                                && nat_type == NatClassification::ConeEim
                            {
                                if let Some(target_ep) = consensus_ep {
                                    if kernel_ep != Some(target_ep) {
                                        if let Err(e) = self.persist_original_if_needed(
                                            cfg.wg_state_path.as_deref(),
                                            &tx.iface,
                                            pk_str,
                                            kernel_ep,
                                        ) {
                                            eprintln!(
                                                "WARN wg persist failed (refusing mutation): {e}"
                                            );
                                            self.netlink_errors += 1;
                                        } else if let Some(ref mut client) = client_opt {
                                            match client
                                                .set_peer_endpoint(&tx.iface, &pk, target_ep)
                                            {
                                                Ok(()) => {
                                                    self.endpoint_updates += 1;
                                                    kernel_ep = Some(target_ep);
                                                    nudge.push(adj.peer_id);
                                                }
                                                Err(_) => self.netlink_errors += 1,
                                            }
                                        }
                                    }
                                    let local_pk_opt =
                                        dev_cache.get(&tx.iface).and_then(|d| d.public_key);
                                    if cfg.probe.node_id < adj.peer_id {
                                        if let Some(my_pk) = local_pk_opt {
                                            let my_pk_hash = wg_pubkey_hash16(&my_pk);
                                            let (my_cls, my_ep_opt, _) = self
                                                .classify_and_consensus(
                                                    cfg.probe.node_id,
                                                    my_pk_hash,
                                                    tx.underlay,
                                                );
                                            if my_cls == NatClassification::ConeEim {
                                                if let Some(my_ep) = my_ep_opt {
                                                    if self.check_and_record_punch_rate(
                                                        adj.peer_id,
                                                        &tx.iface,
                                                        mono_s,
                                                    ) {
                                                        self.punch_attempts += 1;
                                                        self.punch_seq += 1;
                                                        self.punch_id_seq += 1;
                                                        let pc = PunchCoordPacket {
                                                            origin: cfg.probe.node_id,
                                                            ttl: cfg.lsa_flood_ttl.clamp(1, 16),
                                                            dst_node: adj.peer_id,
                                                            boot_epoch,
                                                            seq: self.punch_seq,
                                                            punch_id: self.punch_id_seq,
                                                            initiator_ip: my_ep.ip(),
                                                            initiator_port: my_ep.port(),
                                                            window_ms: PUNCH_WINDOW_MS,
                                                            initiator_pubkey_hash: my_pk_hash,
                                                            target_pubkey_hash: pk_hash,
                                                        };
                                                        if let Ok(wire) =
                                                            encode_punch_coord_with_key(
                                                                &pc,
                                                                my_auth_key,
                                                            )
                                                        {
                                                            outbound.push(wire);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                snaps.push(WgPeerStatusSnapshot {
                    peer_id: adj.peer_id.get(),
                    peer_name: adj.peer_name.clone(),
                    iface: tx.iface,
                    nat_type,
                    reflector_count,
                    endpoint: redact_endpoint(kernel_ep, allow_full_ip),
                    last_handshake_age_s: hs_age,
                    rx_bytes: rx_b,
                    tx_bytes: tx_b,
                });
            }
        }

        self.last_snapshots = snaps;
        (outbound, nudge)
    }

    /// Validates an inbound `PunchCoord` addressed to `my_id` against ALL Opus P0-2 & P0-5 invariants,
    /// matching across all resolved transports of `pkt.origin` by `(initiator_pubkey_hash, target_pubkey_hash)`.
    pub(crate) fn validate_inbound_punch(
        &mut self,
        cfg: &AgentConfig,
        pkt: &PunchCoordPacket,
        local_pubkey: Option<[u8; 32]>,
        kernel_handshake_age_s: Option<u32>,
        mono_s: u64,
    ) -> Option<(String, [u8; 32], SocketAddr)> {
        if cfg.nat_role == NatRole::Disabled
            || !cfg.wg_endpoint_writes()
            || pkt.dst_node != cfg.probe.node_id
        {
            return None;
        }
        let my_pk = local_pubkey?;
        let my_pk_hash = wg_pubkey_hash16(&my_pk);
        if pkt.target_pubkey_hash != my_pk_hash {
            return None;
        }
        let adj = cfg
            .probe
            .adjacencies
            .iter()
            .find(|a| a.peer_id == pkt.origin)?;
        let mut matched: Option<(String, [u8; 32], [u8; 16], UnderlayFamily)> = None;
        for tx in adj.resolved_transports() {
            if tx.peer_nat_role != NatRole::NatDynamic {
                continue;
            }
            let Some(ref pk_str) = tx.wg_public_key else {
                continue;
            };
            let Ok(peer_pk) = parse_wg_key_32(pk_str) else {
                continue;
            };
            let peer_pk_hash = wg_pubkey_hash16(&peer_pk);
            if pkt.initiator_pubkey_hash == peer_pk_hash {
                matched = Some((tx.iface, peer_pk, peer_pk_hash, tx.underlay));
                break;
            }
        }
        let (iface, peer_pk, peer_pk_hash, underlay) = matched?;
        if kernel_handshake_age_s.is_some_and(|a| a < FRESH_HANDSHAKE_GUARD_S) {
            return None;
        }
        let (cls, consensus_ep, _) =
            self.classify_and_consensus(pkt.origin, peer_pk_hash, underlay);
        if cls != NatClassification::ConeEim {
            return None;
        }
        let claimed = SocketAddr::from((pkt.initiator_ip, pkt.initiator_port));
        if consensus_ep != Some(claimed) {
            return None;
        }
        if !self.check_and_record_punch_rate(pkt.origin, &iface, mono_s) {
            return None;
        }
        self.punch_attempts += 1;
        Some((iface, peer_pk, claimed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_common::AdjConfig;

    fn mk_cfg(wg_write_enabled: bool, peer_role: NatRole) -> (AgentConfig, [u8; 32]) {
        let pk_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let pk = parse_wg_key_32(pk_hex).unwrap();
        let raw = r#"{
            "nat_role": "nat-dynamic",
            "probe": {
                "node_id": 2,
                "node_name": "n2",
                "netns": "srv6-lab-wg",
                "metrics_bind": "127.0.0.1:19186",
                "psk_hex": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            }
        }"#;
        let mut cfg: AgentConfig = serde_json::from_str(raw).unwrap();
        cfg.wg_write_enabled = wg_write_enabled;
        cfg.probe.adjacencies.push(AdjConfig {
            peer_id: NodeId::new(1).unwrap(),
            peer_name: "n1".to_string(),
            iface: "wg-n1".to_string(),
            local_addr: "10.98.12.2".parse().unwrap(),
            remote_addr: "10.98.12.1".parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 100.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: Some(pk_hex.to_string()),
            peer_nat_role: peer_role,
            transport_mode: veer_common::TransportMode::PrimaryOnly,
            underlay: veer_common::UnderlayFamily::Unknown,
            bias_ms: 0.0,
            transports: Vec::new(),
        });
        (cfg, pk)
    }

    fn mk_obs(
        origin: u16,
        target: u16,
        ip: &str,
        port: u16,
        pk_hash: [u8; 16],
        ref_hash: u8,
    ) -> EndpointObservePacket {
        EndpointObservePacket {
            origin: NodeId::new(origin).unwrap(),
            ttl: 4,
            target_node: NodeId::new(target).unwrap(),
            boot_epoch: 1,
            seq: 1,
            observed_ip: ip.parse().unwrap(),
            observed_port: port,
            handshake_age_s: 5,
            pubkey_hash: pk_hash,
            reflector_ip_hash: [ref_hash; 12],
        }
    }

    #[test]
    fn consensus_requires_two_distinct_reflectors_and_detects_symmetric() {
        let (cfg, pk) = mk_cfg(true, NatRole::NatDynamic);
        let pkh = wg_pubkey_hash16(&pk);
        let n1 = NodeId::new(1).unwrap();
        let mut rt = WgNatRuntime::new(&cfg);

        // Single reflector -> Unknown.
        rt.accept_observe(&mk_obs(3, 1, "198.51.100.1", 51900, pkh, 0xaa), 0);
        assert_eq!(
            rt.classify_and_consensus(n1, pkh, UnderlayFamily::Unknown),
            (NatClassification::Unknown, None, 1)
        );

        // Second distinct reflector agreeing -> ConeEim.
        rt.accept_observe(&mk_obs(4, 1, "198.51.100.1", 51900, pkh, 0xbb), 0);
        assert_eq!(
            rt.classify_and_consensus(n1, pkh, UnderlayFamily::Ipv4),
            (
                NatClassification::ConeEim,
                Some("198.51.100.1:51900".parse().unwrap()),
                2
            )
        );
        // Family filter rejects v4 consensus when underlay is explicitly ipv6.
        assert_eq!(
            rt.classify_and_consensus(n1, pkh, UnderlayFamily::Ipv6),
            (NatClassification::Unknown, None, 0)
        );

        // Symmetric case: same IP, different ports.
        let mut rt2 = WgNatRuntime::new(&cfg);
        rt2.accept_observe(&mk_obs(3, 1, "198.51.100.1", 51900, pkh, 0xaa), 0);
        rt2.accept_observe(&mk_obs(4, 1, "198.51.100.1", 54321, pkh, 0xbb), 0);
        assert_eq!(
            rt2.classify_and_consensus(n1, pkh, UnderlayFamily::Ipv4),
            (NatClassification::Symmetric, None, 2)
        );
    }

    #[test]
    fn security_invariants_block_write_disabled_static_peer_fresh_handshake_and_forged_punch() {
        let (cfg_ro, init_pk) = mk_cfg(false, NatRole::NatDynamic);
        let init_pkh = wg_pubkey_hash16(&init_pk);
        let target_pk = [0x99u8; 32]; // distinct receiver local key (Opus P0-2!)
        let target_pkh = wg_pubkey_hash16(&target_pk);
        let mut rt = WgNatRuntime::new(&cfg_ro);
        rt.accept_observe(&mk_obs(3, 1, "198.51.100.1", 51900, init_pkh, 0xaa), 0);
        rt.accept_observe(&mk_obs(4, 1, "198.51.100.1", 51900, init_pkh, 0xbb), 0);

        let pc = PunchCoordPacket {
            origin: NodeId::new(1).unwrap(),
            ttl: 4,
            dst_node: NodeId::new(2).unwrap(),
            boot_epoch: 1,
            seq: 1,
            punch_id: 1,
            initiator_ip: "198.51.100.1".parse().unwrap(),
            initiator_port: 51900,
            window_ms: 3000,
            initiator_pubkey_hash: init_pkh,
            target_pubkey_hash: target_pkh,
        };

        // 1) wg_write_enabled = false -> blocked.
        assert!(rt
            .validate_inbound_punch(&cfg_ro, &pc, Some(target_pk), None, 100)
            .is_none());

        // 2) StaticPublic peer -> NEVER mutated.
        let (cfg_static, _) = mk_cfg(true, NatRole::StaticPublic);
        assert!(rt
            .validate_inbound_punch(&cfg_static, &pc, Some(target_pk), None, 100)
            .is_none());

        // 3) Fresh kernel handshake -> preserve native roaming.
        let (cfg_rw, _) = mk_cfg(true, NatRole::NatDynamic);
        assert!(rt
            .validate_inbound_punch(&cfg_rw, &pc, Some(target_pk), Some(10), 100)
            .is_none());

        // 4) Forged IP not matching k>=2 consensus -> blocked.
        let forged_ip = PunchCoordPacket {
            initiator_ip: "203.0.113.99".parse().unwrap(),
            ..pc
        };
        assert!(rt
            .validate_inbound_punch(&cfg_rw, &forged_ip, Some(target_pk), Some(60), 100)
            .is_none());

        // 5) Wrong target OR initiator pubkey hash -> blocked.
        let bad_target = PunchCoordPacket {
            target_pubkey_hash: init_pkh,
            ..pc
        };
        assert!(rt
            .validate_inbound_punch(&cfg_rw, &bad_target, Some(target_pk), Some(60), 100)
            .is_none());
        let bad_init = PunchCoordPacket {
            initiator_pubkey_hash: target_pkh,
            ..pc
        };
        assert!(rt
            .validate_inbound_punch(&cfg_rw, &bad_init, Some(target_pk), Some(60), 100)
            .is_none());
        assert!(rt
            .validate_inbound_punch(&cfg_rw, &pc, None, Some(60), 100)
            .is_none());

        // 6) Valid dual-key punch passes!
        assert!(rt
            .validate_inbound_punch(&cfg_rw, &pc, Some(target_pk), Some(60), 100)
            .is_some());
    }

    #[test]
    fn backoff_and_rate_cap_prevent_punch_storm() {
        let (cfg, _) = mk_cfg(true, NatRole::NatDynamic);
        let n1 = NodeId::new(1).unwrap();
        let mut rt = WgNatRuntime::new(&cfg);
        assert!(rt.check_and_record_punch_rate(n1, "wg-n1", 100)); // #1 -> wait 31s
        assert!(!rt.check_and_record_punch_rate(n1, "wg-n1", 110)); // inside 30+1 backoff
        assert!(rt.check_and_record_punch_rate(n1, "wg-n1-6", 110)); // distinct transport iface is independent!
        assert!(rt.check_and_record_punch_rate(n1, "wg-n1", 132)); // #2 -> wait 61s
        assert!(rt.check_and_record_punch_rate(n1, "wg-n1", 194)); // #3 -> wait 301s
        assert!(rt.check_and_record_punch_rate(n1, "wg-n1", 496)); // #4 -> hits rate cap 4/600s
        assert!(!rt.check_and_record_punch_rate(n1, "wg-n1", 690)); // blocked inside 301s backoff & window
        assert!(!rt.check_and_record_punch_rate(n1, "wg-n1", 500)); // blocked by rate cap & backoff
    }

    #[test]
    fn public_ip_redacted_when_non_loopback() {
        let ep: Option<SocketAddr> = Some("198.51.100.10:51900".parse().unwrap());
        assert_eq!(
            redact_endpoint(ep, true).as_deref(),
            Some("198.51.100.10:51900")
        );
        assert_eq!(redact_endpoint(ep, false).as_deref(), Some("<redacted>"));
        assert_eq!(redact_endpoint(None, true), None);
    }

    #[test]
    fn persist_survives_restart_without_clobbering_originals() {
        let path =
            std::env::temp_dir().join(format!("veer-wg-restart-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let path_str = path.to_string_lossy().to_string();
        let (mut cfg, _) = mk_cfg(true, NatRole::NatDynamic);
        cfg.wg_state_path = Some(path_str.clone());

        let orig_a: SocketAddr = "198.51.100.1:51820".parse().unwrap();
        let mut_a: SocketAddr = "203.0.113.9:51820".parse().unwrap();
        let orig_b: SocketAddr = "198.51.100.2:51821".parse().unwrap();

        let mut rt1 = WgNatRuntime::new(&cfg);
        rt1.persist_original_if_needed(Some(&path_str), "wg-a", "pkA", Some(orig_a))
            .unwrap();

        // Simulate daemon restart: fresh runtime must reload orig_a from disk.
        let mut rt2 = WgNatRuntime::new(&cfg);
        rt2.persist_original_if_needed(Some(&path_str), "wg-a", "pkA", Some(mut_a))
            .unwrap();
        rt2.persist_original_if_needed(Some(&path_str), "wg-b", "pkB", Some(orig_b))
            .unwrap();

        let saved: SavedEndpointState =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            saved.entries.get("wg-a:pkA").map(String::as_str),
            Some("198.51.100.1:51820")
        );
        assert_eq!(
            saved.entries.get("wg-b:pkB").map(String::as_str),
            Some("198.51.100.2:51821")
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn corrupt_state_file_refuses_mutation() {
        let path =
            std::env::temp_dir().join(format!("veer-wg-corrupt-{}.json", std::process::id()));
        std::fs::write(&path, "{not valid json").unwrap();
        let path_str = path.to_string_lossy().to_string();
        let (mut cfg, _) = mk_cfg(true, NatRole::NatDynamic);
        cfg.wg_state_path = Some(path_str.clone());

        let mut rt = WgNatRuntime::new(&cfg);
        let ep: SocketAddr = "198.51.100.5:51820".parse().unwrap();
        assert!(rt
            .persist_original_if_needed(Some(&path_str), "wg-a", "pkA", Some(ep))
            .is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not valid json");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn get_device_failure_refuses_endpoint_mutation() {
        struct FailingGetDevice {
            set_calls: usize,
        }
        impl WgDeviceOps for FailingGetDevice {
            fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String> {
                Err(format!("simulated get_device failure on {ifname}"))
            }
            fn set_peer_endpoint(
                &mut self,
                _ifname: &str,
                _pubkey: &[u8; 32],
                _endpoint: SocketAddr,
            ) -> Result<(), String> {
                self.set_calls += 1;
                Ok(())
            }
        }

        let (mut cfg, pk) = mk_cfg(true, NatRole::NatDynamic);
        let path =
            std::env::temp_dir().join(format!("veer-wg-failget-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        cfg.wg_state_path = Some(path.to_string_lossy().to_string());

        let mut rt = WgNatRuntime::new(&cfg);
        let n2 = NodeId::new(2).unwrap();
        let r3 = NodeId::new(3).unwrap();
        let r4 = NodeId::new(4).unwrap();
        let pk_hash = wg_pubkey_hash16(&pk);
        for (idx, refl) in [r3, r4].iter().enumerate() {
            rt.accept_observe(
                &EndpointObservePacket {
                    origin: *refl,
                    ttl: 4,
                    boot_epoch: 1,
                    seq: 1,
                    target_node: n2,
                    observed_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 77)),
                    observed_port: 51900,
                    handshake_age_s: 10,
                    reflector_ip_hash: [idx as u8 + 1; 12],
                    pubkey_hash: pk_hash,
                },
                0,
            );
        }
        let lsa_db = LsaDb::new(30);
        let psk = cfg.probe.psk_bytes().unwrap();
        let key = veer_common::derive_node_key(&psk, cfg.probe.node_id);
        let mut mock = FailingGetDevice { set_calls: 0 };
        let (_, nudges) =
            rt.evaluate_and_act_with_ops(&cfg, &lsa_db, Some(&mut mock), 1, &key, true, true, 10);
        assert_eq!(
            mock.set_calls, 0,
            "must NOT mutate endpoint when get_device failed"
        );
        assert_eq!(rt.endpoint_updates, 0);
        assert!(rt.netlink_errors >= 1);
        assert!(nudges.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn multi_transport_wg_nat_isolates_v4_and_v6_observations_per_iface() {
        let (mut cfg, pk4) = mk_cfg(true, NatRole::NatDynamic);
        let pk6_hex = "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30";
        let pk6 = parse_wg_key_32(pk6_hex).unwrap();
        cfg.probe.adjacencies[0].underlay = UnderlayFamily::Ipv4;
        cfg.probe.adjacencies[0]
            .transports
            .push(veer_common::TransportConfig {
                id: veer_common::TransportId::new(2).unwrap(),
                name: "v6".to_string(),
                iface: "wg-n1-6".to_string(),
                local_addr: "10.98.212.2".parse().unwrap(),
                remote_addr: "10.98.212.1".parse().unwrap(),
                remote_port: 52010,
                configured_mtu: 1400,
                local_addr6: None,
                remote_addr6: None,
                underlay: UnderlayFamily::Ipv6,
                bias_ms: 0.0,
                capacity_mbps: None,
                wg_public_key: Some(pk6_hex.to_string()),
                peer_nat_role: Some(NatRole::NatDynamic),
            });
        let pkh4 = wg_pubkey_hash16(&pk4);
        let pkh6 = wg_pubkey_hash16(&pk6);
        let n1 = NodeId::new(1).unwrap();
        let mut rt = WgNatRuntime::new(&cfg);
        rt.accept_observe(&mk_obs(3, 1, "198.51.100.1", 51900, pkh4, 0xaa), 0);
        rt.accept_observe(&mk_obs(4, 1, "198.51.100.1", 51900, pkh4, 0xbb), 0);
        rt.accept_observe(&mk_obs(3, 1, "2001:db8:1::1", 51901, pkh6, 0xaa), 0);
        rt.accept_observe(&mk_obs(4, 1, "2001:db8:1::1", 51901, pkh6, 0xbb), 0);

        let (c4, ep4, _) = rt.classify_and_consensus(n1, pkh4, UnderlayFamily::Ipv4);
        let (c6, ep6, _) = rt.classify_and_consensus(n1, pkh6, UnderlayFamily::Ipv6);
        assert_eq!(c4, NatClassification::ConeEim);
        assert_eq!(ep4, Some("198.51.100.1:51900".parse().unwrap()));
        assert_eq!(c6, NatClassification::ConeEim);
        assert_eq!(ep6, Some("[2001:db8:1::1]:51901".parse().unwrap()));
    }

    fn ready_punch(
        cfg: &AgentConfig,
        peer_pk: [u8; 32],
    ) -> (WgNatRuntime, PunchCoordPacket, [u8; 32]) {
        let local_pk = [0x99u8; 32];
        let peer_pkh = wg_pubkey_hash16(&peer_pk);
        let local_pkh = wg_pubkey_hash16(&local_pk);
        let mut rt = WgNatRuntime::new(cfg);
        for (target, pkh, ip) in [
            (1, peer_pkh, "198.51.100.1"),
            (2, local_pkh, "198.51.100.2"),
        ] {
            rt.accept_observe(&mk_obs(3, target, ip, 51900, pkh, 0xaa), 0);
            rt.accept_observe(&mk_obs(4, target, ip, 51900, pkh, 0xbb), 0);
        }
        let punch = PunchCoordPacket {
            origin: NodeId::new(1).unwrap(),
            ttl: 4,
            boot_epoch: 1,
            seq: 1,
            dst_node: NodeId::new(2).unwrap(),
            initiator_ip: "198.51.100.1".parse().unwrap(),
            initiator_port: 51900,
            punch_id: 1,
            window_ms: 2000,
            initiator_pubkey_hash: peer_pkh,
            target_pubkey_hash: local_pkh,
        };
        (rt, punch, local_pk)
    }

    struct CountingDev {
        local_pk: [u8; 32],
        peer_pk: [u8; 32],
        rx_bytes: u64,
        set_calls: usize,
    }

    impl WgDeviceOps for CountingDev {
        fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String> {
            let mut dev = WgDeviceInfo {
                ifname: ifname.to_string(),
                public_key: Some(self.local_pk),
                ..Default::default()
            };
            // A default peer has no handshake at all, so only the receive counter holds writes back.
            let peer = veer_dataplane::WgPeerInfo {
                rx_bytes: self.rx_bytes,
                ..Default::default()
            };
            dev.peers.insert(self.peer_pk, peer);
            Ok(dev)
        }
        fn set_peer_endpoint(
            &mut self,
            _ifname: &str,
            _pubkey: &[u8; 32],
            _endpoint: SocketAddr,
        ) -> Result<(), String> {
            self.set_calls += 1;
            Ok(())
        }
    }

    /// Node 1 < peer, so both the netlink set and `PunchCoord` are reachable.
    struct Outbound {
        cfg: AgentConfig,
        rt: WgNatRuntime,
        dev: CountingDev,
        key: [u8; 32],
    }

    impl Outbound {
        fn new(cfg: &AgentConfig, peer_pk: [u8; 32]) -> Self {
            let (mut rt, _, local_pk) = ready_punch(cfg, peer_pk);
            let mut cfg = cfg.clone();
            cfg.probe.node_id = NodeId::new(1).unwrap();
            cfg.probe.adjacencies[0].peer_id = NodeId::new(2).unwrap();
            for (target, pkh, ip) in [
                (2, wg_pubkey_hash16(&peer_pk), "198.51.100.1"),
                (1, wg_pubkey_hash16(&local_pk), "198.51.100.2"),
            ] {
                rt.accept_observe(&mk_obs(3, target, ip, 51900, pkh, 0xaa), 0);
                rt.accept_observe(&mk_obs(4, target, ip, 51900, pkh, 0xbb), 0);
            }
            let psk = cfg.probe.psk_bytes().unwrap();
            let key = veer_common::derive_node_key(&psk, cfg.probe.node_id);
            let dev = CountingDev {
                local_pk,
                peer_pk,
                rx_bytes: 1000,
                set_calls: 0,
            };
            Self { cfg, rt, dev, key }
        }

        /// One tick at `mono_s`: endpoint sets and punch frames it produced.
        fn tick(&mut self, mono_s: u64) -> (usize, usize) {
            let before = self.dev.set_calls;
            let (outbound, _) = self.rt.evaluate_and_act_with_ops(
                &self.cfg,
                &LsaDb::new(30),
                Some(&mut self.dev),
                1,
                &self.key,
                true,
                true,
                mono_s,
            );
            (self.dev.set_calls - before, outbound.len())
        }
    }

    fn write_ready_cfg(tag: &str) -> (AgentConfig, [u8; 32], std::path::PathBuf) {
        let (mut cfg, pk) = mk_cfg(true, NatRole::NatDynamic);
        let path = std::env::temp_dir().join(format!("veer-wg-{tag}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        cfg.wg_state_path = Some(path.to_string_lossy().to_string());
        (cfg, pk, path)
    }

    #[test]
    fn advancing_receive_counter_blocks_endpoint_set_and_punch() {
        let (cfg, pk, path) = write_ready_cfg("rxadvance");
        let mut out = Outbound::new(&cfg, pk);
        for mono_s in 10..30 {
            out.dev.rx_bytes += 148;
            assert_eq!(out.tick(mono_s), (0, 0), "tick {mono_s}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn stalled_receive_counter_writes_only_after_the_window() {
        let (cfg, pk, path) = write_ready_cfg("rxstall");
        let mut out = Outbound::new(&cfg, pk);
        // The first sample says nothing about progress, and 3 s must pass without any.
        for mono_s in 10..13 {
            assert_eq!(out.tick(mono_s), (0, 0), "tick {mono_s}");
        }
        assert_eq!(out.tick(13), (1, 1));

        // A counter that goes backwards (device recreated) is unknown, so the window restarts.
        out.dev.rx_bytes = 5;
        for mono_s in 100..103 {
            assert_eq!(out.tick(mono_s), (0, 0), "tick {mono_s}");
        }
        assert_eq!(out.tick(103).0, 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_slow_probing_peer_is_not_taken_for_a_stall() {
        let (cfg, pk, path) = write_ready_cfg("rxslowpeer");
        let mut out = Outbound::new(&cfg, pk);
        assert_eq!(out.tick(10), (0, 0));
        out.dev.rx_bytes += 148;
        assert_eq!(out.tick(11), (0, 0));
        // The peer sends every 5 s.
        out.dev.rx_bytes += 148;
        assert_eq!(out.tick(13), (0, 0));
        out.dev.rx_bytes += 148;
        assert_eq!(out.tick(18), (0, 0));
        for mono_s in 19..38 {
            assert_eq!(out.tick(mono_s), (0, 0), "tick {mono_s}");
        }
        // Four of its intervals without anything is a stall.
        assert_eq!(out.tick(38).0, 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn receive_stall_window_covers_four_slow_probe_intervals() {
        assert_eq!(rx_stall_window_s(10), 3);
        assert_eq!(rx_stall_window_s(750), 3);
        assert_eq!(rx_stall_window_s(751), 4);
        assert_eq!(rx_stall_window_s(5_000), 20);
    }

    #[test]
    fn endpoint_gate_off_blocks_outbound_set_punch_coord_and_inbound_punch() {
        let (mut cfg, pk) = mk_cfg(true, NatRole::NatDynamic);
        cfg.wg_endpoint_write_enabled = Some(false);
        cfg.wg_psk_write_enabled = Some(true);
        let mut out = Outbound::new(&cfg, pk);
        assert_eq!(out.tick(10), (0, 0));
        assert_eq!(out.tick(20), (0, 0));
        let (mut rt, punch, local_pk) = ready_punch(&cfg, pk);
        assert!(rt
            .validate_inbound_punch(&cfg, &punch, Some(local_pk), Some(200), 10)
            .is_none());
    }

    #[test]
    fn endpoint_gate_alone_allows_nat_traversal() {
        let (mut cfg, pk) = mk_cfg(false, NatRole::NatDynamic);
        cfg.wg_endpoint_write_enabled = Some(true);
        let path = std::env::temp_dir().join(format!("veer-wg-epgate-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        cfg.wg_state_path = Some(path.to_string_lossy().to_string());
        let mut out = Outbound::new(&cfg, pk);
        assert_eq!(out.tick(10), (0, 0));
        assert_eq!(out.tick(20), (1, 1));
        let (mut rt, punch, local_pk) = ready_punch(&cfg, pk);
        assert!(rt
            .validate_inbound_punch(&cfg, &punch, Some(local_pk), Some(200), 10)
            .is_some());
        let _ = std::fs::remove_file(&path);
    }

    /// Gate W2 P1-6: `nat_role = "disabled"` must block inbound PunchCoord endpoint writes
    /// even when `wg_write_enabled = true` (as required for native `veer-pqk/1`).
    #[test]
    fn nat_role_disabled_blocks_inbound_punch_even_when_wg_write_enabled() {
        let (mut cfg, peer_pk) = mk_cfg(true, NatRole::NatDynamic);
        cfg.nat_role = NatRole::Disabled;
        let local_pk = [0x44u8; 32];
        let peer_pkh = wg_pubkey_hash16(&peer_pk);
        let local_pkh = wg_pubkey_hash16(&local_pk);
        let mut rt = WgNatRuntime::new(&cfg);
        rt.accept_observe(&mk_obs(3, 1, "198.51.100.9", 51900, peer_pkh, 0xaa), 0);
        rt.accept_observe(&mk_obs(4, 1, "198.51.100.9", 51900, peer_pkh, 0xbb), 0);
        let punch = PunchCoordPacket {
            origin: NodeId::new(1).unwrap(),
            ttl: 4,
            boot_epoch: 1,
            seq: 1,
            dst_node: NodeId::new(2).unwrap(),
            initiator_ip: "198.51.100.9".parse().unwrap(),
            initiator_port: 51900,
            punch_id: 1,
            window_ms: 2000,
            initiator_pubkey_hash: peer_pkh,
            target_pubkey_hash: local_pkh,
        };
        assert!(
            rt.validate_inbound_punch(&cfg, &punch, Some(local_pk), Some(200), 10)
                .is_none(),
            "nat_role=disabled must block inbound PunchCoord even when wg_write_enabled=true"
        );
    }

    #[test]
    fn rollback_restore_fails_unless_every_saved_endpoint_is_restored() {
        struct Dev;
        impl WgDeviceOps for Dev {
            fn get_device(&mut self, ifname: &str) -> Result<WgDeviceInfo, String> {
                Err(format!("unused {ifname}"))
            }
            fn set_peer_endpoint(
                &mut self,
                ifname: &str,
                _pubkey: &[u8; 32],
                _endpoint: SocketAddr,
            ) -> Result<(), String> {
                if ifname == "wg-gone" {
                    Err("no such device".to_string())
                } else {
                    Ok(())
                }
            }
        }
        let path =
            std::env::temp_dir().join(format!("veer-wg-restore-{}.json", std::process::id()));
        let path_str = path.to_string_lossy().to_string();
        let pk = "0a".repeat(32);
        let run = |entries: &[(&str, &str)]| {
            let st = SavedEndpointState {
                entries: entries
                    .iter()
                    .map(|(ifname, ep)| (format!("{ifname}:{pk}"), ep.to_string()))
                    .collect(),
            };
            std::fs::write(&path, serde_json::to_string(&st).unwrap()).unwrap();
            WgNatRuntime::restore_saved_endpoints(&path_str, || Ok(Dev))
        };

        let ok = ("wg-a", "198.51.100.1:51820");
        assert_eq!(run(&[ok]), Ok(1));
        assert!(!path.exists(), "a complete restore consumes the state file");

        // Partial, total and unreadable-entry failures all keep the file and report.
        for (entries, counts) in [
            (
                vec![ok, ("wg-gone", "198.51.100.2:51820")],
                "restored 1, failed 1, skipped 0",
            ),
            (
                vec![("wg-gone", "198.51.100.2:51820")],
                "restored 0, failed 1, skipped 0",
            ),
            (
                vec![ok, ("wg-b", "not-an-address")],
                "restored 1, failed 0, skipped 1",
            ),
        ] {
            let err = run(&entries).unwrap_err();
            assert!(err.contains(counts), "{err}");
            assert!(err.contains(&path_str), "{err}");
            assert!(path.exists(), "{err}");
        }
        let _ = std::fs::remove_file(&path);
    }
}
