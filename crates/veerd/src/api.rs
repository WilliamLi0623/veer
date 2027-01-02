// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::flex_runtime::FlexAlgoStatusSnapshot;
use crate::planner::{L2ApiSnapshot, PlanSnapshot};
use crate::policy_guard::{PolicyGuard, TuneCommand};
use crate::wg_nat::WgPeerStatusSnapshot;
use serde::Serialize;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use veer_common::TeEvent;
use veer_ebpf::{ColorStatsSnapshot, EndBpfStats};
use veer_probe::gauge::GaugeSolution;
#[cfg(test)]
use veer_probe::metrics::render_graph_json;
#[cfg(test)]
use veer_probe::metrics::render_prometheus_scoped_to_with_rss;
use veer_probe::metrics::{render_graph_json_to, render_prometheus_scoped_to, TelemetrySnapshot};

/// P0-8: Per-phase `sec_tick` duration observability (microseconds).
#[derive(Debug, Clone, Copy, Default)]
pub struct SecTickTimingsUs {
    pub gauge: u64,
    pub cspf: u64,
    pub netlink: u64,
    pub ebpf: u64,
    pub render: u64,
    pub total: u64,
    pub max_total_60s: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SbfdMetricsSnapshot {
    pub enabled: bool,
    pub policy: String,
    pub primary_up: bool,
    pub backup_up: bool,
    pub primary_failed: bool,
    pub failover_total: u64,
    pub shared_silence_total: u64,
    pub both_slots_dead_total: u64,
    pub primary_rtt_ms: f64,
    pub backup_rtt_ms: f64,
    pub replay_drops: u64,
    pub stale_drops: u64,
}

/// Zero-allocation control-plane frame classification for TX/RX instrumentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ControlFrameKind {
    Probe = 0,
    MtuProbe = 1,
    EdgeLsa = 2,
    FlexAlgo = 3,
    EdgeAttr = 4,
    EndpointObserve = 5,
    PunchCoord = 6,
    EdgeTransport = 7,
}

impl ControlFrameKind {
    pub const COUNT: usize = 8;

    pub const ALL: [Self; Self::COUNT] = [
        Self::Probe,
        Self::MtuProbe,
        Self::EdgeLsa,
        Self::FlexAlgo,
        Self::EdgeAttr,
        Self::EndpointObserve,
        Self::PunchCoord,
        Self::EdgeTransport,
    ];

    pub const FLOODED: [Self; 6] = [
        Self::EdgeLsa,
        Self::FlexAlgo,
        Self::EdgeAttr,
        Self::EndpointObserve,
        Self::PunchCoord,
        Self::EdgeTransport,
    ];

    #[inline]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::MtuProbe => "mtu_probe",
            Self::EdgeLsa => "edge_lsa",
            Self::FlexAlgo => "flex_algo",
            Self::EdgeAttr => "edge_attr",
            Self::EndpointObserve => "endpoint_observe",
            Self::PunchCoord => "punch_coord",
            Self::EdgeTransport => "edge_transport",
        }
    }

    #[inline]
    pub const fn is_flooded(self) -> bool {
        !matches!(self, Self::Probe | Self::MtuProbe)
    }

    #[inline]
    pub const fn from_wire_header_byte(b0: u8) -> Option<Self> {
        match b0 & 0x0F {
            1 => Some(Self::Probe),
            3 => Some(Self::MtuProbe),
            4 => Some(Self::EdgeLsa),
            5 => Some(Self::FlexAlgo),
            6 => Some(Self::EndpointObserve),
            7 => Some(Self::PunchCoord),
            8 => Some(Self::EdgeAttr),
            9 => Some(Self::EdgeTransport),
            _ => None,
        }
    }

    #[inline]
    pub fn from_wire_frame(wire: &[u8]) -> Option<Self> {
        let first = *wire.first()?;
        if first == veer_common::PROTOCOL_VERSION_V3 {
            let mt = *wire.get(2)?;
            match mt {
                1 => Some(Self::Probe),
                3 => Some(Self::MtuProbe),
                4 | 10 | 11 | 12 | 13 => Some(Self::EdgeLsa),
                5 => Some(Self::FlexAlgo),
                6 => Some(Self::EndpointObserve),
                7 => Some(Self::PunchCoord),
                8 => Some(Self::EdgeAttr),
                9 => Some(Self::EdgeTransport),
                _ => None,
            }
        } else {
            Self::from_wire_header_byte(first)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ControlTxPath {
    Origin = 0,
    Relay = 1,
}

impl ControlTxPath {
    #[inline]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::Relay => "relay",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ControlRxResult {
    Accepted = 0,
    Duplicate = 1,
    Rejected = 2,
}

impl ControlRxResult {
    pub const ALL: [Self; 3] = [Self::Accepted, Self::Duplicate, Self::Rejected];

    #[inline]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Duplicate => "duplicate",
            Self::Rejected => "rejected",
        }
    }
}

/// Fixed-size, zero-allocation counters for control-plane TX bytes/packets and flooded RX frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlPlaneCounters {
    pub tx_bytes: [[u64; 2]; ControlFrameKind::COUNT],
    pub tx_packets: [[u64; 2]; ControlFrameKind::COUNT],
    pub rx_frames: [[u64; 3]; ControlFrameKind::COUNT],
}

impl ControlPlaneCounters {
    #[inline]
    pub fn record_tx(
        &mut self,
        kind: ControlFrameKind,
        path: ControlTxPath,
        udp_payload_bytes: usize,
    ) {
        let k = kind as usize;
        let p = path as usize;
        self.tx_bytes[k][p] = self.tx_bytes[k][p].saturating_add(udp_payload_bytes as u64);
        self.tx_packets[k][p] = self.tx_packets[k][p].saturating_add(1);
    }

    #[inline]
    pub fn record_tx_wire(&mut self, wire: &[u8], path: ControlTxPath, sent_bytes: usize) {
        if let Some(kind) = ControlFrameKind::from_wire_frame(wire) {
            self.record_tx(kind, path, sent_bytes);
        }
    }

    #[inline]
    pub fn record_rx(&mut self, kind: ControlFrameKind, result: ControlRxResult) {
        let k = kind as usize;
        let r = result as usize;
        self.rx_frames[k][r] = self.rx_frames[k][r].saturating_add(1);
    }
}

/// Fixed labels for the 6 control-plane flood databases (`te_flood_db_*` metrics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum FloodDbKind {
    EdgeLsa = 0,
    EdgeTransport = 1,
    EdgeAttr = 2,
    FlexAdvert = 3,
    WgObserve = 4,
    WgPunch = 5,
}

impl FloodDbKind {
    pub const COUNT: usize = 6;
    pub const ALL: [Self; Self::COUNT] = [
        Self::EdgeLsa,
        Self::EdgeTransport,
        Self::EdgeAttr,
        Self::FlexAdvert,
        Self::WgObserve,
        Self::WgPunch,
    ];

    #[inline]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::EdgeLsa => "edge_lsa",
            Self::EdgeTransport => "edge_transport",
            Self::EdgeAttr => "edge_attr",
            Self::FlexAdvert => "flex_advert",
            Self::WgObserve => "wg_observe",
            Self::WgPunch => "wg_punch",
        }
    }
}

/// Snapshot of live entries, replay-version map size, evictions, and rejects for one flood DB.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FloodDbStat {
    pub entries: usize,
    pub versions: usize,
    pub evictions_silence: u64,
    pub evictions_capacity: u64,
    pub rejects_duplicate: u64,
    pub rejects_older: u64,
    pub rejects_capacity: u64,
}

impl FloodDbStat {
    pub fn from_flood_db<K: Ord + Clone, V>(db: &veer_common::FloodDb<K, V>) -> Self {
        Self {
            entries: db.len(),
            versions: db.versions_len(),
            evictions_silence: db.evictions_silence,
            evictions_capacity: db.evictions_capacity,
            rejects_duplicate: db.rejects_duplicate,
            rejects_older: db.rejects_older,
            rejects_capacity: db.rejects_capacity,
        }
    }
}

/// Fixed-cardinality origination counts, suppression counts, and active backoff intervals (v0.5.0 PR 2).
/// Emits exactly 14 + 3 + 3 = 20 Prometheus series independent of cluster size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OriginationCounters {
    // edge_lsa (8 reasons)
    pub lsa_refresh: u64,
    pub lsa_delta: u64,
    pub lsa_urgent_down: u64,
    pub lsa_urgent_delay: u64,
    pub lsa_topology: u64,
    pub lsa_attr_gen: u64,
    pub lsa_mtu_decrease: u64,
    pub lsa_relay_health: u64,
    // edge_transport (5 reasons)
    pub tx_refresh: u64,
    pub tx_delta: u64,
    pub tx_urgent_down: u64,
    pub tx_state: u64,
    pub tx_topology: u64,
    // edge_attr (2 reasons)
    pub attr_refresh: u64,
    pub attr_quant: u64,
    // suppressed (3 kinds)
    pub suppressed_lsa: u64,
    pub suppressed_tx: u64,
    pub suppressed_attr: u64,
    // active limiter interval_ms (3 kinds)
    pub interval_ms_lsa: u64,
    pub interval_ms_tx: u64,
    pub interval_ms_attr: u64,
}

/// Fixed-cardinality relay decision counters (`te_flood_relay_frames_total{kind,decision}`,
/// plus H15 `te_relay_memo_total{result="hit|miss"}`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayCounters {
    pub frames: [[u64; 5]; ControlFrameKind::COUNT],
    pub memo_hits: u64,
    pub memo_misses: u64,
}

impl RelayCounters {
    #[inline]
    pub fn record(&mut self, kind: ControlFrameKind, decision_idx: usize) {
        let k = kind as usize;
        if decision_idx < 5 {
            self.frames[k][decision_idx] = self.frames[k][decision_idx].saturating_add(1);
        }
    }

    #[inline]
    pub fn record_memo(&mut self, hit: bool) {
        if hit {
            self.memo_hits = self.memo_hits.saturating_add(1);
        } else {
            self.memo_misses = self.memo_misses.saturating_add(1);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AgentExtraCounters {
    pub verify_errors: u64,
    pub apply_errors: u64,
    pub rx_drops: u64,
    pub ebpf_read_errors: u64,
    /// 1 while the Apply-mode SID LPM map is unavailable or needs synchronization.
    pub ebpf_sid_filter_degraded: bool,
    pub locator_repair_errors: u64,
    pub event_ship_ok: u64,
    pub event_ship_errors: u64,
    pub event_ship_drops: u64,
    pub event_log_errors: u64,
    pub start_time_unix_s: u64,
    pub heartbeat_unix_ms: u64,
    pub write_commits: u64,
    pub write_rejects: std::collections::BTreeMap<String, u64>,
    pub sbfd: Vec<SbfdMetricsSnapshot>,
    pub timings_us: SecTickTimingsUs,
    pub reactor_max_stall_us: u64,
    pub lsa_encode_errors: u64,
    pub sbfd_stall_skips: u64,
    pub compute_offload_drops: u64,
    pub prometheus_local_edges_only: bool,
    /// Stage 6A shadow-mode risk scores `((src, dst), score in 0..=1)`. Logged only; never enters SPF.
    pub shadow_risk_scores: Vec<((u16, u16), f64)>,
    /// Stage 6B failed Flex-Algo netlink operations.
    pub flex_dataplane_errors: u64,
    /// WireGuard NAT traversal counters.
    pub wg_punch_attempts: u64,
    pub wg_punch_success: u64,
    pub wg_endpoint_updates: u64,
    pub wg_netlink_errors: u64,
    /// Effective immutable execution mode (`0=observe`, `1=simulate`, `2=apply`).
    pub execution_mode_val: u8,
    /// Defense-in-depth firewall counter (must remain 0 in Observe/Simulate modes).
    pub write_blocked_total: u64,
    /// Control-plane TX bytes/packets and flooded RX frame instrumentation (v0.5.0).
    pub control: ControlPlaneCounters,
    /// Flood database entry, version-map, eviction, and reject telemetry (v0.5.0).
    pub flood_dbs: [FloodDbStat; FloodDbKind::COUNT],
    /// Origination counts, suppression counts, and active limiter intervals (v0.5.0 PR 2).
    pub origination: OriginationCounters,
    /// Unified flood relay decision telemetry (v0.5.0 PR 3).
    pub relay: RelayCounters,
    /// `veer/v3` Ed25519/X25519 identity verification counters (`O5`, v0.6.0 + `W5 #5`, v0.7.0).
    pub identity_verify: veer_common::IdentityVerifyCounters,
    /// Active transmit wire epoch (`v2` or `v3`, `O5`, v0.6.0).
    pub active_wire_epoch: veer_common::ActiveWireEpoch,
    /// Active verified `registry.toml` generation (0 when identity mode is off, `W5 #6`).
    pub identity_registry_generation: u64,
    /// Successful `SIGHUP` registry reloads (including idempotent identical reloads, `W5 #6`).
    pub identity_registry_reloads_ok: u64,
    /// `SIGHUP` registry reloads rejected by anti-rollback generation floor (`W5 #6`).
    pub identity_registry_reloads_rollback_rejected: u64,
    /// `SIGHUP` registry reloads rejected due to IO/parse/signature errors (`W5 #6`).
    pub identity_registry_reloads_invalid: u64,
    /// Cumulative H17 pin-to-unpin transitions across all adjacencies (`W5 #3`).
    pub probe_adaptive_pin_flaps_total: u64,
    /// Targeted single-origin ranged CSNP `[o, o]` repair requests transmitted (`W5 #2`).
    pub structure_csnp_requests_total: u64,
    /// Multi-path slot-1 S-BFD reflector replies transmitted (`PR 3b` R1).
    pub sbfd_reflector_multi_replies_total: u64,
    /// Non-empty `recvmmsg` batches processed by the S-BFD reflector (`H16` PR 8b, 1 series).
    pub sbfd_reflector_batches_total: u64,
    /// First-arriving S-BFD reply leg counts across all sessions (`PR 3b` R1).
    pub sbfd_reply_first_leg_legacy: u64,
    pub sbfd_reply_first_leg_primary: u64,
    pub sbfd_reply_first_leg_backup: u64,
    /// S-BFD failovers triggered inside the bounded late-arm window (`PR 3b` R2).
    pub sbfd_late_arm_failovers_total: u64,
    /// `veer-pqk/1` hybrid PQ WireGuard PSK rotation telemetry (`v0.7.0` Wave 2 PR 5, 10 series).
    pub pqk: crate::pqk::PqkMetrics,
    /// `veer/v3` point-to-point pair-MAC verification key counters (`v0.7.0` Wave 2 PR 6, 3 series).
    pub identity_pair_mac: veer_common::PairMacCounters,
    /// Active assigned slots in `oif_slot_by_ifindex` (`0..=255`, `v0.7.0` Wave 3 PR 7, 1 series).
    pub ebpf_oif_slots_assigned: u64,
    /// H12: Quiet pairs downweighted by Cauchy/Huber IRLS in the latest gauge solve (`v0.7.0` PR 8, 1 series).
    pub gauge_robust_downweighted_pairs: u64,
    /// H13: Local outgoing edges compensated for self-load (`u >= 0.7`) in re-optimization (`v0.7.0` PR 8, 1 series).
    pub cspf_self_load_compensated_edges: u64,
    /// H14: Policies currently frozen by a scoped negative-cycle set `C` (`v0.7.0` PR 8, 1 series).
    pub gauge_scoped_freeze_policies: u64,
    /// H20: Cumulative committed installs bridged by confirm-set hysteresis (`v0.7.0` PR 8, 1 series).
    pub cspf_confirm_set_installs_total: u64,
    /// Wave 4 PR 10: Route C L2 E-Line constant-cardinality telemetry (7 series total).
    pub l2: crate::l2_runtime::L2MetricsCounters,
    /// Fixed-cardinality switch install and detection timing histograms.
    pub switch_histograms: veer_common::SwitchTimingHistograms,
}
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Serialize)]
pub struct PolicyPathSnapshot {
    pub name: String,
    pub endpoint: u16,
    pub color: u8,
    pub table_id: u32,
    pub dst_prefix: String,
    pub backend: String,
    pub active_hops: Vec<u16>,
    pub backup_hops: Vec<u16>,
    pub active_cost_ms: f64,
    pub route_mtu: u32,
    pub inner_mtu: u16,
    pub summary: String,
    pub switches: u64,
    pub runtime_switches: u64,
    pub frozen: bool,
    pub degraded: bool,
    pub in_sync: bool,
    pub using_backup: bool,
}

/// P1-6 / O3: Raw immutable snapshot published by `sec_tick` in O(1) with Arc-shared collections.
#[derive(Debug, Clone)]
pub struct ApiSnapshot {
    pub generation: u64,
    pub events_gen: u64,
    pub telemetry: TelemetrySnapshot,
    pub paths: Vec<PolicyPathSnapshot>,
    pub events: Arc<[TeEvent]>,
    pub extra: AgentExtraCounters,
    pub ebpf: Option<EbpfMetricsSnapshot>,
    pub coords: Arc<std::collections::BTreeMap<String, [f64; 2]>>,
    pub flex_algos: Arc<Vec<FlexAlgoStatusSnapshot>>,
    pub wg_peers: Arc<Vec<WgPeerStatusSnapshot>>,
    pub plan: PlanSnapshot,
    pub l2: L2ApiSnapshot,
}

impl Default for ApiSnapshot {
    fn default() -> Self {
        Self {
            generation: 0,
            events_gen: 0,
            telemetry: TelemetrySnapshot::default(),
            paths: Vec::new(),
            events: Arc::from([]),
            extra: AgentExtraCounters::default(),
            ebpf: None,
            coords: Arc::new(std::collections::BTreeMap::new()),
            flex_algos: Arc::new(Vec::new()),
            wg_peers: Arc::new(Vec::new()),
            plan: PlanSnapshot::default(),
            l2: L2ApiSnapshot::default(),
        }
    }
}

/// O3 Step 2: Chunk size (64 KiB) for chunked `/metrics` rope rendering so huge N=100+ scrapes
/// never allocate a single multi-megabyte contiguous `String`.
pub const METRICS_CHUNK_SIZE: usize = 64 * 1024;

/// O3 Step 2: Immutable 64 KiB chunk rope cached by `LazyApiCache` for large response bodies.
#[derive(Debug, Clone, Default)]
pub struct RenderedBody {
    pub chunks: Vec<Box<[u8]>>,
    pub len: usize,
}

impl RenderedBody {
    #[cfg(test)]
    pub fn to_string_concat(&self) -> String {
        let mut out = Vec::with_capacity(self.len);
        for c in &self.chunks {
            out.extend_from_slice(c);
        }
        String::from_utf8(out).expect("rendered body must be valid UTF-8")
    }
}

struct ChunkRopeWriter {
    chunks: Vec<Box<[u8]>>,
    cur: Vec<u8>,
    len: usize,
}

impl ChunkRopeWriter {
    fn new() -> Self {
        Self {
            chunks: Vec::new(),
            cur: Vec::with_capacity(METRICS_CHUNK_SIZE),
            len: 0,
        }
    }

    fn push_bytes(&mut self, mut rem: &[u8]) {
        self.len += rem.len();
        while !rem.is_empty() {
            let space = METRICS_CHUNK_SIZE - self.cur.len();
            if rem.len() < space {
                self.cur.extend_from_slice(rem);
                break;
            }
            let (head, tail) = rem.split_at(space);
            self.cur.extend_from_slice(head);
            let full = std::mem::replace(&mut self.cur, Vec::with_capacity(METRICS_CHUNK_SIZE));
            self.chunks.push(full.into_boxed_slice());
            rem = tail;
        }
    }

    fn finish(mut self) -> RenderedBody {
        if !self.cur.is_empty() {
            self.chunks.push(self.cur.into_boxed_slice());
        }
        RenderedBody {
            chunks: self.chunks,
            len: self.len,
        }
    }
}

impl std::fmt::Write for ChunkRopeWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_bytes(s.as_bytes());
        Ok(())
    }
}

impl std::io::Write for ChunkRopeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.push_bytes(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// P1-6 / O3 Step 2: Generation-keyed lazy response cache storing `/metrics`, `/v1/graph`,
/// `/v1/geomap` and `/v1/l2` as 64 KiB chunk ropes (`Arc<RenderedBody>`) and remaining endpoints
/// as `Arc<String>`,
/// evicting stale buffers immediately on `publish()` so peak `VmHWM` stays tightly bounded.
#[derive(Default)]
pub struct LazyApiCache {
    snapshot: Arc<ApiSnapshot>,
    metrics: Option<(u64, Arc<RenderedBody>)>,
    graph: Option<(u64, Arc<RenderedBody>)>,
    geomap: Option<(u64, Arc<RenderedBody>)>,
    paths: Option<(u64, Arc<String>)>,
    events: Option<(u64, Arc<String>)>,
    flex: Option<(u64, Arc<String>)>,
    wg: Option<(u64, Arc<String>)>,
    plan: Option<(u64, Arc<String>)>,
    l2: Option<(u64, Arc<RenderedBody>)>,
    pub render_count: u64,
}

impl LazyApiCache {
    pub fn publish(&mut self, mut snap: ApiSnapshot) {
        let prev_events_gen = self.snapshot.events_gen;
        snap.generation = self.snapshot.generation.wrapping_add(1);
        let events_changed = snap.events_gen != prev_events_gen;
        self.snapshot = Arc::new(snap);
        // Evict stale rendered buffers immediately so transient VmHWM does not retain
        // old generations alongside newly published snapshots.
        self.metrics = None;
        self.graph = None;
        self.geomap = None;
        self.paths = None;
        self.flex = None;
        self.wg = None;
        self.plan = None;
        self.l2 = None;
        if events_changed {
            self.events = None;
        }
    }

    #[cfg(test)]
    fn get_sync(&mut self, ep: ApiEndpoint) -> Arc<String> {
        match self.take_stale_for_render(ep) {
            Ok(hit) => hit,
            Err((gen_id, snap, cap_hint)) => {
                let s = render_endpoint_sync(&snap, ep, cap_hint);
                self.store_rendered(ep, gen_id, Arc::clone(&s));
                s
            }
        }
    }

    #[cfg(test)]
    pub fn get_metrics(&mut self) -> Arc<String> {
        let rope = match self.take_stale_metrics_for_render() {
            Ok(hit) => hit,
            Err((gen_id, snap)) => {
                let r = Arc::new(render_metrics_rope(&snap));
                self.store_rendered_metrics(gen_id, Arc::clone(&r));
                r
            }
        };
        Arc::new(rope.to_string_concat())
    }

    #[cfg(test)]
    pub fn get_flex(&mut self) -> Arc<String> {
        self.get_sync(ApiEndpoint::Flex)
    }

    #[cfg(test)]
    pub fn get_wg(&mut self) -> Arc<String> {
        self.get_sync(ApiEndpoint::Wg)
    }

    #[cfg(test)]
    pub fn get_plan(&mut self) -> Arc<String> {
        self.get_sync(ApiEndpoint::Plan)
    }

    #[cfg(test)]
    fn get_rope(&mut self, ep: RopeEndpoint) -> Arc<RenderedBody> {
        match self.take_stale_rope_for_render(ep) {
            Ok(hit) => hit,
            Err((gen_id, snap)) => {
                let r = Arc::new(render_rope(&snap, ep));
                self.store_rendered_rope(ep, gen_id, Arc::clone(&r));
                r
            }
        }
    }

    /// Lock-free read-side cache lookup for chunked `/metrics`.
    pub fn try_get_cached_metrics(&self) -> Option<Arc<RenderedBody>> {
        if let Some((cg, ref body)) = self.metrics {
            if cg == self.snapshot.generation {
                return Some(Arc::clone(body));
            }
        }
        None
    }

    /// O3 Step 2: Drops stale cached `/metrics` rope before off-thread render.
    pub fn take_stale_metrics_for_render(
        &mut self,
    ) -> Result<Arc<RenderedBody>, (u64, Arc<ApiSnapshot>)> {
        let target_gen = self.snapshot.generation;
        if let Some((cg, ref body)) = self.metrics {
            if cg == target_gen {
                return Ok(Arc::clone(body));
            }
        }
        let _ = self.metrics.take();
        Err((target_gen, Arc::clone(&self.snapshot)))
    }

    pub fn store_rendered_metrics(&mut self, gen_id: u64, rendered: Arc<RenderedBody>) {
        if self.snapshot.generation != gen_id {
            return;
        }
        self.metrics = Some((gen_id, rendered));
        self.render_count += 1;
    }

    fn rope_slot_mut(&mut self, ep: RopeEndpoint) -> &mut Option<(u64, Arc<RenderedBody>)> {
        match ep {
            RopeEndpoint::Graph => &mut self.graph,
            RopeEndpoint::Geomap => &mut self.geomap,
            RopeEndpoint::L2 => &mut self.l2,
        }
    }

    /// Lock-free read-side cache lookup for the chunked JSON endpoints.
    pub fn try_get_cached_rope(&self, ep: RopeEndpoint) -> Option<Arc<RenderedBody>> {
        let slot = match ep {
            RopeEndpoint::Graph => &self.graph,
            RopeEndpoint::Geomap => &self.geomap,
            RopeEndpoint::L2 => &self.l2,
        };
        match slot {
            Some((cg, body)) if *cg == self.snapshot.generation => Some(Arc::clone(body)),
            _ => None,
        }
    }

    /// Drops a stale cached JSON rope before off-thread chunked render.
    pub fn take_stale_rope_for_render(
        &mut self,
        ep: RopeEndpoint,
    ) -> Result<Arc<RenderedBody>, (u64, Arc<ApiSnapshot>)> {
        if let Some(hit) = self.try_get_cached_rope(ep) {
            return Ok(hit);
        }
        let _ = self.rope_slot_mut(ep).take();
        Err((self.snapshot.generation, Arc::clone(&self.snapshot)))
    }

    /// Stores a rendered JSON rope when small (`<= 256 KiB`, Gate W4 P2-2: larger bodies are not
    /// pinned in memory, bounding transient VmHWM even at 1,792 L2 PWs).
    pub fn store_rendered_rope(
        &mut self,
        ep: RopeEndpoint,
        gen_id: u64,
        rendered: Arc<RenderedBody>,
    ) {
        if self.snapshot.generation != gen_id {
            return;
        }
        self.render_count += 1;
        if rendered.len <= 262_144 {
            *self.rope_slot_mut(ep) = Some((gen_id, rendered));
        }
    }

    /// Lock-free read-side cache lookup (fast path on cache hit) for JSON/NDJSON endpoints.
    pub fn try_get_cached(&self, ep: ApiEndpoint) -> Option<Arc<String>> {
        let target_gen = match ep {
            ApiEndpoint::Events => self.snapshot.events_gen,
            _ => self.snapshot.generation,
        };
        let slot = match ep {
            ApiEndpoint::Paths => &self.paths,
            ApiEndpoint::Events => &self.events,
            ApiEndpoint::Flex => &self.flex,
            ApiEndpoint::Wg => &self.wg,
            ApiEndpoint::Plan => &self.plan,
        };
        if let Some((cg, ref s)) = *slot {
            if cg == target_gen {
                return Some(Arc::clone(s));
            }
        }
        None
    }

    /// O3: On cache miss, drops any stale cached `Arc<String>` BEFORE returning the snapshot
    /// and pre-sizing hint so render peak holds at most one rendered buffer instead of three.
    pub fn take_stale_for_render(
        &mut self,
        ep: ApiEndpoint,
    ) -> Result<Arc<String>, (u64, Arc<ApiSnapshot>, usize)> {
        let target_gen = match ep {
            ApiEndpoint::Events => self.snapshot.events_gen,
            _ => self.snapshot.generation,
        };
        let slot = match ep {
            ApiEndpoint::Paths => &mut self.paths,
            ApiEndpoint::Events => &mut self.events,
            ApiEndpoint::Flex => &mut self.flex,
            ApiEndpoint::Wg => &mut self.wg,
            ApiEndpoint::Plan => &mut self.plan,
        };
        if let Some((cg, ref s)) = *slot {
            if cg == target_gen {
                return Ok(Arc::clone(s));
            }
        }
        let prev_len = slot.take().map(|(_, old)| old.len()).unwrap_or(0);
        let cap_hint = prev_len.saturating_add(prev_len / 8).max(4096);
        Err((target_gen, Arc::clone(&self.snapshot), cap_hint))
    }

    /// Stores an off-reactor rendered payload if the generation still matches.
    pub fn store_rendered(&mut self, ep: ApiEndpoint, gen_id: u64, rendered: Arc<String>) {
        let cur_gen = match ep {
            ApiEndpoint::Events => self.snapshot.events_gen,
            _ => self.snapshot.generation,
        };
        if cur_gen != gen_id {
            return;
        }
        let slot = match ep {
            ApiEndpoint::Paths => &mut self.paths,
            ApiEndpoint::Events => &mut self.events,
            ApiEndpoint::Flex => &mut self.flex,
            ApiEndpoint::Wg => &mut self.wg,
            ApiEndpoint::Plan => &mut self.plan,
        };
        *slot = Some((gen_id, rendered));
        self.render_count += 1;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiEndpoint {
    Paths,
    Events,
    Flex,
    Wg,
    Plan,
}

/// JSON endpoints rendered and cached as chunk ropes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RopeEndpoint {
    Graph,
    Geomap,
    L2,
}

fn render_endpoint_sync(snap: &ApiSnapshot, ep: ApiEndpoint, cap_hint: usize) -> Arc<String> {
    let s = match ep {
        ApiEndpoint::Paths => {
            serde_json::to_string(&snap.paths).unwrap_or_else(|_| "[]".to_string())
        }
        ApiEndpoint::Events => {
            let mut buf = String::with_capacity(cap_hint.min(65_536));
            for ev in snap.events.iter() {
                if let Ok(line) = serde_json::to_string(ev) {
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }
            buf
        }
        ApiEndpoint::Flex => {
            serde_json::to_string(&*snap.flex_algos).unwrap_or_else(|_| "[]".to_string())
        }
        ApiEndpoint::Wg => {
            serde_json::to_string(&*snap.wg_peers).unwrap_or_else(|_| "[]".to_string())
        }
        ApiEndpoint::Plan => {
            serde_json::to_string_pretty(&snap.plan).unwrap_or_else(|_| "{}".to_string())
        }
    };
    Arc::new(s)
}

/// O3 Step 2: Renders `/metrics` into a 64 KiB chunk rope off the reactor thread.
async fn get_metrics_offthread(
    cache: &Arc<RwLock<LazyApiCache>>,
) -> Result<Arc<RenderedBody>, &'static str> {
    if let Some(hit) = cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .try_get_cached_metrics()
    {
        return Ok(hit);
    }
    let (gen_id, snap) = match cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .take_stale_metrics_for_render()
    {
        Ok(hit) => return Ok(hit),
        Err(miss) => miss,
    };
    let rendered = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || Arc::new(render_metrics_rope(&snap))),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return Err("render_join_error"),
        Err(_) => return Err("render_timeout"),
    };
    cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .store_rendered_metrics(gen_id, Arc::clone(&rendered));
    Ok(rendered)
}

/// Streams a JSON endpoint into a 64 KiB chunk rope off the reactor thread (no contiguous
/// `Vec` doubling on large meshes or L2 sets).
async fn get_rope_offthread(
    cache: &Arc<RwLock<LazyApiCache>>,
    ep: RopeEndpoint,
) -> Result<Arc<RenderedBody>, &'static str> {
    if let Some(hit) = cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .try_get_cached_rope(ep)
    {
        return Ok(hit);
    }
    let (gen_id, snap) = match cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .take_stale_rope_for_render(ep)
    {
        Ok(hit) => return Ok(hit),
        Err(miss) => miss,
    };
    let rendered = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || Arc::new(render_rope(&snap, ep))),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return Err("render_join_error"),
        Err(_) => return Err("render_timeout"),
    };
    cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .store_rendered_rope(ep, gen_id, Arc::clone(&rendered));
    Ok(rendered)
}

/// O3 Step 2: Runs untrusted `POST /v1/policies?dry_run=1` JSON parsing & rendering off the
/// `current_thread` reactor via `spawn_blocking` (bounded by `max_blocking_threads(2)`).
async fn run_dry_run_offthread(
    guard: Arc<PolicyGuard>,
    auth_header: Option<String>,
    req_body: String,
    now_mono_s: u64,
) -> (&'static str, String) {
    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            match guard.dry_run(auth_header.as_deref(), &req_body, now_mono_s) {
                Ok(j) => ("200 OK", j),
                Err(e) => (e.status, e.to_json()),
            }
        }),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => (
            "503 Service Unavailable",
            "{\"error\":\"dry_run_join_error\"}".to_string(),
        ),
        Err(_) => (
            "503 Service Unavailable",
            "{\"error\":\"dry_run_timeout\"}".to_string(),
        ),
    }
}

/// Renders an API/Prometheus endpoint off the `current_thread` reactor and outside the `RwLock`
/// write lock so heavy scrapes on CPU-throttled VMs never stall `sec_tick` or `probe_tick`.
/// Returns `Err` (503) on timeout or blocking-pool join failure instead of an empty 200 OK.
async fn get_rendered_offthread(
    cache: &Arc<RwLock<LazyApiCache>>,
    ep: ApiEndpoint,
) -> Result<Arc<String>, &'static str> {
    if let Some(hit) = cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .try_get_cached(ep)
    {
        return Ok(hit);
    }
    let (gen_id, snap, cap_hint) = match cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .take_stale_for_render(ep)
    {
        Ok(hit) => return Ok(hit),
        Err(miss) => miss,
    };
    let rendered = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || render_endpoint_sync(&snap, ep, cap_hint)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return Err("render_join_error"),
        Err(_) => return Err("render_timeout"),
    };
    cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .store_rendered(ep, gen_id, Arc::clone(&rendered));
    Ok(rendered)
}

#[derive(Serialize)]
struct GeomapNode {
    id: u16,
    name: String,
    lat: Option<f64>,
    lon: Option<f64>,
}

#[derive(Serialize)]
struct GeomapEdge {
    source: u16,
    target: u16,
    src_lat: Option<f64>,
    src_lon: Option<f64>,
    dst_lat: Option<f64>,
    dst_lon: Option<f64>,
    delay_ms: f64,
    jitter_ms: f64,
    loss_long: f64,
    capacity_mbps: f64,
    residual_mbps: f64,
    link_down: bool,
}

#[derive(Serialize)]
struct GeomapActiveRoute<'a> {
    policy: &'a str,
    color: u8,
    hops: &'a [u16],
    sid_stack: &'a str,
    cost_ms: f64,
    using_backup: bool,
}

#[derive(Serialize)]
struct GeomapRoutePoint<'a> {
    policy: &'a str,
    color: u8,
    seq: usize,
    node_id: u16,
    lat: Option<f64>,
    lon: Option<f64>,
    sid_stack: &'a str,
}

#[derive(Serialize)]
struct GeomapFrame<'a> {
    headend: u16,
    nodes: Vec<GeomapNode>,
    edges: GeomapEdges<'a>,
    active_routes: Vec<GeomapActiveRoute<'a>>,
    route_points: GeomapRoutePoints<'a>,
}

fn coord_opt(
    coords: &std::collections::BTreeMap<u16, [f64; 2]>,
    id: u16,
) -> (Option<f64>, Option<f64>) {
    match coords.get(&id) {
        Some(&[la, lo]) => (Some(la), Some(lo)),
        None => (None, None),
    }
}

/// Edge and route-point rows are produced during serialization: collecting them first would
/// rebuild the large contiguous buffers the chunk rope avoids.
struct GeomapEdges<'a> {
    solution: Option<&'a GaugeSolution>,
    coords: &'a std::collections::BTreeMap<u16, [f64; 2]>,
}

impl Serialize for GeomapEdges<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.solution.into_iter().flat_map(|sol| &sol.edges).map(
            |(k, e)| {
                let (src_lat, src_lon) = coord_opt(self.coords, k.src.get());
                let (dst_lat, dst_lon) = coord_opt(self.coords, k.dst.get());
                GeomapEdge {
                    source: k.src.get(),
                    target: k.dst.get(),
                    src_lat,
                    src_lon,
                    dst_lat,
                    dst_lon,
                    delay_ms: e.delay_ms,
                    jitter_ms: e.jitter_ms,
                    loss_long: e.loss_long,
                    capacity_mbps: e.capacity_mbps,
                    residual_mbps: e.residual_mbps,
                    link_down: e.link_down,
                }
            },
        ))
    }
}

struct GeomapRoutePoints<'a> {
    paths: &'a [PolicyPathSnapshot],
    coords: &'a std::collections::BTreeMap<u16, [f64; 2]>,
}

impl Serialize for GeomapRoutePoints<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.paths.iter().flat_map(|p| {
            p.active_hops.iter().enumerate().map(move |(seq, &hop)| {
                let (lat, lon) = coord_opt(self.coords, hop);
                GeomapRoutePoint {
                    policy: &p.name,
                    color: p.color,
                    seq,
                    node_id: hop,
                    lat,
                    lon,
                    sid_stack: &p.summary,
                }
            })
        }))
    }
}

#[cfg(test)]
fn build_geomap_json(
    telemetry: &TelemetrySnapshot,
    paths: &[PolicyPathSnapshot],
    coords: &std::collections::BTreeMap<String, [f64; 2]>,
) -> String {
    let mut out = Vec::new();
    write_geomap_json(telemetry, paths, coords, &mut out).expect("serialize geomap");
    String::from_utf8(out).expect("geomap JSON is UTF-8")
}

fn write_geomap_json(
    telemetry: &TelemetrySnapshot,
    paths: &[PolicyPathSnapshot],
    coords: &std::collections::BTreeMap<String, [f64; 2]>,
    out: &mut impl std::io::Write,
) -> serde_json::Result<()> {
    // Normalize coordinate keys as u16 so "01" / "+1" match NodeId(1) (Mythos M2).
    let mut norm_coords: std::collections::BTreeMap<u16, [f64; 2]> =
        std::collections::BTreeMap::new();
    for (k, &v) in coords {
        if let Ok(id) = k.parse::<u16>() {
            norm_coords.insert(id, v);
        }
    }
    // Include ALL nodes seen in node_names OR in edges (fixes missing remote nodes like KIX - Mythos M2).
    let mut all_ids: std::collections::BTreeMap<u16, String> = std::collections::BTreeMap::new();
    for (nid, name) in &telemetry.node_names {
        all_ids.insert(nid.get(), name.clone());
    }
    if let Some(ref sol) = telemetry.solution {
        for k in sol.edges.keys() {
            all_ids
                .entry(k.src.get())
                .or_insert_with(|| format!("node-{}", k.src.get()));
            all_ids
                .entry(k.dst.get())
                .or_insert_with(|| format!("node-{}", k.dst.get()));
        }
    }
    let nodes: Vec<GeomapNode> = all_ids
        .into_iter()
        .map(|(id, name)| {
            let (lat, lon) = coord_opt(&norm_coords, id);
            GeomapNode { id, name, lat, lon }
        })
        .collect();

    let active_routes: Vec<GeomapActiveRoute<'_>> = paths
        .iter()
        .map(|p| GeomapActiveRoute {
            policy: &p.name,
            color: p.color,
            hops: &p.active_hops,
            sid_stack: &p.summary,
            cost_ms: p.active_cost_ms,
            using_backup: p.using_backup,
        })
        .collect();
    serde_json::to_writer(
        out,
        &GeomapFrame {
            headend: telemetry.node_id,
            nodes,
            edges: GeomapEdges {
                solution: telemetry.solution.as_deref(),
                coords: &norm_coords,
            },
            active_routes,
            route_points: GeomapRoutePoints {
                paths,
                coords: &norm_coords,
            },
        },
    )
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn render_switch_timing_histogram(
    out: &mut (impl std::fmt::Write + ?Sized),
    name: &str,
    help: &str,
    histogram: &veer_common::switch_metrics::SwitchTimingHistogram,
) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} histogram");
    for (label, count) in veer_common::switch_metrics::SWITCH_TIMING_BUCKET_LABELS
        .iter()
        .zip(histogram.buckets)
    {
        let _ = writeln!(out, "{name}_bucket{{le=\"{label}\"}} {count}");
    }
    let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", histogram.count);
    let _ = writeln!(out, "{name}_sum {}", histogram.sum_seconds);
    let _ = writeln!(out, "{name}_count {}", histogram.count);
}

#[derive(Debug, Clone, Default)]
pub struct EbpfMetricsSnapshot {
    pub color_stats: ColorStatsSnapshot,
    pub oif_named: Vec<(String, u32, u64, u64)>,
    pub end_bpf: Option<EndBpfStats>,
}

fn mono_secs_since_boot() -> u64 {
    static BOOT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BOOT.get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

#[cfg(test)]
fn render_metrics_only(snap: &ApiSnapshot) -> String {
    render_metrics_with_capacity(snap, 4096)
}

#[cfg(test)]
fn render_metrics_with_capacity(snap: &ApiSnapshot, cap_hint: usize) -> String {
    let mut out = String::with_capacity(cap_hint.max(4096));
    render_metrics_to(snap, &mut out);
    out
}

pub fn render_metrics_rope(snap: &ApiSnapshot) -> RenderedBody {
    let mut w = ChunkRopeWriter::new();
    render_metrics_to(snap, &mut w);
    w.finish()
}

fn render_rope(snap: &ApiSnapshot, ep: RopeEndpoint) -> RenderedBody {
    let mut w = ChunkRopeWriter::new();
    let ok = match ep {
        RopeEndpoint::Graph => render_graph_json_to(&snap.telemetry, &mut w).is_ok(),
        RopeEndpoint::Geomap => {
            write_geomap_json(&snap.telemetry, &snap.paths, &snap.coords, &mut w).is_ok()
        }
        // /v1/l2 is pretty-printed on the wire.
        RopeEndpoint::L2 => serde_json::to_writer_pretty(&mut w, &snap.l2).is_ok(),
    };
    if !ok {
        let mut fallback = ChunkRopeWriter::new();
        fallback.push_bytes(b"{}");
        return fallback.finish();
    }
    w.finish()
}

fn render_metrics_to(snap: &ApiSnapshot, out: &mut dyn std::fmt::Write) {
    render_prometheus_scoped_to(&snap.telemetry, snap.extra.prometheus_local_edges_only, out);
    render_metrics_tail(snap, out);
}

#[cfg(test)]
fn render_metrics_to_with_rss(snap: &ApiSnapshot, rss: u64, out: &mut dyn std::fmt::Write) {
    render_prometheus_scoped_to_with_rss(
        &snap.telemetry,
        snap.extra.prometheus_local_edges_only,
        rss,
        out,
    );
    render_metrics_tail(snap, out);
}

fn render_metrics_tail(snap: &ApiSnapshot, out: &mut dyn std::fmt::Write) {
    let extra = &snap.extra;
    let paths = &snap.paths;
    let telemetry = &snap.telemetry;
    let _ = writeln!(out, "# HELP te_execution_mode Effective immutable execution mode (0=observe, 1=simulate, 2=apply).\n# TYPE te_execution_mode gauge\nte_execution_mode {}", extra.execution_mode_val);
    let _ = writeln!(out, "# HELP te_write_blocked_total Dataplane mutations intercepted by the write firewall (invariant: 0 in Observe/Simulate).\n# TYPE te_write_blocked_total counter\nte_write_blocked_total {}", extra.write_blocked_total);
    let _ = writeln!(out, "# HELP te_dataplane_verify_errors_total Failed netlink read-back verifications.\n# TYPE te_dataplane_verify_errors_total counter\nte_dataplane_verify_errors_total {}", extra.verify_errors);
    let _ = writeln!(out, "# HELP te_dataplane_apply_errors_total Failed netlink route install attempts.\n# TYPE te_dataplane_apply_errors_total counter\nte_dataplane_apply_errors_total {}", extra.apply_errors);
    let _ = writeln!(out, "# HELP te_rx_channel_drops_total Probe/LSA packets dropped due to full internal channel.\n# TYPE te_rx_channel_drops_total counter\nte_rx_channel_drops_total {}", extra.rx_drops);
    let _ = writeln!(out, "# HELP te_ebpf_read_errors_total Failed pinned BPF map reads.\n# TYPE te_ebpf_read_errors_total counter\nte_ebpf_read_errors_total {}", extra.ebpf_read_errors);
    let _ = writeln!(out, "# HELP te_ebpf_sid_filter_degraded Tenant filter (SID prefixes and tunnel policy) does not match the configuration (1=degraded).\n# TYPE te_ebpf_sid_filter_degraded gauge\nte_ebpf_sid_filter_degraded {}", u8::from(extra.ebpf_sid_filter_degraded));
    let _ = writeln!(out, "# HELP te_locator_repair_errors_total Failed static IPv6 locator route repairs.\n# TYPE te_locator_repair_errors_total counter\nte_locator_repair_errors_total {}", extra.locator_repair_errors);
    let _ = writeln!(out, "# HELP te_event_ship_ok_total Events delivered to VictoriaLogs sink.\n# TYPE te_event_ship_ok_total counter\nte_event_ship_ok_total {}", extra.event_ship_ok);
    let _ = writeln!(out, "# HELP te_event_ship_errors_total Failed VictoriaLogs event deliveries.\n# TYPE te_event_ship_errors_total counter\nte_event_ship_errors_total {}", extra.event_ship_errors);
    let _ = writeln!(out, "# HELP te_event_ship_drops_total Events dropped due to full shipper channel.\n# TYPE te_event_ship_drops_total counter\nte_event_ship_drops_total {}", extra.event_ship_drops);
    if !snap.wg_peers.is_empty() || extra.wg_punch_attempts > 0 || extra.wg_netlink_errors > 0 {
        let _ = writeln!(out, "# HELP te_wg_punch_attempts_total Coordinated WireGuard hole-punch attempts.\n# TYPE te_wg_punch_attempts_total counter\nte_wg_punch_attempts_total {}", extra.wg_punch_attempts);
        let _ = writeln!(out, "# HELP te_wg_punch_success_total Successful WireGuard hole-punches.\n# TYPE te_wg_punch_success_total counter\nte_wg_punch_success_total {}", extra.wg_punch_success);
        let _ = writeln!(out, "# HELP te_wg_endpoint_updates_total Kernel WireGuard peer endpoint updates.\n# TYPE te_wg_endpoint_updates_total counter\nte_wg_endpoint_updates_total {}", extra.wg_endpoint_updates);
        let _ = writeln!(out, "# HELP te_wg_netlink_errors_total WireGuard generic netlink errors.\n# TYPE te_wg_netlink_errors_total counter\nte_wg_netlink_errors_total {}", extra.wg_netlink_errors);
        if !snap.wg_peers.is_empty() {
            let _ = writeln!(out, "# HELP te_wg_nat_type Classified NAT type (0=unknown, 1=static, 2=cone-eim, 3=symmetric).\n# TYPE te_wg_nat_type gauge");
            for wp in snap.wg_peers.iter() {
                let _ = writeln!(
                    out,
                    "te_wg_nat_type{{peer=\"{}\",iface=\"{}\"}} {}",
                    prom_escape(&wp.peer_name),
                    prom_escape(&wp.iface),
                    wp.nat_type.as_metric_value()
                );
            }
        }
    }
    let _ = writeln!(out, "# HELP te_event_log_errors_total Local JSONL event log write errors.\n# TYPE te_event_log_errors_total counter\nte_event_log_errors_total {}", extra.event_log_errors);
    if !snap.flex_algos.is_empty() || extra.flex_dataplane_errors > 0 {
        let _ = writeln!(out, "# HELP te_flex_dataplane_errors_total Failed Flex-Algo netlink operations.\n# TYPE te_flex_dataplane_errors_total counter\nte_flex_dataplane_errors_total {}", extra.flex_dataplane_errors);
    }
    if !snap.flex_algos.is_empty() {
        let _ = writeln!(out, "# HELP te_flex_participants Number of participating nodes in Flex-Algo.\n# TYPE te_flex_participants gauge");
        let _ = writeln!(out, "# HELP te_flex_used_rtt_fallback 1 if Flex-Algo fell back to RTT/2 metric.\n# TYPE te_flex_used_rtt_fallback gauge");
        let _ = writeln!(out, "# HELP te_flex_tilfa_repairs Precomputed TI-LFA repair counts by status.\n# TYPE te_flex_tilfa_repairs gauge");
        let _ = writeln!(out, "# HELP te_flex_plr_hold_active 1 if PLR hold timer is active for Flex-Algo.\n# TYPE te_flex_plr_hold_active gauge");
        for fa in snap.flex_algos.iter() {
            let a = fa.algo;
            let _ = writeln!(
                out,
                "te_flex_participants{{algo=\"{a}\"}} {}",
                fa.participants.len()
            );
            let _ = writeln!(
                out,
                "te_flex_used_rtt_fallback{{algo=\"{a}\"}} {}",
                u8::from(fa.used_rtt_fallback)
            );
            let _ = writeln!(
                out,
                "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"direct_lfa\"}} {}",
                fa.repairs_direct_lfa
            );
            let _ = writeln!(
                out,
                "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"protected\"}} {}",
                fa.repairs_protected
            );
            let _ = writeln!(
                out,
                "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"unencodable\"}} {}",
                fa.repairs_unencodable
            );
            let _ = writeln!(
                out,
                "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"budget_exceeded\"}} {}",
                fa.repairs_budget_exceeded
            );
            let _ = writeln!(
                out,
                "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"unreachable\"}} {}",
                fa.repairs_unreachable
            );
            let _ = writeln!(
                out,
                "te_flex_plr_hold_active{{algo=\"{a}\"}} {}",
                u8::from(fa.plr_hold_active)
            );
        }
    }
    let _ = writeln!(out, "# HELP te_start_time_seconds Process start time in unix seconds.\n# TYPE te_start_time_seconds gauge\nte_start_time_seconds {}", extra.start_time_unix_s);
    let _ = writeln!(out, "# HELP te_heartbeat_unix_ms Main loop sec_tick heartbeat timestamp in unix ms.\n# TYPE te_heartbeat_unix_ms gauge\nte_heartbeat_unix_ms {}", extra.heartbeat_unix_ms);
    let _ = writeln!(
        out,
        "# HELP te_sec_tick_duration_us Per-phase duration of sec_tick in microseconds.\n# TYPE te_sec_tick_duration_us gauge\nte_sec_tick_duration_us{{phase=\"gauge\"}} {}\nte_sec_tick_duration_us{{phase=\"cspf\"}} {}\nte_sec_tick_duration_us{{phase=\"netlink\"}} {}\nte_sec_tick_duration_us{{phase=\"ebpf\"}} {}\nte_sec_tick_duration_us{{phase=\"render\"}} {}\nte_sec_tick_duration_us{{phase=\"total\"}} {}",
        extra.timings_us.gauge, extra.timings_us.cspf, extra.timings_us.netlink,
        extra.timings_us.ebpf, extra.timings_us.render, extra.timings_us.total,
    );
    let _ = writeln!(out, "# HELP te_sec_tick_max_60s_us Sliding 60s max sec_tick duration in microseconds.\n# TYPE te_sec_tick_max_60s_us gauge\nte_sec_tick_max_60s_us {}", extra.timings_us.max_total_60s);
    let _ = writeln!(out, "# HELP te_reactor_max_stall_us Sliding 60s max timer scheduling stall in microseconds.\n# TYPE te_reactor_max_stall_us gauge\nte_reactor_max_stall_us {}", extra.reactor_max_stall_us);
    let _ = writeln!(out, "# HELP te_lsa_encode_errors_total Failed EdgeLSA encode attempts.\n# TYPE te_lsa_encode_errors_total counter\nte_lsa_encode_errors_total {}", extra.lsa_encode_errors);
    let _ = writeln!(out, "# HELP te_sbfd_stall_skips_total S-BFD death checks skipped due to veer-sbfd worker stall.\n# TYPE te_sbfd_stall_skips_total counter\nte_sbfd_stall_skips_total {}", extra.sbfd_stall_skips);
    let _ = writeln!(out, "# HELP te_compute_offload_drops_total Offloaded compute requests skipped because worker queue was full.\n# TYPE te_compute_offload_drops_total counter\nte_compute_offload_drops_total {}", extra.compute_offload_drops);
    let _ = writeln!(out, "# HELP te_control_tx_bytes_total Control-plane UDP payload bytes transmitted per frame kind and path.\n# TYPE te_control_tx_bytes_total counter");
    for kind in ControlFrameKind::ALL {
        let kl = kind.as_label();
        let ki = kind as usize;
        let _ = writeln!(
            out,
            "te_control_tx_bytes_total{{kind=\"{kl}\",path=\"{}\"}} {}",
            ControlTxPath::Origin.as_label(),
            extra.control.tx_bytes[ki][ControlTxPath::Origin as usize]
        );
        if kind.is_flooded() {
            let _ = writeln!(
                out,
                "te_control_tx_bytes_total{{kind=\"{kl}\",path=\"{}\"}} {}",
                ControlTxPath::Relay.as_label(),
                extra.control.tx_bytes[ki][ControlTxPath::Relay as usize]
            );
        }
    }
    let _ = writeln!(out, "# HELP te_control_tx_packets_total Control-plane UDP datagrams transmitted per frame kind and path.\n# TYPE te_control_tx_packets_total counter");
    for kind in ControlFrameKind::ALL {
        let kl = kind.as_label();
        let ki = kind as usize;
        let _ = writeln!(
            out,
            "te_control_tx_packets_total{{kind=\"{kl}\",path=\"{}\"}} {}",
            ControlTxPath::Origin.as_label(),
            extra.control.tx_packets[ki][ControlTxPath::Origin as usize]
        );
        if kind.is_flooded() {
            let _ = writeln!(
                out,
                "te_control_tx_packets_total{{kind=\"{kl}\",path=\"{}\"}} {}",
                ControlTxPath::Relay.as_label(),
                extra.control.tx_packets[ki][ControlTxPath::Relay as usize]
            );
        }
    }
    let _ = writeln!(out, "# HELP te_control_rx_frames_total Flooded control-plane frames received per kind and outcome.\n# TYPE te_control_rx_frames_total counter");
    for kind in ControlFrameKind::FLOODED {
        let kl = kind.as_label();
        let ki = kind as usize;
        for res in ControlRxResult::ALL {
            let _ = writeln!(
                out,
                "te_control_rx_frames_total{{kind=\"{kl}\",result=\"{}\"}} {}",
                res.as_label(),
                extra.control.rx_frames[ki][res as usize]
            );
        }
    }
    let _ = writeln!(out, "# HELP te_flood_db_entries Live entries stored per control-plane flood database.\n# TYPE te_flood_db_entries gauge");
    for db in FloodDbKind::ALL {
        let _ = writeln!(
            out,
            "te_flood_db_entries{{db=\"{}\"}} {}",
            db.as_label(),
            extra.flood_dbs[db as usize].entries
        );
    }
    let _ = writeln!(out, "# HELP te_flood_db_versions Retained highest_seen replay-tracking keys per flood database.\n# TYPE te_flood_db_versions gauge");
    for db in FloodDbKind::ALL {
        let _ = writeln!(
            out,
            "te_flood_db_versions{{db=\"{}\"}} {}",
            db.as_label(),
            extra.flood_dbs[db as usize].versions
        );
    }
    let _ = writeln!(out, "# HELP te_flood_db_evictions_total Evicted dead replay-tracking keys per flood database and reason.\n# TYPE te_flood_db_evictions_total counter");
    for db in FloodDbKind::ALL {
        let l = db.as_label();
        let s = extra.flood_dbs[db as usize];
        let _ = writeln!(
            out,
            "te_flood_db_evictions_total{{db=\"{l}\",reason=\"silence\"}} {}",
            s.evictions_silence
        );
        let _ = writeln!(
            out,
            "te_flood_db_evictions_total{{db=\"{l}\",reason=\"capacity\"}} {}",
            s.evictions_capacity
        );
    }
    let _ = writeln!(out, "# HELP te_flood_db_rejects_total Rejected flood database insertions per database and reason.\n# TYPE te_flood_db_rejects_total counter");
    for db in FloodDbKind::ALL {
        let l = db.as_label();
        let s = extra.flood_dbs[db as usize];
        let _ = writeln!(
            out,
            "te_flood_db_rejects_total{{db=\"{l}\",reason=\"duplicate\"}} {}",
            s.rejects_duplicate
        );
        let _ = writeln!(
            out,
            "te_flood_db_rejects_total{{db=\"{l}\",reason=\"older\"}} {}",
            s.rejects_older
        );
        let _ = writeln!(
            out,
            "te_flood_db_rejects_total{{db=\"{l}\",reason=\"capacity\"}} {}",
            s.rejects_capacity
        );
    }
    let o = &extra.origination;
    let _ = writeln!(out, "# HELP te_lsa_originations_total Local control-plane originations by frame kind and trigger reason.\n# TYPE te_lsa_originations_total counter");
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_lsa\",reason=\"refresh\"}} {}",
        o.lsa_refresh
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_lsa\",reason=\"delta\"}} {}",
        o.lsa_delta
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_lsa\",reason=\"urgent_down\"}} {}",
        o.lsa_urgent_down
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_lsa\",reason=\"urgent_delay\"}} {}",
        o.lsa_urgent_delay
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_lsa\",reason=\"topology\"}} {}",
        o.lsa_topology
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_lsa\",reason=\"attr_gen\"}} {}",
        o.lsa_attr_gen
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_lsa\",reason=\"mtu_decrease\"}} {}",
        o.lsa_mtu_decrease
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_lsa\",reason=\"relay_health\"}} {}",
        o.lsa_relay_health
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_transport\",reason=\"refresh\"}} {}",
        o.tx_refresh
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_transport\",reason=\"delta\"}} {}",
        o.tx_delta
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_transport\",reason=\"urgent_down\"}} {}",
        o.tx_urgent_down
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_transport\",reason=\"tx_state\"}} {}",
        o.tx_state
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_transport\",reason=\"topology\"}} {}",
        o.tx_topology
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_attr\",reason=\"refresh\"}} {}",
        o.attr_refresh
    );
    let _ = writeln!(
        out,
        "te_lsa_originations_total{{kind=\"edge_attr\",reason=\"quant\"}} {}",
        o.attr_quant
    );
    let _ = writeln!(out, "# HELP te_lsa_origination_suppressed_total Delta originations deferred by the origination rate limiter.\n# TYPE te_lsa_origination_suppressed_total counter");
    let _ = writeln!(
        out,
        "te_lsa_origination_suppressed_total{{kind=\"edge_lsa\"}} {}",
        o.suppressed_lsa
    );
    let _ = writeln!(
        out,
        "te_lsa_origination_suppressed_total{{kind=\"edge_transport\"}} {}",
        o.suppressed_tx
    );
    let _ = writeln!(
        out,
        "te_lsa_origination_suppressed_total{{kind=\"edge_attr\"}} {}",
        o.suppressed_attr
    );
    let _ = writeln!(out, "# HELP te_lsa_origination_interval_ms Current active delta origination backoff interval in milliseconds.\n# TYPE te_lsa_origination_interval_ms gauge");
    let _ = writeln!(
        out,
        "te_lsa_origination_interval_ms{{kind=\"edge_lsa\"}} {}",
        o.interval_ms_lsa
    );
    let _ = writeln!(
        out,
        "te_lsa_origination_interval_ms{{kind=\"edge_transport\"}} {}",
        o.interval_ms_tx
    );
    let _ = writeln!(
        out,
        "te_lsa_origination_interval_ms{{kind=\"edge_attr\"}} {}",
        o.interval_ms_attr
    );
    let _ = writeln!(out, "# HELP te_flood_relay_frames_total Flood relay decisions per control frame kind and decision.\n# TYPE te_flood_relay_frames_total counter");
    const DEC_LABELS: [&str; 5] = ["blind", "urgent", "fallback", "designated", "pruned"];
    for kind in ControlFrameKind::FLOODED {
        let kl = kind.as_label();
        let ki = kind as usize;
        for (di, dl) in DEC_LABELS.iter().enumerate() {
            let _ = writeln!(
                out,
                "te_flood_relay_frames_total{{kind=\"{kl}\",decision=\"{dl}\"}} {}",
                extra.relay.frames[ki][di]
            );
        }
    }
    let _ = writeln!(out, "# HELP te_relay_memo_total Demand-relay LRU memoization lookup outcomes (H15).\n# TYPE te_relay_memo_total counter");
    let _ = writeln!(
        out,
        "te_relay_memo_total{{result=\"hit\"}} {}",
        extra.relay.memo_hits
    );
    let _ = writeln!(
        out,
        "te_relay_memo_total{{result=\"miss\"}} {}",
        extra.relay.memo_misses
    );
    if !extra.shadow_risk_scores.is_empty() {
        let _ = writeln!(out, "# HELP te_edge_shadow_risk_score Shadow-mode edge risk score [0,1] (logging only; never enters SPF).\n# TYPE te_edge_shadow_risk_score gauge");
        for &((s, d), score) in &extra.shadow_risk_scores {
            let _ = writeln!(
                out,
                "te_edge_shadow_risk_score{{src=\"{s}\",dst=\"{d}\"}} {score:.4}"
            );
        }
    }
    let _ = writeln!(out, "# HELP te_write_commits_total Total bounded-write AI agent parameter commits.\n# TYPE te_write_commits_total counter\nte_write_commits_total {}", extra.write_commits);
    let (cspf_rej_non_simple, cspf_rej_not_disjoint) = veer_cspf::cspf_pair_rejected_counts();
    let _ = writeln!(out, "# HELP te_cspf_pair_rejected_total Color 30 disjoint pairs rejected by simplicity or disjointness validation.\n# TYPE te_cspf_pair_rejected_total counter");
    let _ = writeln!(
        out,
        "te_cspf_pair_rejected_total{{reason=\"non_simple\"}} {cspf_rej_non_simple}"
    );
    let _ = writeln!(
        out,
        "te_cspf_pair_rejected_total{{reason=\"not_disjoint\"}} {cspf_rej_not_disjoint}"
    );
    let iv = &extra.identity_verify;
    let _ = writeln!(out, "# HELP te_identity_verify_total Node identity verification outcomes for veer/v3 frames.\n# TYPE te_identity_verify_total counter");
    let _ = writeln!(out, "te_identity_verify_total{{result=\"ok\"}} {}", iv.ok);
    let _ = writeln!(
        out,
        "te_identity_verify_total{{result=\"bad_sig\"}} {}",
        iv.bad_sig
    );
    let _ = writeln!(
        out,
        "te_identity_verify_total{{result=\"unknown_node\"}} {}",
        iv.unknown_node
    );
    let _ = writeln!(
        out,
        "te_identity_verify_total{{result=\"revoked\"}} {}",
        iv.revoked
    );
    let _ = writeln!(
        out,
        "te_identity_verify_total{{result=\"budget\"}} {}",
        iv.budget
    );
    let _ = writeln!(
        out,
        "te_identity_verify_total{{result=\"ingress_damped\"}} {}",
        iv.ingress_damped
    );
    let _ = writeln!(out, "# HELP te_identity_verify_us_total Cumulative microseconds spent in Ed25519 signature verification.\n# TYPE te_identity_verify_us_total counter\nte_identity_verify_us_total {}", iv.verify_us_total);
    let _ = writeln!(out, "# HELP te_identity_pair_mac_total Verified veer/v3 point-to-point frames by pair-MAC key tier.\n# TYPE te_identity_pair_mac_total counter");
    let _ = writeln!(
        out,
        "te_identity_pair_mac_total{{key=\"pq_cur\"}} {}",
        extra.identity_pair_mac.pq_cur
    );
    let _ = writeln!(
        out,
        "te_identity_pair_mac_total{{key=\"pq_prev\"}} {}",
        extra.identity_pair_mac.pq_prev
    );
    let _ = writeln!(
        out,
        "te_identity_pair_mac_total{{key=\"classic\"}} {}",
        extra.identity_pair_mac.classic
    );
    let _ = writeln!(out, "# HELP te_identity_registry_generation Active verified mesh registry generation (0 when identity mode is off).\n# TYPE te_identity_registry_generation gauge\nte_identity_registry_generation {}", extra.identity_registry_generation);
    let _ = writeln!(out, "# HELP te_identity_registry_reloads_total Live SIGHUP mesh registry reload outcomes.\n# TYPE te_identity_registry_reloads_total counter");
    let _ = writeln!(
        out,
        "te_identity_registry_reloads_total{{result=\"ok\"}} {}",
        extra.identity_registry_reloads_ok
    );
    let _ = writeln!(
        out,
        "te_identity_registry_reloads_total{{result=\"rollback_rejected\"}} {}",
        extra.identity_registry_reloads_rollback_rejected
    );
    let _ = writeln!(
        out,
        "te_identity_registry_reloads_total{{result=\"invalid\"}} {}",
        extra.identity_registry_reloads_invalid
    );
    let _ = writeln!(out, "# HELP te_probe_adaptive_pin_flaps_total Total H17 adaptive probe pin-to-unpin transitions across adjacencies.\n# TYPE te_probe_adaptive_pin_flaps_total counter\nte_probe_adaptive_pin_flaps_total {}", extra.probe_adaptive_pin_flaps_total);
    let _ = writeln!(out, "# HELP te_structure_csnp_requests_total Targeted single-origin ranged CSNP repair requests transmitted.\n# TYPE te_structure_csnp_requests_total counter\nte_structure_csnp_requests_total {}", extra.structure_csnp_requests_total);
    let _ = writeln!(out, "# HELP te_sbfd_reflector_multi_replies_total Slot-1 S-BFD probes answered with multi-path reflector replies.\n# TYPE te_sbfd_reflector_multi_replies_total counter\nte_sbfd_reflector_multi_replies_total {}", extra.sbfd_reflector_multi_replies_total);
    let _ = writeln!(out, "# HELP te_sbfd_reflector_batches_total Non-empty recvmmsg batches processed by the S-BFD reflector (H16).\n# TYPE te_sbfd_reflector_batches_total counter\nte_sbfd_reflector_batches_total {}", extra.sbfd_reflector_batches_total);
    let _ = writeln!(out, "# HELP te_sbfd_reply_first_leg_total Accepted S-BFD replies by first-arriving return leg.\n# TYPE te_sbfd_reply_first_leg_total counter");
    let _ = writeln!(
        out,
        "te_sbfd_reply_first_leg_total{{leg=\"legacy\"}} {}",
        extra.sbfd_reply_first_leg_legacy
    );
    let _ = writeln!(
        out,
        "te_sbfd_reply_first_leg_total{{leg=\"primary\"}} {}",
        extra.sbfd_reply_first_leg_primary
    );
    let _ = writeln!(
        out,
        "te_sbfd_reply_first_leg_total{{leg=\"backup\"}} {}",
        extra.sbfd_reply_first_leg_backup
    );
    let _ = writeln!(out, "# HELP te_sbfd_late_arm_failovers_total S-BFD failovers triggered inside the bounded late-arm window.\n# TYPE te_sbfd_late_arm_failovers_total counter\nte_sbfd_late_arm_failovers_total {}", extra.sbfd_late_arm_failovers_total);
    let _ = writeln!(out, "# HELP te_wg_pq_psk_state Count of PQ-enabled WireGuard peers in each rotation state.\n# TYPE te_wg_pq_psk_state gauge");
    let _ = writeln!(
        out,
        "te_wg_pq_psk_state{{state=\"pq\"}} {}",
        extra.pqk.peers_pq
    );
    let _ = writeln!(
        out,
        "te_wg_pq_psk_state{{state=\"degraded_zero\"}} {}",
        extra.pqk.peers_degraded_zero
    );
    let _ = writeln!(out, "# HELP te_wg_pq_rotations_total Total veer-pqk/1 PSK rotation outcomes.\n# TYPE te_wg_pq_rotations_total counter");
    let _ = writeln!(
        out,
        "te_wg_pq_rotations_total{{result=\"ok\"}} {}",
        extra.pqk.rot_ok
    );
    let _ = writeln!(
        out,
        "te_wg_pq_rotations_total{{result=\"nack\"}} {}",
        extra.pqk.rot_nack
    );
    let _ = writeln!(
        out,
        "te_wg_pq_rotations_total{{result=\"timeout\"}} {}",
        extra.pqk.rot_timeout
    );
    let _ = writeln!(
        out,
        "te_wg_pq_rotations_total{{result=\"bad_auth\"}} {}",
        extra.pqk.rot_bad_auth
    );
    let _ = writeln!(
        out,
        "te_wg_pq_rotations_total{{result=\"external_writer\"}} {}",
        extra.pqk.rot_external_writer
    );
    let _ = writeln!(out, "# HELP te_wg_pq_ladder_steps_total Anti-deadlock PSK ladder fallback steps taken.\n# TYPE te_wg_pq_ladder_steps_total counter");
    let _ = writeln!(
        out,
        "te_wg_pq_ladder_steps_total{{rung=\"prev\"}} {}",
        extra.pqk.ladder_prev
    );
    let _ = writeln!(
        out,
        "te_wg_pq_ladder_steps_total{{rung=\"zero\"}} {}",
        extra.pqk.ladder_zero
    );
    let _ = writeln!(out, "# HELP te_wg_pq_kem_us_total Cumulative microseconds spent in hybrid ML-KEM-768 + X25519 operations.\n# TYPE te_wg_pq_kem_us_total counter\nte_wg_pq_kem_us_total {}", extra.pqk.kem_us_total);
    let _ = writeln!(out, "# HELP te_ebpf_oif_slots_assigned Number of transport interfaces assigned to dedicated slots in eBPF oif_slot_by_ifindex (0..=255).\n# TYPE te_ebpf_oif_slots_assigned gauge\nte_ebpf_oif_slots_assigned {}", extra.ebpf_oif_slots_assigned);
    let _ = writeln!(out, "# HELP te_gauge_robust_downweighted_pairs Quiet pairs downweighted by Cauchy one-way divergence or Huber IRLS in the latest gauge solve.\n# TYPE te_gauge_robust_downweighted_pairs gauge\nte_gauge_robust_downweighted_pairs {}", extra.gauge_robust_downweighted_pairs);
    let _ = writeln!(out, "# HELP te_cspf_self_load_compensated_edges Local outgoing edges clamped for self-load compensation (u >= 0.7) during re-optimization.\n# TYPE te_cspf_self_load_compensated_edges gauge\nte_cspf_self_load_compensated_edges {}", extra.cspf_self_load_compensated_edges);
    let _ = writeln!(out, "# HELP te_gauge_scoped_freeze_policies Policies currently frozen by a scoped negative-cycle node set.\n# TYPE te_gauge_scoped_freeze_policies gauge\nte_gauge_scoped_freeze_policies {}", extra.gauge_scoped_freeze_policies);
    let _ = writeln!(out, "# HELP te_cspf_confirm_set_installs_total Committed installs bridged by confirm-set hysteresis across alternating better candidates.\n# TYPE te_cspf_confirm_set_installs_total counter\nte_cspf_confirm_set_installs_total {}", extra.cspf_confirm_set_installs_total);
    let _ = writeln!(out, "# HELP te_l2_pw_state Count of configured Route C L2 E-Line pseudowires by operational state.\n# TYPE te_l2_pw_state gauge");
    let _ = writeln!(out, "te_l2_pw_state{{state=\"up\"}} {}", extra.l2.state_up);
    let _ = writeln!(
        out,
        "te_l2_pw_state{{state=\"degraded\"}} {}",
        extra.l2.state_degraded
    );
    let _ = writeln!(
        out,
        "te_l2_pw_state{{state=\"down\"}} {}",
        extra.l2.state_down
    );
    let _ = writeln!(out, "# HELP te_l2_pw_installs_total Route C L2 E-Line follower 2PC map update outcomes.\n# TYPE te_l2_pw_installs_total counter");
    let _ = writeln!(
        out,
        "te_l2_pw_installs_total{{result=\"ok\"}} {}",
        extra.l2.installs_ok
    );
    let _ = writeln!(
        out,
        "te_l2_pw_installs_total{{result=\"verify_fail\"}} {}",
        extra.l2.installs_verify_fail
    );
    let _ = writeln!(
        out,
        "te_l2_pw_installs_total{{result=\"reverted\"}} {}",
        extra.l2.installs_reverted
    );
    let _ = writeln!(out, "# HELP te_l2_pw_dropped_max_frame_total Customer Ethernet frames dropped in te_l2_pw because frame length exceeded max_frame.\n# TYPE te_l2_pw_dropped_max_frame_total counter\nte_l2_pw_dropped_max_frame_total {}", extra.l2.dropped_max_frame_total);
    render_switch_timing_histogram(
        out,
        "te_policy_switch_install_seconds",
        "Committed policy switch route install and read-back duration in seconds.",
        &extra.switch_histograms.install,
    );
    render_switch_timing_histogram(
        out,
        "te_policy_switch_detection_seconds",
        "Observed duration from the last accepted primary reply to a measured failover install in seconds.",
        &extra.switch_histograms.detection,
    );
    let _ = writeln!(
        out,
        "# HELP te_wire_epoch Active transmit wire epoch (1 = active).\n# TYPE te_wire_epoch gauge"
    );
    let _ = writeln!(
        out,
        "te_wire_epoch{{epoch=\"v2\"}} {}",
        u8::from(extra.active_wire_epoch == veer_common::ActiveWireEpoch::V2)
    );
    let _ = writeln!(
        out,
        "te_wire_epoch{{epoch=\"v3\"}} {}",
        u8::from(extra.active_wire_epoch == veer_common::ActiveWireEpoch::V3)
    );
    if !extra.write_rejects.is_empty() {
        let _ = writeln!(out, "# HELP te_write_guardrail_rejects_total Rejected bounded-write requests by reason.\n# TYPE te_write_guardrail_rejects_total counter");
        for (reason, cnt) in &extra.write_rejects {
            let _ = writeln!(
                out,
                "te_write_guardrail_rejects_total{{reason=\"{}\"}} {cnt}",
                prom_escape(reason)
            );
        }
    }
    if !extra.sbfd.is_empty() {
        let _ = writeln!(
            out,
            "# HELP te_sbfd_enabled 1 if S-BFD session is active.\n# TYPE te_sbfd_enabled gauge"
        );
        for s in &extra.sbfd {
            let ep = prom_escape(&s.policy);
            let _ = writeln!(
                out,
                "te_sbfd_enabled{{policy=\"{ep}\"}} {}",
                u8::from(s.enabled)
            );
            let _ = writeln!(
                out,
                "te_sbfd_primary_up{{policy=\"{ep}\"}} {}",
                u8::from(s.primary_up)
            );
            let _ = writeln!(
                out,
                "te_sbfd_backup_up{{policy=\"{ep}\"}} {}",
                u8::from(s.backup_up)
            );
            let _ = writeln!(
                out,
                "te_sbfd_primary_failed{{policy=\"{ep}\"}} {}",
                u8::from(s.primary_failed)
            );
            let _ = writeln!(
                out,
                "te_sbfd_failover_total{{policy=\"{ep}\"}} {}",
                s.failover_total
            );
            let _ = writeln!(
                out,
                "te_sbfd_shared_silence_total{{policy=\"{ep}\"}} {}",
                s.shared_silence_total
            );
            let _ = writeln!(
                out,
                "te_sbfd_both_slots_dead_total{{policy=\"{ep}\"}} {}",
                s.both_slots_dead_total
            );
            let _ = writeln!(
                out,
                "te_sbfd_rtt_ms{{policy=\"{ep}\",slot=\"primary\"}} {:.3}",
                s.primary_rtt_ms
            );
            let _ = writeln!(
                out,
                "te_sbfd_rtt_ms{{policy=\"{ep}\",slot=\"backup\"}} {:.3}",
                s.backup_rtt_ms
            );
            let _ = writeln!(
                out,
                "te_sbfd_replay_drops_total{{policy=\"{ep}\"}} {}",
                s.replay_drops
            );
            let _ = writeln!(
                out,
                "te_sbfd_stale_drops_total{{policy=\"{ep}\"}} {}",
                s.stale_drops
            );
        }
    }
    if !paths.is_empty() {
        let _ = writeln!(out, "# HELP te_policy_path_cost_ms Active path cost in ms per policy.\n# TYPE te_policy_path_cost_ms gauge");
        for p in paths {
            let _ = writeln!(out, "te_policy_path_cost_ms{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {:.4}", telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.active_cost_ms);
        }
        let _ = writeln!(out, "# HELP te_policy_switch_total Total committed path switches per policy (incl. initial).\n# TYPE te_policy_switch_total counter");
        for p in paths {
            let _ = writeln!(out, "te_policy_switch_total{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}", telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.switches);
        }
        let _ = writeln!(out, "# HELP te_policy_runtime_switch_total Runtime path switches excluding initial install.\n# TYPE te_policy_runtime_switch_total counter");
        for p in paths {
            let _ = writeln!(out, "te_policy_runtime_switch_total{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}", telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.runtime_switches);
        }
        let _ = writeln!(out, "# HELP te_policy_dataplane_in_sync 1 if kernel route matches policy intent.\n# TYPE te_policy_dataplane_in_sync gauge");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_dataplane_in_sync{{policy=\"{}\"}} {}",
                prom_escape(&p.name),
                u8::from(p.in_sync)
            );
        }
        let _ = writeln!(out, "# HELP te_policy_degraded 1 if policy is running on relaxed constraint fallback.\n# TYPE te_policy_degraded gauge");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_degraded{{policy=\"{}\"}} {}",
                prom_escape(&p.name),
                u8::from(p.degraded)
            );
        }
        let _ = writeln!(out, "# HELP te_policy_using_backup 1 if Color 30 policy is currently on backup path.\n# TYPE te_policy_using_backup gauge");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_using_backup{{policy=\"{}\"}} {}",
                prom_escape(&p.name),
                u8::from(p.using_backup)
            );
        }
    }
    if let Some(ref eb) = snap.ebpf {
        let _ = writeln!(out, "# HELP te_ebpf_color_packets_total Packets classified by TC eBPF per Color.\n# TYPE te_ebpf_color_packets_total counter");
        let _ = writeln!(
            out,
            "te_ebpf_color_packets_total{{color=\"0\"}} {}",
            eb.color_stats.unclassified.packets
        );
        let _ = writeln!(
            out,
            "te_ebpf_color_packets_total{{color=\"10\"}} {}",
            eb.color_stats.color10.packets
        );
        let _ = writeln!(
            out,
            "te_ebpf_color_packets_total{{color=\"20\"}} {}",
            eb.color_stats.color20.packets
        );
        let _ = writeln!(
            out,
            "te_ebpf_color_packets_total{{color=\"30\"}} {}",
            eb.color_stats.color30.packets
        );
        let _ = writeln!(
            out,
            "te_ebpf_color_packets_total{{color=\"other\"}} {}",
            eb.color_stats.other.packets
        );
        let _ = writeln!(out, "# HELP te_ebpf_security_drops_total Tenant packets dropped by TC eBPF guardrails.\n# TYPE te_ebpf_security_drops_total counter\nte_ebpf_security_drops_total {}", eb.color_stats.security_drops.packets);
        let _ = writeln!(out, "# HELP te_ebpf_color_bytes_total Bytes classified by TC eBPF per Color.\n# TYPE te_ebpf_color_bytes_total counter");
        let _ = writeln!(
            out,
            "te_ebpf_color_bytes_total{{color=\"0\"}} {}",
            eb.color_stats.unclassified.bytes
        );
        let _ = writeln!(
            out,
            "te_ebpf_color_bytes_total{{color=\"10\"}} {}",
            eb.color_stats.color10.bytes
        );
        let _ = writeln!(
            out,
            "te_ebpf_color_bytes_total{{color=\"20\"}} {}",
            eb.color_stats.color20.bytes
        );
        let _ = writeln!(
            out,
            "te_ebpf_color_bytes_total{{color=\"30\"}} {}",
            eb.color_stats.color30.bytes
        );
        let _ = writeln!(
            out,
            "te_ebpf_color_bytes_total{{color=\"other\"}} {}",
            eb.color_stats.other.bytes
        );
        if !eb.oif_named.is_empty() {
            let _ = writeln!(out, "# HELP te_ebpf_oif_packets_total Egress packets per interface and bucket.\n# TYPE te_ebpf_oif_packets_total counter");
            for (iface, bucket, pkts, _) in &eb.oif_named {
                let _ = writeln!(
                    out,
                    "te_ebpf_oif_packets_total{{iface=\"{}\",bucket=\"{bucket}\"}} {pkts}",
                    prom_escape(iface)
                );
            }
            let _ = writeln!(out, "# HELP te_ebpf_oif_bytes_total Egress bytes per interface and bucket.\n# TYPE te_ebpf_oif_bytes_total counter");
            for (iface, bucket, _, bytes) in &eb.oif_named {
                let _ = writeln!(
                    out,
                    "te_ebpf_oif_bytes_total{{iface=\"{}\",bucket=\"{bucket}\"}} {bytes}",
                    prom_escape(iface)
                );
            }
        }
        if let Some(ref end_st) = eb.end_bpf {
            let _ = writeln!(out, "# HELP te_end_bpf_packets_total Experimental End.BPF SID packet counter.\n# TYPE te_end_bpf_packets_total counter");
            let _ = writeln!(
                out,
                "te_end_bpf_packets_total{{result=\"ok\"}} {}",
                end_st.ok.packets
            );
            let _ = writeln!(
                out,
                "te_end_bpf_packets_total{{result=\"err\"}} {}",
                end_st.err.packets
            );
        }
    }
}

pub async fn serve_agent_http(
    listener: TcpListener,
    cache: Arc<RwLock<LazyApiCache>>,
    guard: Arc<PolicyGuard>,
    tune_tx: tokio::sync::mpsc::Sender<TuneCommand>,
) -> Result<(), String> {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    const MAX_CONNS: usize = 8;
    const MAX_REQ_BYTES: usize = 8192;
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if active.load(std::sync::atomic::Ordering::Relaxed) >= MAX_CONNS {
            drop(stream);
            continue;
        }
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active_c = Arc::clone(&active);
        let c = Arc::clone(&cache);
        let g = Arc::clone(&guard);
        let tx = tune_tx.clone();
        tokio::spawn(async move {
            struct Guard(Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let _guard = Guard(active_c);

            let (method, path, query, auth_header, req_body, framing_err) = {
                let read_res = tokio::time::timeout(Duration::from_secs(2), async {
                    let mut buf = Vec::with_capacity(2048);
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        let n = stream.read(&mut tmp).await.ok()?;
                        if n == 0 {
                            return None;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        if buf.len() >= MAX_REQ_BYTES {
                            return Some((
                                String::new(),
                                String::new(),
                                String::new(),
                                None,
                                String::new(),
                                Some(("413 Payload Too Large", "payload_too_large")),
                            ));
                        }
                    };
                    let (method, path, query, auth_header, content_len, framing_err) = {
                        let hdr_str = std::str::from_utf8(&buf[..header_end]).unwrap_or("");
                        let first = hdr_str.lines().next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let raw_path = parts.next().unwrap_or("/");
                        let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));

                        let mut auth_header: Option<String> = None;
                        let mut content_len: usize = 0;
                        let mut has_chunked = false;
                        let mut bad_cl: Option<(&'static str, &'static str)> = None;
                        for line in hdr_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                let kl = k.trim().to_ascii_lowercase();
                                if kl == "authorization" {
                                    auth_header = Some(v.trim().to_string());
                                } else if kl == "transfer-encoding"
                                    && v.to_ascii_lowercase().contains("chunked")
                                {
                                    has_chunked = true;
                                } else if kl == "content-length" {
                                    match v.trim().parse::<usize>() {
                                        Ok(n) if n > MAX_REQ_BYTES => {
                                            bad_cl = Some((
                                                "413 Payload Too Large",
                                                "payload_too_large",
                                            ));
                                        }
                                        Ok(n) => content_len = n,
                                        Err(_) => {
                                            bad_cl =
                                                Some(("400 Bad Request", "invalid_content_length"));
                                        }
                                    }
                                }
                            }
                        }
                        let ferr = if method == "POST" && has_chunked {
                            Some(("411 Length Required", "chunked_unsupported"))
                        } else {
                            bad_cl
                        };
                        (
                            method,
                            path.to_string(),
                            query.to_string(),
                            auth_header,
                            content_len,
                            ferr,
                        )
                    };
                    if framing_err.is_some() {
                        return Some((
                            method,
                            path,
                            query,
                            auth_header,
                            String::new(),
                            framing_err,
                        ));
                    }
                    while method == "POST" && buf.len() < header_end + content_len {
                        let n = stream.read(&mut tmp).await.ok()?;
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.len() > header_end + MAX_REQ_BYTES {
                            return Some((
                                method,
                                path,
                                query,
                                auth_header,
                                String::new(),
                                Some(("413 Payload Too Large", "payload_too_large")),
                            ));
                        }
                    }
                    let body = if method == "POST" && buf.len() >= header_end {
                        std::str::from_utf8(
                            &buf[header_end..buf.len().min(header_end + content_len)],
                        )
                        .unwrap_or("")
                        .to_string()
                    } else {
                        String::new()
                    };
                    Some((method, path, query, auth_header, body, None))
                })
                .await;
                match read_res {
                    Ok(Some(v)) => v,
                    _ => return,
                }
            };
            let now_mono_s = mono_secs_since_boot();

            enum ResponseBody<'a> {
                Slice(&'a [u8]),
                Rope(Arc<RenderedBody>),
            }
            impl<'a> ResponseBody<'a> {
                fn len(&self) -> usize {
                    match self {
                        Self::Slice(b) => b.len(),
                        Self::Rope(r) => r.len,
                    }
                }
            }
            let owned_body: String;
            let lazy_arc: Arc<String>;
            let (status, ctype, body) = if let Some((st, code)) = framing_err {
                owned_body = format!("{{\"error\":\"{code}\"}}");
                (
                    st,
                    "application/json",
                    ResponseBody::Slice(owned_body.as_bytes()),
                )
            } else {
                match (method.as_str(), path.as_str()) {
                    ("GET" | "HEAD", "/metrics") => match get_metrics_offthread(&c).await {
                        Ok(rope) => (
                            "200 OK",
                            "text/plain; version=0.0.4; charset=utf-8",
                            ResponseBody::Rope(rope),
                        ),
                        Err(code) => {
                            owned_body = format!("{{\"error\":\"{code}\"}}");
                            (
                                "503 Service Unavailable",
                                "application/json",
                                ResponseBody::Slice(owned_body.as_bytes()),
                            )
                        }
                    },
                    ("GET" | "HEAD", "/v1/graph") | ("GET" | "HEAD", "/v1/graph.json") => {
                        match get_rope_offthread(&c, RopeEndpoint::Graph).await {
                            Ok(rope) => ("200 OK", "application/json", ResponseBody::Rope(rope)),
                            Err(code) => {
                                owned_body = format!("{{\"error\":\"{code}\"}}");
                                (
                                    "503 Service Unavailable",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        }
                    }
                    ("GET" | "HEAD", "/v1/geomap") | ("GET" | "HEAD", "/v1/geomap.json") => {
                        match get_rope_offthread(&c, RopeEndpoint::Geomap).await {
                            Ok(rope) => ("200 OK", "application/json", ResponseBody::Rope(rope)),
                            Err(code) => {
                                owned_body = format!("{{\"error\":\"{code}\"}}");
                                (
                                    "503 Service Unavailable",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        }
                    }
                    ("GET" | "HEAD", "/v1/paths") | ("GET" | "HEAD", "/v1/policies") => {
                        match get_rendered_offthread(&c, ApiEndpoint::Paths).await {
                            Ok(s) => {
                                lazy_arc = s;
                                (
                                    "200 OK",
                                    "application/json",
                                    ResponseBody::Slice(lazy_arc.as_bytes()),
                                )
                            }
                            Err(code) => {
                                owned_body = format!("{{\"error\":\"{code}\"}}");
                                (
                                    "503 Service Unavailable",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        }
                    }
                    ("GET" | "HEAD", "/v1/events") => {
                        match get_rendered_offthread(&c, ApiEndpoint::Events).await {
                            Ok(s) => {
                                lazy_arc = s;
                                (
                                    "200 OK",
                                    "application/x-ndjson",
                                    ResponseBody::Slice(lazy_arc.as_bytes()),
                                )
                            }
                            Err(code) => {
                                owned_body = format!("{{\"error\":\"{code}\"}}");
                                (
                                    "503 Service Unavailable",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        }
                    }
                    ("GET" | "HEAD", "/v1/flex") => {
                        match get_rendered_offthread(&c, ApiEndpoint::Flex).await {
                            Ok(s) => {
                                lazy_arc = s;
                                (
                                    "200 OK",
                                    "application/json",
                                    ResponseBody::Slice(lazy_arc.as_bytes()),
                                )
                            }
                            Err(code) => {
                                owned_body = format!("{{\"error\":\"{code}\"}}");
                                (
                                    "503 Service Unavailable",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        }
                    }
                    ("GET" | "HEAD", "/v1/wg") => {
                        match get_rendered_offthread(&c, ApiEndpoint::Wg).await {
                            Ok(s) => {
                                lazy_arc = s;
                                (
                                    "200 OK",
                                    "application/json",
                                    ResponseBody::Slice(lazy_arc.as_bytes()),
                                )
                            }
                            Err(code) => {
                                owned_body = format!("{{\"error\":\"{code}\"}}");
                                (
                                    "503 Service Unavailable",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        }
                    }
                    ("GET" | "HEAD", "/v1/plan") => {
                        match get_rendered_offthread(&c, ApiEndpoint::Plan).await {
                            Ok(s) => {
                                lazy_arc = s;
                                (
                                    "200 OK",
                                    "application/json",
                                    ResponseBody::Slice(lazy_arc.as_bytes()),
                                )
                            }
                            Err(code) => {
                                owned_body = format!("{{\"error\":\"{code}\"}}");
                                (
                                    "503 Service Unavailable",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        }
                    }
                    ("GET" | "HEAD", "/v1/l2") => {
                        match get_rope_offthread(&c, RopeEndpoint::L2).await {
                            Ok(rope) => ("200 OK", "application/json", ResponseBody::Rope(rope)),
                            Err(code) => {
                                owned_body = format!("{{\"error\":\"{code}\"}}");
                                (
                                    "503 Service Unavailable",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        }
                    }
                    ("POST", "/v1/policies") if query.split('&').any(|kv| kv == "dry_run=1") => {
                        let (st, j) = run_dry_run_offthread(
                            Arc::clone(&g),
                            auth_header,
                            req_body,
                            now_mono_s,
                        )
                        .await;
                        owned_body = j;
                        (
                            st,
                            "application/json",
                            ResponseBody::Slice(owned_body.as_bytes()),
                        )
                    }
                    ("POST", "/v1/policies/tune")
                        if query.split('&').any(|kv| kv == "dry_run=1") =>
                    {
                        owned_body = "{\"error\":\"invalid_query\",\"message\":\"dry_run=1 is only valid on POST /v1/policies\"}".to_string();
                        (
                            "400 Bad Request",
                            "application/json",
                            ResponseBody::Slice(owned_body.as_bytes()),
                        )
                    }
                    ("POST", "/v1/policies/tune") => match tx.try_reserve() {
                        Ok(permit) => match g.commit(auth_header.as_deref(), &req_body, now_mono_s)
                        {
                            Ok((cmd, j)) => {
                                permit.send(cmd);
                                owned_body = j;
                                (
                                    "200 OK",
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                            Err(e) => {
                                owned_body = e.to_json();
                                (
                                    e.status,
                                    "application/json",
                                    ResponseBody::Slice(owned_body.as_bytes()),
                                )
                            }
                        },
                        Err(_) => {
                            owned_body = "{\"error\":\"queue_full\",\"message\":\"agent tune queue full; token not consumed\"}".to_string();
                            (
                                "503 Service Unavailable",
                                "application/json",
                                ResponseBody::Slice(owned_body.as_bytes()),
                            )
                        }
                    },
                    ("GET" | "HEAD", "/healthz") => (
                        "200 OK",
                        "text/plain; charset=utf-8",
                        ResponseBody::Slice(b"ok\n"),
                    ),
                    _ => (
                        "404 Not Found",
                        "text/plain; charset=utf-8",
                        ResponseBody::Slice(b"not found\n"),
                    ),
                }
            };
            let hdr = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                if stream.write_all(hdr.as_bytes()).await.is_err() {
                    return;
                }
                if method != "HEAD" {
                    match body {
                        ResponseBody::Slice(bytes) => {
                            let _ = stream.write_all(bytes).await;
                        }
                        ResponseBody::Rope(rope) => {
                            for chunk in &rope.chunks {
                                if stream.write_all(chunk).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            })
            .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use veer_common::{EdgeKey, NodeId};
    use veer_probe::gauge::SolvedEdge;
    use veer_probe::metrics::Counters;

    #[test]
    fn geomap_includes_remote_edge_nodes_null_coords_and_route_points() {
        let mut names = BTreeMap::new();
        names.insert(NodeId::new(1).unwrap(), "wat".to_string());
        let mut edges = BTreeMap::new();
        edges.insert(
            EdgeKey::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap()),
            SolvedEdge {
                delay_ms: 80.0,
                baseline_delay_ms: 78.0,
                p95_delay_ms: 82.0,
                raw_offset_ms: 80.0,
                rtt_ms: Some(160.0),
                indep_rtt_ms: Some(160.0),
                jitter_ms: 0.5,
                loss_short: 0.0,
                loss_long: 0.0,
                capacity_mbps: 300.0,
                residual_mbps: 299.0,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: false,
                attribution_valid: true,
                attribution_age_s: 0,
            },
        );
        let tel = TelemetrySnapshot {
            node_id: 1,
            node_name: "wat".to_string(),
            boot_epoch: 1,
            node_names: names,
            solution: Some(Arc::new(GaugeSolution {
                anchor_node: NodeId::new(1).unwrap(),
                node_potentials_ms: BTreeMap::new(),
                edges,
                cycles: vec![],
                negative_cycle_detected: false,
                negative_cycle_raw_detected: false,
                negative_cycles: Vec::new(),
                scoped_negative_cycle_nodes: None,
                robust_downweighted_pairs: 0,
                gauge_inconsistency_ms: 0.0,
                gauge_inconsistent: false,
            })),
            counters: Counters::default(),
            transports: Vec::new(),
        };
        let mut coords = BTreeMap::new();
        coords.insert("01".to_string(), [43.46, -80.52]);
        let paths = vec![PolicyPathSnapshot {
            name: "p1".to_string(),
            endpoint: 4,
            color: 10,
            table_id: 1010,
            dst_prefix: "10.99.4.0/24".to_string(),
            backend: "srv6-usid".to_string(),
            active_hops: vec![1, 4],
            backup_hops: vec![],
            active_cost_ms: 80.0,
            route_mtu: 1444,
            inner_mtu: 1380,
            summary: "srv6-usid encap.red [fd7e:7e00:4:d010::]".to_string(),
            switches: 1,
            runtime_switches: 0,
            frozen: false,
            degraded: false,
            in_sync: true,
            using_backup: false,
        }];
        let v: serde_json::Value =
            serde_json::from_str(&build_geomap_json(&tel, &paths, &coords)).unwrap();
        let nodes = v["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0]["id"], 1);
        assert_eq!(nodes[0]["lat"], 43.46);
        assert_eq!(nodes[1]["id"], 4);
        assert!(nodes[1]["lat"].is_null());
        assert_eq!(v["edges"][0]["source"], 1);
        assert_eq!(v["edges"][0]["target"], 4);
        assert_eq!(v["route_points"].as_array().unwrap().len(), 2);
    }

    fn golden_snapshot() -> ApiSnapshot {
        let id = |n| NodeId::new(n).unwrap();
        let edge = SolvedEdge {
            delay_ms: 80.25,
            baseline_delay_ms: 78.0,
            p95_delay_ms: 82.0,
            raw_offset_ms: 80.0,
            rtt_ms: None,
            indep_rtt_ms: None,
            jitter_ms: 0.5,
            loss_short: 0.0,
            loss_long: 0.125,
            capacity_mbps: 300.0,
            residual_mbps: 299.0,
            effective_mtu: 1420,
            mtu_verified: true,
            link_down: false,
            attribution_valid: true,
            attribution_age_s: 0,
        };
        let path = |name: &str, hops: Vec<u16>| PolicyPathSnapshot {
            name: name.to_string(),
            endpoint: 4,
            color: 10,
            table_id: 1010,
            dst_prefix: "10.99.4.0/24".to_string(),
            backend: "srv6-usid".to_string(),
            active_hops: hops,
            backup_hops: vec![],
            active_cost_ms: 80.5,
            route_mtu: 1444,
            inner_mtu: 1380,
            summary: "sid \"q\"".to_string(),
            switches: 1,
            runtime_switches: 0,
            frozen: false,
            degraded: false,
            in_sync: true,
            using_backup: false,
        };
        let mut snap = ApiSnapshot::default();
        snap.telemetry.node_id = 1;
        snap.telemetry.node_names = BTreeMap::from([(id(1), "wat".to_string())]);
        snap.telemetry.solution = Some(Arc::new(GaugeSolution {
            anchor_node: id(1),
            node_potentials_ms: BTreeMap::new(),
            edges: BTreeMap::from([(EdgeKey::new(id(1), id(4)), edge)]),
            cycles: vec![],
            negative_cycle_detected: false,
            negative_cycle_raw_detected: false,
            negative_cycles: Vec::new(),
            scoped_negative_cycle_nodes: None,
            robust_downweighted_pairs: 0,
            gauge_inconsistency_ms: 0.0,
            gauge_inconsistent: false,
        }));
        snap.coords = Arc::new(BTreeMap::from([("01".to_string(), [43.46, -80.52])]));
        snap.paths = vec![
            path("p1", vec![1, 4]),
            path("p2", vec![]),
            path("p3", vec![4]),
        ];
        snap
    }

    const GEOMAP_GOLDEN: &str = r#"{"headend":1,"nodes":[{"id":1,"name":"wat","lat":43.46,"lon":-80.52},{"id":4,"name":"node-4","lat":null,"lon":null}],"edges":[{"source":1,"target":4,"src_lat":43.46,"src_lon":-80.52,"dst_lat":null,"dst_lon":null,"delay_ms":80.25,"jitter_ms":0.5,"loss_long":0.125,"capacity_mbps":300.0,"residual_mbps":299.0,"link_down":false}],"active_routes":[{"policy":"p1","color":10,"hops":[1,4],"sid_stack":"sid \"q\"","cost_ms":80.5,"using_backup":false},{"policy":"p2","color":10,"hops":[],"sid_stack":"sid \"q\"","cost_ms":80.5,"using_backup":false},{"policy":"p3","color":10,"hops":[4],"sid_stack":"sid \"q\"","cost_ms":80.5,"using_backup":false}],"route_points":[{"policy":"p1","color":10,"seq":0,"node_id":1,"lat":43.46,"lon":-80.52,"sid_stack":"sid \"q\""},{"policy":"p1","color":10,"seq":1,"node_id":4,"lat":null,"lon":null,"sid_stack":"sid \"q\""},{"policy":"p3","color":10,"seq":0,"node_id":4,"lat":null,"lon":null,"sid_stack":"sid \"q\""}]}"#;

    #[test]
    fn geomap_bytes_match_contiguous_golden() {
        let mut cache = LazyApiCache::default();
        cache.publish(golden_snapshot());
        let rope = render_rope(&golden_snapshot(), RopeEndpoint::Geomap);
        assert_eq!(rope.len, GEOMAP_GOLDEN.len());
        assert_eq!(rope.to_string_concat(), GEOMAP_GOLDEN);
        assert_eq!(
            cache.get_rope(RopeEndpoint::Geomap).to_string_concat(),
            GEOMAP_GOLDEN
        );
    }

    fn assert_full_chunks(rope: &RenderedBody, expected: &str) {
        assert!(rope.chunks.len() >= 3, "fixture must span several chunks");
        for c in &rope.chunks[..rope.chunks.len() - 1] {
            assert_eq!(c.len(), METRICS_CHUNK_SIZE);
        }
        assert_eq!(rope.len, expected.len());
        assert_eq!(rope.to_string_concat(), expected);
    }

    fn large_l2_snapshot(n: u16) -> ApiSnapshot {
        let seg: std::net::Ipv6Addr = "fd7e:7e00:7:f801::".parse().unwrap();
        let meta: Vec<_> = (0..n)
            .map(|i| crate::planner::L2ServiceStaticMeta {
                name: format!("eline-{i}").into(),
                egress: 7,
                color: 10,
                ac_iface: "veth-ac1".into(),
                vlan: i,
                vlan_strip: false,
                local_dx2_func: 0xf801,
                remote_dx2_func: 0xf801,
                dx2_sid: seg,
            })
            .collect();
        let status = crate::planner::L2ServiceCompactStatus {
            state: "simulated",
            reason: "simulate_install",
            n_segs: 1,
            hdr_len: 54,
            max_frame: 1380,
            segs: [seg, std::net::Ipv6Addr::UNSPECIFIED],
        };
        ApiSnapshot {
            l2: L2ApiSnapshot {
                execution_mode: "simulate",
                l2_write_enabled: false,
                pin_dir: Arc::from(veer_common::DEFAULT_L2_PW_PIN_DIR),
                static_meta: meta.into(),
                statuses: vec![status; usize::from(n)].into(),
                stats: None,
            },
            ..Default::default()
        }
    }

    #[test]
    fn geomap_chunk_rope_spans_full_chunks() {
        let mut snap = golden_snapshot();
        let template = snap.paths[0].clone();
        snap.paths = (0..600)
            .map(|i| PolicyPathSnapshot {
                name: format!("p{i}"),
                ..template.clone()
            })
            .collect();
        let mut flat = Vec::new();
        write_geomap_json(&snap.telemetry, &snap.paths, &snap.coords, &mut flat).unwrap();
        let flat = String::from_utf8(flat).unwrap();
        assert_full_chunks(&render_rope(&snap, RopeEndpoint::Geomap), &flat);
    }

    #[test]
    fn l2_chunk_rope_byte_identical() {
        let snap = large_l2_snapshot(1792);
        let old = serde_json::to_string_pretty(&snap.l2).unwrap();
        assert_full_chunks(&render_rope(&snap, RopeEndpoint::L2), &old);
    }

    #[test]
    fn geomap_empty_solution_and_paths() {
        let body = render_rope(&ApiSnapshot::default(), RopeEndpoint::Geomap).to_string_concat();
        assert_eq!(
            body,
            r#"{"headend":0,"nodes":[],"edges":[],"active_routes":[],"route_points":[]}"#
        );
    }

    #[test]
    fn rope_cache_skips_oversize_and_rejects_stale_generation() {
        for ep in [RopeEndpoint::Graph, RopeEndpoint::Geomap, RopeEndpoint::L2] {
            let body = |len: usize| {
                Arc::new(RenderedBody {
                    chunks: vec![vec![b'x'; len].into_boxed_slice()],
                    len,
                })
            };
            let mut cache = LazyApiCache::default();
            cache.publish(ApiSnapshot::default());
            let (gen_id, _) = cache.take_stale_rope_for_render(ep).unwrap_err();

            cache.store_rendered_rope(ep, gen_id, body(262_145));
            assert_eq!(cache.render_count, 1);
            assert!(cache.try_get_cached_rope(ep).is_none());

            cache.store_rendered_rope(ep, gen_id, body(262_144));
            assert_eq!(cache.render_count, 2);
            assert!(cache.try_get_cached_rope(ep).is_some());
            assert!(cache.take_stale_rope_for_render(ep).is_ok());

            cache.publish(ApiSnapshot::default());
            cache.store_rendered_rope(ep, gen_id, body(4));
            assert_eq!(cache.render_count, 2);
            assert!(cache.try_get_cached_rope(ep).is_none());
        }
    }

    #[test]
    fn lazy_api_cache_skips_unscraped_generations() {
        let mut cache = LazyApiCache::default();
        for _ in 0..15 {
            cache.publish(ApiSnapshot::default());
        }
        assert_eq!(cache.render_count, 0);
        let _ = cache.get_metrics();
        assert_eq!(cache.render_count, 1);
        let _ = cache.get_metrics();
        assert_eq!(cache.render_count, 1);
    }

    #[test]
    fn flex_endpoint_and_prometheus_metrics_render() {
        let mut cache = LazyApiCache::default();
        let mut snap = ApiSnapshot::default();
        Arc::make_mut(&mut snap.flex_algos).push(FlexAlgoStatusSnapshot {
            algo: 128,
            table_id: 1601,
            route_proto: 201,
            capability_ready: true,
            participating: true,
            participants: vec![1, 2, 3],
            used_rtt_fallback: false,
            min_cycle_weight: 5.0,
            repairs_direct_lfa: 2,
            repairs_protected: 1,
            repairs_unencodable: 4,
            repairs_budget_exceeded: 0,
            repairs_unreachable: 0,
            plr_hold_active: true,
            plr_failed_neighbors: vec![2],
        });
        snap.extra.flex_dataplane_errors = 3;
        cache.publish(snap);

        let flex_json = cache.get_flex();
        let parsed: serde_json::Value = serde_json::from_str(&flex_json).unwrap();
        assert_eq!(parsed[0]["algo"], 128);
        assert_eq!(parsed[0]["plr_hold_active"], true);

        let prom = cache.get_metrics();
        assert!(prom.contains("te_flex_participants{algo=\"128\"} 3"));
        assert!(prom.contains("te_flex_plr_hold_active{algo=\"128\"} 1"));
        assert!(prom.contains("te_flex_tilfa_repairs{algo=\"128\",status=\"protected\"} 1"));
        assert!(prom.contains("te_flex_tilfa_repairs{algo=\"128\",status=\"unencodable\"} 4"));
        assert!(prom.contains("te_flex_dataplane_errors_total 3"));
        assert!(prom.contains("te_execution_mode 0"));
        assert!(prom.contains("te_write_blocked_total 0"));
        let plan_json = cache.get_plan();
        assert!(serde_json::from_str::<serde_json::Value>(&plan_json).is_ok());
    }

    #[test]
    fn wg_endpoint_and_prometheus_omit_ip_and_pubkey_labels() {
        let mut cache = LazyApiCache::default();
        let mut snap = ApiSnapshot::default();
        Arc::make_mut(&mut snap.wg_peers).push(WgPeerStatusSnapshot {
            peer_id: 2,
            peer_name: "sjc".to_string(),
            iface: "wg-sjc".to_string(),
            nat_type: crate::wg_nat::NatClassification::ConeEim,
            reflector_count: 2,
            endpoint: Some("<redacted>".to_string()),
            last_handshake_age_s: Some(12),
            rx_bytes: 1000,
            tx_bytes: 2000,
        });
        snap.extra.wg_punch_attempts = 1;
        snap.extra.wg_endpoint_updates = 1;
        cache.publish(snap);

        let j = cache.get_wg();
        let parsed: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(parsed[0]["nat_type"], "cone-eim");
        let prom = cache.get_metrics();
        assert!(prom.contains("te_wg_nat_type{peer=\"sjc\",iface=\"wg-sjc\"} 2"));
        assert!(prom.contains("te_wg_punch_attempts_total 1"));
        assert!(!prom.contains("pubkey"));
        assert!(!prom.contains("endpoint="));
    }

    #[test]
    fn control_plane_counters_monotonic_and_constant_cardinality() {
        let mut c = ControlPlaneCounters::default();
        c.record_tx(ControlFrameKind::Probe, ControlTxPath::Origin, 72);
        c.record_tx(ControlFrameKind::Probe, ControlTxPath::Origin, 72);
        let fake_lsa =
            [((veer_common::PROTOCOL_VERSION << 4) | (veer_common::MsgType::EdgeLsa as u8))];
        c.record_tx_wire(&fake_lsa, ControlTxPath::Origin, 220);
        c.record_tx_wire(&fake_lsa, ControlTxPath::Relay, 220);
        c.record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Accepted);
        c.record_rx(ControlFrameKind::EdgeLsa, ControlRxResult::Duplicate);
        c.record_rx(ControlFrameKind::EdgeTransport, ControlRxResult::Rejected);

        let mut cache = LazyApiCache::default();
        let mut snap = ApiSnapshot::default();
        snap.extra.control = c;
        cache.publish(snap);
        let prom = cache.get_metrics();

        assert!(prom.contains("te_control_tx_bytes_total{kind=\"probe\",path=\"origin\"} 144"));
        assert!(prom.contains("te_control_tx_packets_total{kind=\"probe\",path=\"origin\"} 2"));
        assert!(prom.contains("te_control_tx_bytes_total{kind=\"edge_lsa\",path=\"origin\"} 220"));
        assert!(prom.contains("te_control_tx_bytes_total{kind=\"edge_lsa\",path=\"relay\"} 220"));
        assert!(
            prom.contains("te_control_rx_frames_total{kind=\"edge_lsa\",result=\"accepted\"} 1")
        );
        assert!(
            prom.contains("te_control_rx_frames_total{kind=\"edge_lsa\",result=\"duplicate\"} 1")
        );
        assert!(prom
            .contains("te_control_rx_frames_total{kind=\"edge_transport\",result=\"rejected\"} 1"));

        let tx_bytes_series = prom
            .lines()
            .filter(|l| l.starts_with("te_control_tx_bytes_total{"))
            .count();
        let tx_pkts_series = prom
            .lines()
            .filter(|l| l.starts_with("te_control_tx_packets_total{"))
            .count();
        let rx_series = prom
            .lines()
            .filter(|l| l.starts_with("te_control_rx_frames_total{"))
            .count();
        assert_eq!(tx_bytes_series, 14);
        assert_eq!(tx_pkts_series, 14);
        assert_eq!(rx_series, 18);
        let db_series = prom
            .lines()
            .filter(|l| l.starts_with("te_flood_db_"))
            .count();
        let orig_series = prom
            .lines()
            .filter(|l| l.starts_with("te_lsa_originat"))
            .count();
        let relay_series = prom
            .lines()
            .filter(|l| l.starts_with("te_flood_relay_frames_total{"))
            .count();
        assert_eq!(db_series, 42);
        assert_eq!(orig_series, 21);
        assert_eq!(relay_series, 30);
        assert_eq!(
            tx_bytes_series + tx_pkts_series + rx_series + db_series + orig_series + relay_series,
            139
        );
    }

    #[test]
    fn prometheus_series_count_matches_estimate() {
        use std::collections::BTreeMap;
        use veer_common::{EdgeKey, NodeId};
        use veer_probe::gauge::{CycleReport, GaugeSolution, SolvedEdge};
        use veer_probe::metrics::TransportMetricSnapshot;

        let n = 6usize;
        let d = n - 1;
        let mut node_potentials_ms = BTreeMap::new();
        let mut edges = BTreeMap::new();
        for u in 1..=(n as u16) {
            let nu = NodeId::new(u).unwrap();
            node_potentials_ms.insert(nu, 0.0);
            for v in 1..=(n as u16) {
                if u == v {
                    continue;
                }
                edges.insert(
                    EdgeKey::new(nu, NodeId::new(v).unwrap()),
                    SolvedEdge {
                        delay_ms: 10.0,
                        baseline_delay_ms: 10.0,
                        p95_delay_ms: 11.0,
                        raw_offset_ms: 10.0,
                        rtt_ms: Some(20.0),
                        indep_rtt_ms: Some(20.0),
                        loss_long: 0.0,
                        loss_short: 0.0,
                        jitter_ms: 0.2,
                        capacity_mbps: 100.0,
                        residual_mbps: 90.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: false,
                        attribution_valid: true,
                        attribution_age_s: 0,
                    },
                );
            }
        }
        let cycles = vec![
            CycleReport {
                label: "1->2->3->1".to_string(),
                nodes: vec![
                    NodeId::new(1).unwrap(),
                    NodeId::new(2).unwrap(),
                    NodeId::new(3).unwrap(),
                ],
                forward_sum_ms: 30.0,
                reverse_sum_ms: Some(30.0),
                indep_rtt_sum_ms: Some(60.0),
                closure_error_ms: Some(0.1),
            },
            CycleReport {
                label: "1->3->4->1".to_string(),
                nodes: vec![
                    NodeId::new(1).unwrap(),
                    NodeId::new(3).unwrap(),
                    NodeId::new(4).unwrap(),
                ],
                forward_sum_ms: 30.0,
                reverse_sum_ms: Some(30.0),
                indep_rtt_sum_ms: Some(60.0),
                closure_error_ms: Some(0.1),
            },
        ];

        let mut snap = ApiSnapshot::default();
        snap.telemetry.node_id = 1;
        snap.telemetry.solution = Some(Arc::new(GaugeSolution {
            anchor_node: NodeId::new(1).unwrap(),
            node_potentials_ms,
            edges,
            cycles,
            gauge_inconsistency_ms: 0.1,
            gauge_inconsistent: false,
            negative_cycle_detected: false,
            negative_cycle_raw_detected: false,
            negative_cycles: Vec::new(),
            scoped_negative_cycle_nodes: None,
            robust_downweighted_pairs: 0,
        }));
        // 5 peers, 1 multi-transport peer (2 transports) -> total_transports=6, multi_adj_transports=2.
        for p in 2..=(n as u16) {
            let pid = NodeId::new(p).unwrap();
            snap.telemetry
                .counters
                .adj_configured_mtu
                .insert((pid, format!("wg-{p}-4")), 1420);
            snap.telemetry
                .counters
                .adj_effective_mtu
                .insert((pid, format!("wg-{p}-4")), 1420);
            snap.telemetry
                .counters
                .adj_mtu_verified
                .insert((pid, format!("wg-{p}-4")), true);
        }
        let n2 = NodeId::new(2).unwrap();
        snap.telemetry
            .counters
            .adj_configured_mtu
            .insert((n2, "wg-2-6".to_string()), 1400);
        snap.telemetry
            .counters
            .adj_effective_mtu
            .insert((n2, "wg-2-6".to_string()), 1400);
        snap.telemetry
            .counters
            .adj_mtu_verified
            .insert((n2, "wg-2-6".to_string()), true);
        for (tid, iface) in [(1u8, "wg-2-4"), (2u8, "wg-2-6")] {
            snap.telemetry.transports.push(TransportMetricSnapshot {
                peer_id: 2,
                peer_name: "n2".to_string(),
                transport_id: tid,
                transport_name: format!("t{tid}"),
                iface: iface.to_string(),
                underlay: "ipv4".to_string(),
                is_reference: tid == 1,
                active_outbound: tid == 1,
                delta_ms_vs_ref: Some(0.0),
                jitter_ms: 0.1,
                loss_short: 0.0,
                loss_long: 0.0,
                indep_rtt_ms: Some(20.0),
                asymmetry_divergence_ms: Some(0.0),
                effective_mtu: 1400,
                mtu_verified: true,
                rx_mbps: 1.0,
                link_down: false,
                iface_down: false,
                peer_reported_active_tx: 1,
                mismatch_fallback: false,
            });
        }
        snap.paths.push(PolicyPathSnapshot {
            name: "c10".to_string(),
            endpoint: 4,
            color: 10,
            table_id: 1010,
            dst_prefix: "10.10.0.0/24".to_string(),
            backend: "srv6-usid".to_string(),
            active_hops: vec![1, 4],
            backup_hops: vec![],
            active_cost_ms: 10.0,
            route_mtu: 1380,
            inner_mtu: 1380,
            summary: "fd7e::".to_string(),
            switches: 1,
            runtime_switches: 0,
            frozen: false,
            degraded: false,
            in_sync: true,
            using_backup: false,
        });
        snap.extra.sbfd.push(SbfdMetricsSnapshot {
            enabled: true,
            policy: "c30".to_string(),
            ..Default::default()
        });
        Arc::make_mut(&mut snap.flex_algos).push(FlexAlgoStatusSnapshot {
            algo: 128,
            table_id: 1128,
            route_proto: 200,
            capability_ready: true,
            participating: true,
            participants: vec![1, 2, 3],
            used_rtt_fallback: false,
            min_cycle_weight: 5.0,
            repairs_direct_lfa: 1,
            repairs_protected: 1,
            repairs_unencodable: 0,
            repairs_budget_exceeded: 0,
            repairs_unreachable: 0,
            plr_hold_active: false,
            plr_failed_neighbors: vec![],
        });

        for local_only in [false, true] {
            snap.extra.prometheus_local_edges_only = local_only;
            let prom = render_metrics_only(&snap);
            let actual = prom
                .lines()
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .count();
            let est = veer_common::scale::estimate_prometheus_series_with_cycles(
                n, d, 6, 2, 1, 1, 1, 2, local_only,
            );
            assert_eq!(
                actual, est,
                "local_edges_only={local_only}: rendered {actual} != estimate {est}"
            );
        }
    }

    #[test]
    fn switch_timing_histograms_render_buckets_sum_and_count() {
        let mut snap = ApiSnapshot::default();
        snap.extra.switch_histograms.install.observe_millis(4.0);
        snap.extra
            .switch_histograms
            .detection
            .observe_millis(2500.0);
        let prom = render_metrics_only(&snap);
        assert!(prom.contains("te_policy_switch_install_seconds_bucket{le=\"0.005\"} 1"));
        assert!(prom.contains("te_policy_switch_install_seconds_sum 0.004"));
        assert!(prom.contains("te_policy_switch_install_seconds_count 1"));
        assert!(prom.contains("te_policy_switch_detection_seconds_bucket{le=\"2.5\"} 1"));
        assert!(prom.contains("te_policy_switch_detection_seconds_bucket{le=\"+Inf\"} 1"));
        assert!(prom.contains("te_policy_switch_detection_seconds_count 1"));
    }

    #[test]
    fn offthread_cache_hit_miss_and_stale_generation_rejection() {
        let mut cache = LazyApiCache::default();
        let s1 = ApiSnapshot {
            events_gen: 7,
            ..Default::default()
        };
        cache.publish(s1);

        // First lookup misses and returns generation 1 + cloned Arc<ApiSnapshot>.
        let (gen1, _snap1) = cache.take_stale_metrics_for_render().unwrap_err();
        assert_eq!(gen1, 1);

        // Storing matching generation populates cache and increments render_count.
        let r1 = Arc::new(RenderedBody {
            chunks: vec![b"m_v1".to_vec().into_boxed_slice()],
            len: 4,
        });
        cache.store_rendered_metrics(gen1, r1);
        assert_eq!(cache.render_count, 1);
        assert_eq!(
            cache.try_get_cached_metrics().unwrap().to_string_concat(),
            "m_v1"
        );

        // Publish generation 2; old gen1 payload must be rejected by store_rendered_metrics.
        let s2 = ApiSnapshot {
            events_gen: 7,
            ..Default::default()
        };
        cache.publish(s2);
        let (gen2, _snap2) = cache.take_stale_metrics_for_render().unwrap_err();
        assert_eq!(gen2, 2);
        let stale = Arc::new(RenderedBody {
            chunks: vec![b"stale_v1".to_vec().into_boxed_slice()],
            len: 8,
        });
        cache.store_rendered_metrics(gen1, stale);
        assert_eq!(cache.render_count, 1);
        assert!(cache.try_get_cached_metrics().is_none());

        // Events endpoint tracks events_gen independently from generation:
        // publishing a new generation with identical events_gen keeps cached events warm,
        // while advancing events_gen evicts the stale events string immediately.
        let (eg, _, _) = cache
            .take_stale_for_render(ApiEndpoint::Events)
            .unwrap_err();
        assert_eq!(eg, 7);
        cache.store_rendered(ApiEndpoint::Events, eg, Arc::new("ev_7".to_string()));
        assert_eq!(
            cache.try_get_cached(ApiEndpoint::Events).unwrap().as_str(),
            "ev_7"
        );
        cache.store_rendered_rope(
            RopeEndpoint::Graph,
            gen2,
            Arc::new(RenderedBody {
                chunks: vec![b"g_v2".to_vec().into_boxed_slice()],
                len: 4,
            }),
        );
        assert!(cache.try_get_cached_rope(RopeEndpoint::Graph).is_some());
        cache.publish(ApiSnapshot {
            events_gen: 7,
            ..Default::default()
        });
        assert!(cache.try_get_cached_rope(RopeEndpoint::Graph).is_none());
        assert!(cache.try_get_cached(ApiEndpoint::Events).is_some());
        cache.publish(ApiSnapshot {
            events_gen: 8,
            ..Default::default()
        });
        assert!(cache.try_get_cached(ApiEndpoint::Events).is_none());
    }

    #[test]
    fn graph_chunk_rope_byte_identical() {
        let mut snap = ApiSnapshot::default();
        snap.telemetry.node_id = 1;
        snap.telemetry.node_name = "n1".to_string();
        snap.telemetry.boot_epoch = 99;
        let mut node_potentials_ms = BTreeMap::new();
        let mut edges = BTreeMap::new();
        // N = 22 full mesh -> ~462 directed edges -> ~170+ KiB rendered JSON (>= 3 x 64 KiB chunks).
        for u in 1u16..=22 {
            let nu = NodeId::new(u).unwrap();
            node_potentials_ms.insert(nu, (u as f64) * 0.1);
            snap.telemetry.node_names.insert(nu, format!("node-{u}"));
            for v in 1u16..=22 {
                if u == v {
                    continue;
                }
                let nv = NodeId::new(v).unwrap();
                edges.insert(
                    veer_common::EdgeKey::new(nu, nv),
                    veer_probe::gauge::SolvedEdge {
                        delay_ms: 10.0 + (u + v) as f64 * 0.1,
                        baseline_delay_ms: 10.0,
                        p95_delay_ms: 12.0,
                        raw_offset_ms: 10.5,
                        rtt_ms: Some(20.0),
                        indep_rtt_ms: Some(20.1),
                        jitter_ms: 0.2,
                        loss_short: 0.0,
                        loss_long: 0.0,
                        capacity_mbps: 1000.0,
                        residual_mbps: 950.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: false,
                        attribution_valid: true,
                        attribution_age_s: 3,
                    },
                );
            }
        }
        snap.telemetry.solution = Some(Arc::new(veer_probe::gauge::GaugeSolution {
            anchor_node: NodeId::new(1).unwrap(),
            node_potentials_ms,
            edges,
            cycles: Vec::new(),
            negative_cycle_detected: false,
            negative_cycle_raw_detected: false,
            negative_cycles: Vec::new(),
            scoped_negative_cycle_nodes: None,
            robust_downweighted_pairs: 0,
            gauge_inconsistency_ms: 0.0,
            gauge_inconsistent: false,
        }));
        let rope = render_rope(&snap, RopeEndpoint::Graph);
        assert!(
            rope.chunks.len() >= 3,
            "expected >= 3 chunks, got {}",
            rope.chunks.len()
        );
        let flat = render_graph_json(&snap.telemetry);
        let mut v_rope: serde_json::Value = serde_json::from_str(&rope.to_string_concat()).unwrap();
        let mut v_flat: serde_json::Value = serde_json::from_str(&flat).unwrap();
        v_rope.as_object_mut().unwrap().remove("rss_bytes");
        v_flat.as_object_mut().unwrap().remove("rss_bytes");
        assert_eq!(v_rope, v_flat);
    }

    #[test]
    fn metrics_chunk_rope_byte_identical() {
        let mut snap = ApiSnapshot::default();
        snap.telemetry.node_id = 1;
        let mut node_potentials_ms = BTreeMap::new();
        let mut edges = BTreeMap::new();
        // N = 22 full mesh -> ~462 directed edges -> ~240+ KiB rendered metrics (>= 4 x 64 KiB chunks).
        for u in 1u16..=22 {
            let nu = NodeId::new(u).unwrap();
            node_potentials_ms.insert(nu, (u as f64) * 0.1);
            for v in 1u16..=22 {
                if u == v {
                    continue;
                }
                edges.insert(
                    EdgeKey::new(nu, NodeId::new(v).unwrap()),
                    SolvedEdge {
                        delay_ms: 12.5,
                        baseline_delay_ms: 12.0,
                        p95_delay_ms: 13.5,
                        raw_offset_ms: 12.5,
                        rtt_ms: Some(25.0),
                        indep_rtt_ms: Some(25.0),
                        loss_long: 0.0,
                        loss_short: 0.0,
                        jitter_ms: 0.25,
                        capacity_mbps: 1000.0,
                        residual_mbps: 900.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: false,
                        attribution_valid: true,
                        attribution_age_s: 0,
                    },
                );
            }
        }
        snap.telemetry.solution = Some(Arc::new(GaugeSolution {
            anchor_node: NodeId::new(1).unwrap(),
            node_potentials_ms,
            edges,
            cycles: Vec::new(),
            negative_cycle_detected: false,
            negative_cycle_raw_detected: false,
            negative_cycles: Vec::new(),
            scoped_negative_cycle_nodes: None,
            robust_downweighted_pairs: 0,
            gauge_inconsistency_ms: 0.05,
            gauge_inconsistent: false,
        }));
        snap.extra.relay.memo_hits = 42;
        snap.extra.relay.memo_misses = 7;
        snap.extra.sbfd_reflector_batches_total = 13;

        let mut flat = String::with_capacity(4096);
        render_metrics_to_with_rss(&snap, 12_345_678, &mut flat);
        let mut rope_w = ChunkRopeWriter::new();
        render_metrics_to_with_rss(&snap, 12_345_678, &mut rope_w);
        let rope = rope_w.finish();
        // Also exercise the production `render_metrics_rope` + `render_metrics_with_capacity` entry points.
        let prod_rope = render_metrics_rope(&snap);
        let prod_flat = render_metrics_with_capacity(&snap, 4096);
        assert!(prod_rope.len > 0 && !prod_flat.is_empty());
        assert_eq!(rope.len, flat.len());
        assert!(
            rope.chunks.len() >= 3,
            "expected >= 3 64 KiB chunks, got {}",
            rope.chunks.len()
        );
        for (i, ch) in rope.chunks.iter().enumerate() {
            assert!(
                ch.len() <= METRICS_CHUNK_SIZE,
                "chunk {i} exceeded 64 KiB: {}",
                ch.len()
            );
            if i + 1 < rope.chunks.len() {
                assert_eq!(
                    ch.len(),
                    METRICS_CHUNK_SIZE,
                    "non-final chunk {i} must be full 64 KiB"
                );
            }
        }
        assert_eq!(rope.to_string_concat(), flat);
        assert!(flat.contains("te_relay_memo_total{result=\"hit\"} 42"));
        assert!(flat.contains("te_relay_memo_total{result=\"miss\"} 7"));
        assert!(flat.contains("te_sbfd_reflector_batches_total 13"));
    }

    #[test]
    fn dry_run_offthread_same_json() {
        use crate::policy_guard::PolicyTuneSnapshot;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(2)
            .build()
            .unwrap();
        let mut pols = BTreeMap::new();
        pols.insert(
            "to-n2-c10".to_string(),
            PolicyTuneSnapshot {
                hysteresis_abs_ms: 3.0,
                hysteresis_rtt_pct: 0.10,
                confirm_ticks: 3,
                min_hold_s: 30,
                max_hold_s: 600,
                max_loss_ratio: 0.02,
            },
        );
        let guard_sync = Arc::new(PolicyGuard::new(
            true,
            Some("super-secret-test-token-1234567890".to_string()),
            10,
            pols.clone(),
        ));
        let guard_async = Arc::new(PolicyGuard::new(
            true,
            Some("super-secret-test-token-1234567890".to_string()),
            10,
            pols,
        ));
        let auth = Some("Bearer super-secret-test-token-1234567890".to_string());
        let valid_body = r#"{"policy":"to-n2-c10","confirm_ticks":4,"reason":"test offthread"}"#;
        let invalid_body = r#"{"policy":"to-n2-c10","unknown_field":true,"reason":"bad"}"#;

        let sync_ok = guard_sync
            .dry_run(auth.as_deref(), valid_body, 100)
            .unwrap();
        let (st_ok, async_ok) = rt.block_on(run_dry_run_offthread(
            Arc::clone(&guard_async),
            auth.clone(),
            valid_body.to_string(),
            100,
        ));
        assert_eq!(st_ok, "200 OK");
        assert_eq!(async_ok, sync_ok);

        let sync_err = guard_sync
            .dry_run(auth.as_deref(), invalid_body, 101)
            .unwrap_err();
        let (st_err, async_err) = rt.block_on(run_dry_run_offthread(
            guard_async,
            auth,
            invalid_body.to_string(),
            101,
        ));
        assert_eq!(st_err, sync_err.status);
        assert_eq!(async_err, sync_err.to_json());
    }

    #[test]
    fn l2_api_endpoint_renders_per_pw_json_and_stays_out_of_prometheus() {
        let mut cache = LazyApiCache::default();
        let snap = ApiSnapshot {
            l2: L2ApiSnapshot {
                execution_mode: "simulate",
                l2_write_enabled: false,
                pin_dir: Arc::from(veer_common::DEFAULT_L2_PW_PIN_DIR),
                static_meta: Arc::from([crate::planner::L2ServiceStaticMeta {
                    name: "eline-a".into(),
                    egress: 7,
                    color: 10,
                    ac_iface: "veth-ac1".into(),
                    vlan: 0,
                    vlan_strip: false,
                    local_dx2_func: 0xf801,
                    remote_dx2_func: 0xf801,
                    dx2_sid: "fd7e:7e00:1:f801::".parse().unwrap(),
                }]),
                statuses: Arc::from([crate::planner::L2ServiceCompactStatus {
                    state: "simulated",
                    reason: "simulate_install",
                    n_segs: 1,
                    hdr_len: 54,
                    max_frame: 1380,
                    segs: [
                        "fd7e:7e00:7:f801::".parse().unwrap(),
                        std::net::Ipv6Addr::UNSPECIFIED,
                    ],
                }]),
                stats: None,
            },
            ..Default::default()
        };
        cache.publish(snap);
        let l2_json = cache.get_rope(RopeEndpoint::L2).to_string_concat();
        let parsed: serde_json::Value = serde_json::from_str(&l2_json).expect("valid /v1/l2 JSON");
        assert_eq!(parsed["services"][0]["name"], "eline-a");
        assert_eq!(parsed["services"][0]["max_frame"], 1380);
        assert_eq!(parsed["services"][0]["segs"][0], "fd7e:7e00:7:f801::");
        // Per-PW detail must never appear in Prometheus /metrics.
        let metrics = cache.get_metrics();
        assert!(
            !metrics.contains("eline-a"),
            "per-PW name leaked into /metrics"
        );
    }
}
