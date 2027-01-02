use crate::config::ProbeConfig;
use crate::types::{Color, NodeId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Process execution mode controlling dataplane write authority (immutable for process lifetime).
/// Ordered by privilege: `Observe < Simulate < Apply` so CLI `--mode` can only downgrade privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionMode {
    /// Measure, flood LSAs, solve gauge, run S-BFD reflector, expose read-only API/metrics; zero CSPF writes.
    Observe,
    /// Run full CSPF & shadow planner diff against live kernel routes via `/v1/plan`; zero kernel writes.
    Simulate,
    /// Active kernel dataplane programming (default for backward compatibility).
    #[default]
    Apply,
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Simulate => "simulate",
            Self::Apply => "apply",
        }
    }

    pub fn as_metric_value(self) -> u8 {
        match self {
            Self::Observe => 0,
            Self::Simulate => 1,
            Self::Apply => 2,
        }
    }

    pub fn allows_dataplane_writes(self) -> bool {
        self == Self::Apply
    }

    pub fn parse_cli(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "observe" => Ok(Self::Observe),
            "simulate" => Ok(Self::Simulate),
            "apply" => Ok(Self::Apply),
            other => Err(format!(
                "invalid --mode '{other}' (expected observe|simulate|apply)"
            )),
        }
    }

    /// Computes effective execution mode as the lower-privilege minimum of CLI and config.
    /// CLI `--mode` can downgrade privilege (e.g. apply -> simulate/observe), never upgrade it.
    pub fn effective(cli: Option<Self>, config: Self) -> Self {
        match cli {
            Some(c) => c.min(config),
            None => config,
        }
    }
}

/// Which tunnel packets of a tenant the TC classifier drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TenantTunnels {
    /// Every packet that carries another one (IPIP, IPv6-in-IP, GRE, L2TP, MPLS-in-IP).
    #[default]
    DropAll,
    /// Only those addressed to this node, to a transport or MPLS gateway address of a neighbor in
    /// the configuration, or to multicast, broadcast or 0.0.0.0.
    DropLocal,
}

/// Pluggable Linux kernel data-plane backend selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DataplaneKind {
    #[default]
    Srv6Usid,
    Srv6Full,
    SrMpls,
}

impl DataplaneKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Srv6Usid => "srv6-usid",
            Self::Srv6Full => "srv6-full",
            Self::SrMpls => "sr-mpls",
        }
    }
}

/// Flood relay mode for control-plane packets (v0.5.0 PR 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RelayMode {
    /// Legacy v0.4.1 blind flooding to every neighbor except sender and origin (`d^2` copies).
    Blind,
    /// Demand-driven relay with `relay_rho` deterministic relays per `(origin, target)` plus
    /// unconditional fallback on unknown/unhealthy direct edges and blind urgent failure frames.
    #[default]
    Demand,
}

impl RelayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blind => "blind",
            Self::Demand => "demand",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObjectiveKind {
    /// Color 10: directed Bellman-Ford shortest path on asymmetric one-way latency.
    MinLatency,
    /// Color 20: two-phase widest path (max bottleneck width, tie-break by min latency).
    WidestPath,
    /// Color 30: node-disjoint (fallback undirected edge-disjoint) primary/backup pair (Suurballe/Bhandari).
    DisjointPair,
    /// Stage 6B: steer IPv4 policy traffic into a configured Flex-Algo (`flex_algo = Some(128..=255)`).
    FlexAlgo,
}

/// Explicit MPLS carrier neighbor configuration (decouples `sr-mpls` from WireGuard probe interfaces).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MplsNeighborCfg {
    pub iface: String,
    pub gateway: Ipv4Addr,
    pub mtu: u16,
}

/// A single headend SR Policy intent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub name: String,
    pub endpoint: NodeId,
    pub color: Color,
    pub objective: ObjectiveKind,
    /// Destination IPv4 prefix in canonical CIDR form (host bits must be zero).
    pub dst_prefix: String,
    /// Routing table ID (> 255 supported via RTA_TABLE).
    pub table_id: u32,
    /// Optional per-policy backend override.
    #[serde(default)]
    pub backend: Option<DataplaneKind>,
    /// Minimum capacity threshold (Mbps) for Color 20 pruning (soft fallback if unreachable),
    /// and capacity threshold for H21 `low_capacity_penalty_ms` on Color 10/30.
    #[serde(default)]
    pub min_capacity_mbps: Option<f64>,
    /// Optional headend-local soft latency penalty (ms, finite > 0.0; requires `min_capacity_mbps > 0.0`)
    /// added in Color 10 (`MinLatency`) and Color 30 (`DisjointPair`) to edges with
    /// `capacity_mbps < min_capacity_mbps` (`H21`).
    #[serde(default)]
    pub low_capacity_penalty_ms: Option<f64>,
    /// Maximum allowed one-way loss ratio (e.g., 0.02 = 2%) for Color 10/20 pruning.
    #[serde(default = "default_max_loss")]
    pub max_loss_ratio: f64,
    /// Optional Color 30 fast-probe destination IP inside endpoint VRF.
    #[serde(default)]
    pub fast_probe_dst: Option<Ipv4Addr>,
    /// Explicit local overlay source IP inside headend VRF for S-BFD sockets (prevents 0.0.0.0 underlay bind!).
    #[serde(default)]
    pub fast_probe_src: Option<Ipv4Addr>,
    #[serde(default)]
    pub primary_probe_table: Option<u32>,
    #[serde(default)]
    pub backup_probe_table: Option<u32>,
    /// Enable residual bandwidth in Color 20 (default false to prevent self-oscillation).
    #[serde(default)]
    pub use_residual_bw: bool,
    /// Optional per-policy SRv6 service function override (e.g. 0xD020 for vrf-c20).
    #[serde(default)]
    pub service_func: Option<u16>,
    /// Optional extra IPv6 SIDs prepended for srv6-full service chaining.
    #[serde(default)]
    pub service_chain_sids: Vec<String>,
    /// Optional hard minimum inner path MTU (bytes, `1280..=9000`) enforced across Color 10/20/30
    /// using conservative bucketed underlay MTU tiers (never relaxed on fallback; `F3`).
    #[serde(default)]
    pub min_path_mtu: Option<u16>,
    /// Required Flex-Algo ID (`128..=255`) when `objective = "flex-algo"`; must be omitted otherwise.
    #[serde(default)]
    pub flex_algo: Option<u8>,
}

fn default_max_loss() -> f64 {
    0.02
}

/// Abstract directed hop sequence emitted by CSPF (100% backend-agnostic).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbstractPath {
    pub hops: Vec<NodeId>,
    pub cost_ms: f64,
    pub path_rtt_ms: f64,
    pub min_capacity_mbps: f64,
    pub min_residual_mbps: f64,
    pub min_verified_mtu: u16,
    pub all_mtu_verified: bool,
}

/// Maximum number of configured Route C L2 E-Line services per node (`0xF800..=0xFEFF`, 1,792 slots).
pub const L2_MAX_SERVICES: usize = 1_792;

/// Default pinned map directory created by `scripts/ebpf/attach-l2pw.sh`.
pub const DEFAULT_L2_PW_PIN_DIR: &str = "/sys/fs/bpf/te_l2pw/maps";

/// A single Route C L2 E-Line pseudowire service definition (`[[l2_services]]`, v0.7.0 Wave 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L2ServiceConfig {
    pub name: String,
    /// Remote PE `NodeId`; must match a `[[policies]]` endpoint with the same color, or a configured Flex algo.
    pub egress: NodeId,
    /// Steering Color (`10`, `20`, `30`) or Flex-Algo ID (`128..=255`, 40 B carrier).
    pub color: u8,
    /// Customer Attachment Circuit (AC) interface inside the isolated target `netns`.
    pub ac_iface: String,
    /// `0` = port mode; `1..=4094` = 12-bit 802.1Q VLAN ID.
    #[serde(default)]
    pub vlan: u16,
    /// Strip outer 802.1Q VLAN tag on ingress (only valid when `vlan` is `1..=4094`).
    #[serde(default)]
    pub vlan_strip: bool,
    /// Local node's `End.DX2` function slot (`0xF800..=0xFEFF`).
    pub local_dx2_func: u16,
    /// Remote egress PE's `End.DX2` function slot (`0xF800..=0xFEFF`).
    pub remote_dx2_func: u16,
}

/// Complete `veerd` configuration file schema.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub probe: ProbeConfig,
    /// Execution mode (`observe`, `simulate`, or `apply`; default `apply`).
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    #[serde(default)]
    pub default_backend: DataplaneKind,
    /// Unassigned rt_protos ID (default 199; rejects <=15, 42=babel, 186..=192).
    #[serde(default = "default_route_proto")]
    pub route_proto: u8,
    #[serde(default = "default_vrf_name")]
    pub vrf_name: String,
    #[serde(default = "default_sr_dev")]
    pub sr_dev: String,
    #[serde(default = "default_usid_prefix")]
    pub usid_prefix: String,
    #[serde(default = "default_full_prefix")]
    pub full_prefix: String,
    #[serde(default = "default_service_func")]
    pub service_func: u16,
    #[serde(default = "default_fast_probe_port")]
    pub fast_probe_port: u16,
    #[serde(default = "default_hyst_abs_ms")]
    pub hysteresis_abs_ms: f64,
    #[serde(default = "default_hyst_pct")]
    pub hysteresis_rtt_pct: f64,
    #[serde(default = "default_confirm_ticks")]
    pub confirm_ticks: u32,
    #[serde(default = "default_min_hold_s")]
    pub min_hold_s: u64,
    #[serde(default = "default_max_hold_s")]
    pub max_hold_s: u64,
    #[serde(default = "default_decay_s")]
    pub decay_s: u64,
    /// Optional explicit MPLS carrier neighbors keyed by peer NodeId string (e.g. "2" -> mgre-sjc).
    #[serde(default)]
    pub mpls_neighbors: BTreeMap<String, MplsNeighborCfg>,
    /// Optional explicit MPLS adjacency labels keyed by "src->dst".
    #[serde(default)]
    pub mpls_adj_labels: BTreeMap<String, u32>,
    /// Optional explicit MPLS node service labels keyed by node_id string.
    #[serde(default)]
    pub mpls_node_labels: BTreeMap<String, u32>,
    /// Optional pinned BPF map directory for Stage 3 counter integration.
    #[serde(default)]
    pub ebpf_pin_dir: Option<String>,
    /// Which tunnel packets of a tenant the TC classifier drops. `drop-local` needs `ebpf_pin_dir`.
    #[serde(default)]
    pub tenant_tunnels: TenantTunnels,
    /// Optional pinned End.BPF stats map path for Stage 3 counter integration.
    #[serde(default)]
    pub end_bpf_pin_path: Option<String>,
    /// Optional explicit IPv4 bind address for the S-BFD reflector socket inside VRF.
    #[serde(default)]
    pub fast_probe_reflector_ip: Option<Ipv4Addr>,
    /// Color 30 end-to-end S-BFD-style keepalive interval (ms).
    #[serde(default = "default_fast_probe_interval_ms")]
    pub fast_probe_interval_ms: u64,
    /// Color 30 end-to-end S-BFD-style failover timeout (ms).
    #[serde(default = "default_fast_probe_timeout_ms")]
    pub fast_probe_timeout_ms: u64,
    /// Automatically install proto-owned IPv4 fwmark rules for configured policies.
    #[serde(default = "default_true")]
    pub manage_fwmark_rules: bool,
    /// Automatically maintain static (proto 4) IPv6 locator routes across adjacency flaps.
    #[serde(default = "default_true")]
    pub manage_locator_routes: bool,
    /// Optional VictoriaLogs JSONL ingest URL (e.g. "http://127.0.0.1:9428/insert/jsonline").
    #[serde(default)]
    pub victorialogs_url: Option<String>,
    /// Optional local append-only JSONL event log path (e.g. "/var/lib/srv6-lab/events.jsonl").
    #[serde(default)]
    pub event_log_path: Option<String>,
    /// Optional city-level [lat, lon] coordinates keyed by NodeId string for `/v1/geomap`.
    #[serde(default)]
    pub node_coords: BTreeMap<String, [f64; 2]>,
    /// Stage 5 bounded-write AI TE Agent API toggle (default false = strictly read-only).
    #[serde(default)]
    pub agent_write_enabled: bool,
    /// Bearer token required for `POST /v1/policies?dry_run=1` and `POST /v1/policies/tune`.
    #[serde(default)]
    pub api_write_token: Option<String>,
    /// Minimum interval between committed bounded-write parameter tunes (seconds).
    #[serde(default = "default_write_min_interval_s")]
    pub write_min_interval_s: u64,
    /// Stage 6 (P2-6): Export only local incoming/outgoing edges in Prometheus `/metrics` (O(E) total).
    #[serde(default)]
    pub prometheus_local_edges_only: bool,
    /// Stage 6 (P2-3): Configurable LSA flood TTL (1..=16, default 4).
    #[serde(default = "default_lsa_flood_ttl")]
    pub lsa_flood_ttl: u8,
    /// Stage 6 (P2-3): Interval for unconditional full-refresh LSA broadcast (seconds, default 4; clamped <= lsa_ttl_s / 2).
    #[serde(default = "default_lsa_full_refresh_s")]
    pub lsa_full_refresh_s: u64,
    /// v0.5.0: Minimum interval between delta-driven LSA / MsgType 9 / EdgeAttr originations (ms).
    /// When omitted (`None`), defaults to `2000` clamped to `min(lsa_full_refresh_s, lsa_ttl_s/2) * 1000`
    /// so v0.4.1 configs with small refresh/TTL remain valid. Set `0` to disable damping (legacy).
    #[serde(default)]
    pub lsa_min_interval_ms: Option<u64>,
    /// v0.5.0: Control-plane flood relay mode (`demand` default, `blind` for legacy v0.4.1 behavior).
    #[serde(default)]
    pub relay_mode: RelayMode,
    /// v0.5.0: Deterministic designated relay redundancy per `(origin, target)` under `demand` mode (`0..=8`, default `2`).
    #[serde(default = "default_relay_rho")]
    pub relay_rho: u8,
    /// Stage 6 (P2-5) / T1-3: Offload heavy gauge + CSPF computation to a dedicated worker thread.
    #[serde(default = "default_true")]
    pub offload_compute_thread: bool,
    /// T2-5: Allow one hold-down override per `max_hold_s` under severe active-path excursion (default false).
    #[serde(default)]
    pub severe_hold_override: bool,
    /// Stage 6 (P2-4, experimental): Use a single shared `SO_MARK`-cmsg `sendmmsg` socket for S-BFD TX.
    #[serde(default)]
    pub sbfd_shared_socket: bool,
    /// Stage 6A: Optional Flex-Algo definitions (RFC 9350 semantics; isolated proto/table/ULA).
    #[serde(default)]
    pub flex_algos: Vec<crate::flex_algo::FlexAlgoDef>,
    /// Stage 6A: Log shadow-mode edge risk scores (`te_edge_shadow_risk_score`); never enters SPF.
    #[serde(default)]
    pub shadow_risk_logging: bool,
    /// Node-level WireGuard NAT traversal role (default `disabled` for v0.1.0 compatibility).
    #[serde(default)]
    pub nat_role: crate::config::NatRole,
    /// Explicit authorization gate required before calling `WG_CMD_SET_DEVICE` (default `false`).
    /// Read it only through `wg_endpoint_writes()` / `wg_psk_writes()`.
    #[serde(default)]
    pub wg_write_enabled: bool,
    /// Endpoint-write gate; unset inherits `wg_write_enabled`.
    #[serde(default)]
    pub wg_endpoint_write_enabled: Option<bool>,
    /// PSK-write gate; unset inherits `wg_write_enabled`.
    #[serde(default)]
    pub wg_psk_write_enabled: Option<bool>,
    /// Optional explicit WireGuard interface list polled by `static-public` reflector nodes.
    #[serde(default)]
    pub wg_reflector_ifaces: Vec<String>,
    /// Optional JSON state path inside `StateDirectory` persisting original peer endpoints for `--rollback`.
    #[serde(default)]
    pub wg_state_path: Option<String>,
    /// Wave 2 (`v0.7.0` Track A): opt-in native `veer-pqk/1` hybrid ML-KEM-768 + X25519 WireGuard
    /// PSK rotation (`false` by default; requires `identity.mode != "off"` and PSK writes granted).
    #[serde(default)]
    pub wg_pq_psk_enabled: bool,
    /// Dedicated UDP port inside the WireGuard overlay for `veer-pqk/1` (`>= 1024`, default `52040`).
    #[serde(default = "default_wg_pq_port")]
    pub wg_pq_port: u16,
    /// Decommission flag: run one final M1..M4 commit installing an all-zero PSK on both peers, then halt.
    #[serde(default)]
    pub wg_pq_drain: bool,
    /// Optional explicit allowlist for custom isolated netns names outside `srv6-lab*` / `te<digits>`.
    /// Reserved names (`default`, `host`, `root`, `init`, `prod*`) remain rejected unconditionally.
    #[serde(default)]
    pub allowed_custom_netns: Vec<String>,
    /// Optional `[identity]` section for `veer/v3` Ed25519/X25519 node identity & E3 epoch negotiation (`O5`).
    #[serde(default)]
    pub identity: crate::identity::IdentityConfig,
    /// Regime A (`A2`): `MetricLsa` full refresh interval in seconds (`5..=300`, default `30`).
    #[serde(default = "default_metric_refresh_s")]
    pub metric_refresh_s: u64,
    /// Regime A (`A3`): `StructureLsa` full refresh interval in seconds (`30..=3600`, default `300`).
    #[serde(default = "default_structure_refresh_s")]
    pub structure_refresh_s: u64,
    /// Regime A (`A5`): opt-in shared PIC nexthop objects (`false` by default; probes kernel at startup).
    #[serde(default)]
    pub pic_nexthops: bool,
    /// Regime A (`A6`) + Wave 5 PR 11: maximum NEXT-C-SID containers (`1..=2`, default `2`;
    /// activates 11-hop multi-container encoding only when Stage 0 passed for running kernel &
    /// all live mesh nodes advertise `CAP16_MULTI_CONTAINER` bit 5).
    #[serde(default = "default_usid_max_containers")]
    pub usid_max_containers: u8,
    #[serde(default)]
    pub policies: Vec<PolicyRule>,
    /// Wave 4 (`v0.7.0` Track B Route C): opt-in L2 E-Line dataplane programming gate (`false` by default;
    /// requires Apply mode and `identity.mode != "off"` at runtime).
    #[serde(default)]
    pub l2_write_enabled: bool,
    /// Optional pinned BPF map directory for `te_l2_pw_map` and `te_l2_pw_stats`
    /// (defaults to `/sys/fs/bpf/te_l2pw/maps` matching `scripts/ebpf/attach-l2pw.sh`).
    #[serde(default)]
    pub l2_pw_pin_dir: Option<String>,
    /// Route C L2 E-Line pseudowire services multiplexed onto `(egress, color)` policies or Flex-Algos.
    #[serde(default)]
    pub l2_services: Vec<L2ServiceConfig>,
}

impl std::fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentConfig")
            .field("probe", &self.probe)
            .field("execution_mode", &self.execution_mode)
            .field("default_backend", &self.default_backend)
            .field("route_proto", &self.route_proto)
            .field("vrf_name", &self.vrf_name)
            .field("sr_dev", &self.sr_dev)
            .field("agent_write_enabled", &self.agent_write_enabled)
            .field(
                "api_write_token",
                &self.api_write_token.as_ref().map(|_| "<redacted>"),
            )
            .field("wg_write_enabled", &self.wg_write_enabled)
            .field("wg_endpoint_write_enabled", &self.wg_endpoint_write_enabled)
            .field("wg_psk_write_enabled", &self.wg_psk_write_enabled)
            .field("wg_pq_psk_enabled", &self.wg_pq_psk_enabled)
            .field("wg_pq_port", &self.wg_pq_port)
            .field("wg_pq_drain", &self.wg_pq_drain)
            .field("policies_len", &self.policies.len())
            .field("flex_algos_len", &self.flex_algos.len())
            .field("l2_write_enabled", &self.l2_write_enabled)
            .field("l2_services_len", &self.l2_services.len())
            .finish()
    }
}

impl AgentConfig {
    pub fn wg_endpoint_writes(&self) -> bool {
        self.wg_endpoint_write_enabled
            .unwrap_or(self.wg_write_enabled)
    }

    pub fn wg_psk_writes(&self) -> bool {
        self.wg_psk_write_enabled.unwrap_or(self.wg_write_enabled)
    }

    /// Mode downgrade: explicit per-kind grants must not survive observe/simulate.
    pub fn block_wg_writes(&mut self) {
        self.wg_write_enabled = false;
        self.wg_endpoint_write_enabled = Some(false);
        self.wg_psk_write_enabled = Some(false);
    }
}

fn default_route_proto() -> u8 {
    199
}
fn default_vrf_name() -> String {
    "vrf-c10".to_string()
}
fn default_sr_dev() -> String {
    "sr0".to_string()
}

/// Parse the compact `/32` ULA locator form used by the SRv6 configuration.
///
/// The wire and eBPF filters depend on this being exactly two hextets.  Accepting
/// arbitrary IPv6 text here would allow an empty or zero prefix to enable the
/// tenant filter with an unintended LPM entry.
pub fn parse_ula_prefix_32(value: &str) -> Result<(Ipv6Addr, u8), String> {
    let trimmed = value.trim();
    let normalized = trimmed.strip_suffix(':').unwrap_or(trimmed);
    let parts: Vec<&str> = normalized.split(':').collect();
    if parts.len() != 2 || parts.iter().any(|part| part.is_empty() || part.len() > 4) {
        return Err(format!(
            "invalid ULA /32 prefix '{value}' (expected exactly xxxx:xxxx)"
        ));
    }
    for part in &parts {
        if !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid ULA /32 prefix '{value}' (expected hexadecimal hextets)"
            ));
        }
    }
    let addr: Ipv6Addr = format!("{normalized}::")
        .parse()
        .map_err(|e| format!("invalid ULA /32 prefix '{value}': {e}"))?;
    let first = addr.segments()[0];
    if (first & 0xfe00) != 0xfc00 {
        return Err(format!(
            "invalid ULA /32 prefix '{value}' (must be within fc00::/7)"
        ));
    }
    Ok((addr, 32))
}

fn validate_bpf_pin_path(name: &str, value: &str) -> Result<(), String> {
    if !value.starts_with("/sys/fs/bpf/")
        || value.contains("..")
        || value.contains('\0')
        || value.len() > 256
    {
        return Err(format!(
            "invalid {name} '{value}': must stay under /sys/fs/bpf/ without '..'"
        ));
    }
    Ok(())
}

fn default_usid_prefix() -> String {
    "fd7e:7e00".to_string()
}
fn default_full_prefix() -> String {
    "fd7e:7e0f".to_string()
}
fn default_service_func() -> u16 {
    0xd010
}
fn default_fast_probe_port() -> u16 {
    52030
}
fn default_wg_pq_port() -> u16 {
    52040
}
fn default_hyst_abs_ms() -> f64 {
    3.0
}
fn default_hyst_pct() -> f64 {
    0.10
}
fn default_confirm_ticks() -> u32 {
    3
}
fn default_min_hold_s() -> u64 {
    30
}
fn default_max_hold_s() -> u64 {
    600
}
fn default_decay_s() -> u64 {
    300
}
fn default_fast_probe_interval_ms() -> u64 {
    20
}
fn default_fast_probe_timeout_ms() -> u64 {
    80
}
fn default_true() -> bool {
    true
}
fn default_write_min_interval_s() -> u64 {
    30
}
fn default_lsa_flood_ttl() -> u8 {
    4
}
fn default_lsa_full_refresh_s() -> u64 {
    4
}
fn default_metric_refresh_s() -> u64 {
    30
}
fn default_structure_refresh_s() -> u64 {
    300
}
fn default_usid_max_containers() -> u8 {
    2
}
fn default_relay_rho() -> u8 {
    2
}

impl AgentConfig {
    /// Returns the configured pinned BPF map directory for Route C L2 pseudowires,
    /// defaulting to `/sys/fs/bpf/te_l2pw/maps`.
    pub fn effective_l2_pw_pin_dir(&self) -> &str {
        self.l2_pw_pin_dir
            .as_deref()
            .unwrap_or(DEFAULT_L2_PW_PIN_DIR)
    }

    /// Effective LSA origination damping floor in ms.
    /// Defaults to `2000` clamped to `min(lsa_full_refresh_s, max(lsa_ttl_s/2, 1)) * 1000`
    /// when `lsa_min_interval_ms` is omitted.
    pub fn effective_lsa_min_interval_ms(&self) -> u64 {
        let cap = self
            .lsa_full_refresh_s
            .min((self.probe.lsa_ttl_s / 2).max(1))
            .saturating_mul(1000);
        self.lsa_min_interval_ms.unwrap_or_else(|| 2000u64.min(cap))
    }
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        let cfg: Self =
            basic_toml::from_str(raw).map_err(|e| format!("failed to parse agent TOML: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read agent config {}: {e}", path.display()))?;
        let cfg: Self = basic_toml::from_str(&raw)
            .map_err(|e| format!("failed to parse agent TOML {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.probe.validate()?;
        self.identity.validate()?;
        parse_ula_prefix_32(&self.usid_prefix).map_err(|e| format!("invalid usid_prefix: {e}"))?;
        parse_ula_prefix_32(&self.full_prefix).map_err(|e| format!("invalid full_prefix: {e}"))?;
        if self.probe.max_nodes.is_some_and(|n| n > 256)
            && (self.identity.mode == crate::identity::IdentityMode::Off
                || self.identity.wire_epoch == crate::identity::WireEpochMode::V2)
        {
            return Err(
                "probe.max_nodes > 256 (Regime A scale) requires [identity] mode != \"off\" and wire_epoch = \"auto\" (veer/v3)"
                    .to_string(),
            );
        }
        if !(5..=300).contains(&self.metric_refresh_s) {
            return Err(format!(
                "metric_refresh_s {} out of range 5..=300",
                self.metric_refresh_s
            ));
        }
        if !(30..=3600).contains(&self.structure_refresh_s) {
            return Err(format!(
                "structure_refresh_s {} out of range 30..=3600",
                self.structure_refresh_s
            ));
        }
        if !(1..=2).contains(&self.usid_max_containers) {
            return Err(format!(
                "usid_max_containers {} out of range 1..=2",
                self.usid_max_containers
            ));
        }
        for custom in &self.allowed_custom_netns {
            crate::netns::validate_netns_name(custom, &[], false)
                .map_err(|e| format!("invalid allowed_custom_netns entry '{custom}': {e}"))?;
        }
        crate::netns::validate_netns_name(&self.probe.netns, &self.allowed_custom_netns, true)?;
        // Reject well-known rt_protos (kernel/boot/static/babel=42/bgp=186..eigrp=192)
        if self.route_proto <= 15
            || self.route_proto == 42
            || (186..=192).contains(&self.route_proto)
        {
            return Err(format!(
                "invalid route_proto {}: conflicts with reserved rt_protos",
                self.route_proto
            ));
        }
        if self.service_func < 0xD000 {
            return Err(format!(
                "service_func 0x{:04x} must be in reserved function range 0xD000..=0xFFFF",
                self.service_func
            ));
        }
        if self.confirm_ticks == 0 {
            return Err("confirm_ticks must be >= 1".to_string());
        }
        if !(1..=16).contains(&self.lsa_flood_ttl) {
            return Err(format!(
                "lsa_flood_ttl {} must be in 1..=16",
                self.lsa_flood_ttl
            ));
        }
        if self.lsa_full_refresh_s == 0 {
            return Err("lsa_full_refresh_s must be >= 1".to_string());
        }
        let max_min_interval_ms = self
            .lsa_full_refresh_s
            .min((self.probe.lsa_ttl_s / 2).max(1))
            .saturating_mul(1000);
        if let Some(v) = self.lsa_min_interval_ms {
            if v != 0 && (v < 250 || v > max_min_interval_ms) {
                return Err(format!(
                    "lsa_min_interval_ms {v} must be 0 (disabled) or in 250..={max_min_interval_ms}"
                ));
            }
        }
        if self.relay_rho > 8 {
            return Err(format!("relay_rho {} must be in 0..=8", self.relay_rho));
        }
        if self.min_hold_s > self.max_hold_s {
            return Err("min_hold_s must be <= max_hold_s".to_string());
        }
        if self.decay_s == 0 {
            return Err("decay_s must be >= 1".to_string());
        }
        if !(self.hysteresis_abs_ms.is_finite() && self.hysteresis_abs_ms >= 1.0) {
            return Err("hysteresis_abs_ms must be finite and >= 1.0".to_string());
        }
        if !(self.hysteresis_rtt_pct.is_finite() && (0.0..=1.0).contains(&self.hysteresis_rtt_pct))
        {
            return Err("hysteresis_rtt_pct must be in [0.0, 1.0]".to_string());
        }
        // Validate explicit MPLS neighbors & labels (fail fast instead of silent fallback — Mythos M5).
        for (k, v) in &self.mpls_neighbors {
            let id: u16 = k
                .parse()
                .map_err(|_| format!("invalid mpls_neighbors key '{k}'"))?;
            let _ = NodeId::new(id)?;
            if v.iface.is_empty() || v.iface.len() > 15 {
                return Err(format!("invalid mpls_neighbors iface '{}'", v.iface));
            }
            if v.mtu < 1280 || v.mtu > 9000 {
                return Err(format!("invalid mpls_neighbors mtu {}", v.mtu));
            }
        }
        for (k, &lbl) in &self.mpls_adj_labels {
            let (a, b) = k
                .split_once("->")
                .ok_or_else(|| format!("invalid mpls_adj_labels key '{k}'"))?;
            let _ = NodeId::new(a.parse::<u16>().map_err(|_| format!("bad node in '{k}'"))?)?;
            let _ = NodeId::new(b.parse::<u16>().map_err(|_| format!("bad node in '{k}'"))?)?;
            if !(16..=(1 << 20) - 1).contains(&lbl) {
                return Err(format!("mpls label {lbl} out of valid range 16..=1048575"));
            }
        }
        for (k, &lbl) in &self.mpls_node_labels {
            let _ = NodeId::new(
                k.parse::<u16>()
                    .map_err(|_| format!("bad node key '{k}'"))?,
            )?;
            if !(16..=(1 << 20) - 1).contains(&lbl) {
                return Err(format!("mpls label {lbl} out of valid range 16..=1048575"));
            }
        }

        let mut names = BTreeSet::new();
        let mut flex_algos_seen = BTreeSet::new();
        let mut flex_tables_seen = BTreeSet::new();
        let mut flex_protos_seen = BTreeSet::new();
        let mut flex_prefixes_seen = BTreeSet::new();
        for fa in &self.flex_algos {
            fa.validate()?;
            if !flex_algos_seen.insert(fa.algo) {
                return Err(format!("duplicate flex_algo id {}", fa.algo));
            }
            if fa.route_proto == self.route_proto {
                return Err(format!(
                    "flex_algo {} route_proto {} conflicts with AgentConfig route_proto",
                    fa.algo, fa.route_proto
                ));
            }
            if !flex_protos_seen.insert(fa.route_proto) {
                return Err(format!(
                    "duplicate flex_algo route_proto {}",
                    fa.route_proto
                ));
            }
            if !flex_tables_seen.insert(fa.table_id) {
                return Err(format!("duplicate flex_algo table_id {}", fa.table_id));
            }
            parse_ula_prefix_32(&fa.ula_prefix).map_err(|e| {
                format!(
                    "flex_algo {} invalid ula_prefix '{}': {e}",
                    fa.algo, fa.ula_prefix
                )
            })?;
            let pfx_norm = fa.ula_prefix.trim_end_matches(':').to_ascii_lowercase();
            if pfx_norm == self.usid_prefix.trim_end_matches(':').to_ascii_lowercase()
                || pfx_norm == self.full_prefix.trim_end_matches(':').to_ascii_lowercase()
                || !flex_prefixes_seen.insert(pfx_norm)
            {
                return Err(format!(
                    "flex_algo {} ula_prefix '{}' conflicts with existing SRv6 prefix",
                    fa.algo, fa.ula_prefix
                ));
            }
        }
        // Opus P0-1 + Wave 5 PR 11: Flex-Algo / TI-LFA require per-peer interfaces because
        // WireGuard AllowedIPs overrides FIB gateways. Legacy uA (`ua_alloc = None`) caps Flex
        // participant IDs at 0x0FFF; opting every Flex-Algo into `ua_alloc = "local-index"` relaxes
        // the cap to `NODE_ID_MAX` (`0xCFFF`).
        if !self.flex_algos.is_empty() {
            let all_local_index = self
                .flex_algos
                .iter()
                .all(|fa| fa.ua_alloc == Some(crate::flex_algo::UaAlloc::LocalIndex));
            let max_flex_id = if all_local_index {
                crate::sid_space::NODE_ID_MAX
            } else {
                crate::sid_space::FLEX_PEER_ID_MAX
            };
            if self.probe.node_id.get() > max_flex_id {
                return Err(format!(
                    "flex_algos requires node_id <= 0x{max_flex_id:04x} ({max_flex_id}) (got {}); set ua_alloc = \"local-index\" to scale up to 0x{:04x}",
                    self.probe.node_id,
                    crate::sid_space::NODE_ID_MAX
                ));
            }
            let mut seen_ifaces = BTreeSet::new();
            for adj in &self.probe.adjacencies {
                if adj.peer_id.get() > max_flex_id {
                    return Err(format!(
                        "flex_algos requires peer_id <= {} (got {}) to avoid uA slot aliasing (set ua_alloc = \"local-index\" to scale up to {})",
                        max_flex_id,
                        adj.peer_id,
                        crate::sid_space::NODE_ID_MAX
                    ));
                }
                for tx in adj.resolved_transports() {
                    if !seen_ifaces.insert(tx.iface.clone()) {
                        return Err(format!(
                            "flex_algos requires unique per-transport iface names; duplicate iface '{}'",
                            tx.iface
                        ));
                    }
                    if let Some(nh6) = tx.remote_addr6 {
                        if nh6.is_unicast_link_local() {
                            return Err(format!(
                                "flex_algos rejects link-local remote_addr6 '{nh6}' for peer {} transport {} (use ULA/GUA for End.X nh6)",
                                adj.peer_id, tx.id
                            ));
                        }
                    }
                }
            }
            if !(crate::sid_space::FLEX_SERVICE_FUNC_MIN..=crate::sid_space::FLEX_SERVICE_FUNC_MAX)
                .contains(&self.service_func)
            {
                return Err(format!(
                    "flex_algos requires service_func in 0x{:04x}..=0x{:04x} (got 0x{:04x}) to avoid uA/DT4 collisions",
                    crate::sid_space::FLEX_SERVICE_FUNC_MIN,
                    crate::sid_space::FLEX_SERVICE_FUNC_MAX,
                    self.service_func
                ));
            }
        }
        // v0.4.0 boundary: pure sr-mpls nodes bind mgre to primary /30 and cannot steer across WG transports.
        let any_active_multi_tx = self
            .probe
            .adjacencies
            .iter()
            .any(|a| a.transport_mode != crate::config::TransportMode::PrimaryOnly);
        if any_active_multi_tx
            && self.default_backend == DataplaneKind::SrMpls
            && self
                .policies
                .iter()
                .all(|p| p.backend.unwrap_or(self.default_backend) == DataplaneKind::SrMpls)
        {
            return Err(
                "transport_mode='failover'/'per-direction' is not supported on pure sr-mpls nodes in v0.4.0 (use srv6-usid/srv6-full or primary-only)"
                    .to_string(),
            );
        }
        let mut table_dsts = BTreeSet::new();
        let mut probe_tables = BTreeSet::new();
        let full_pfx_norm = format!("{}:", self.full_prefix.to_ascii_lowercase());
        for p in &self.policies {
            if !names.insert(p.name.as_str()) {
                return Err(format!("duplicate policy name '{}'", p.name));
            }
            if p.endpoint == self.probe.node_id {
                return Err(format!("policy '{}' endpoint cannot equal headend", p.name));
            }
            if p.table_id <= 255 {
                return Err(format!(
                    "policy '{}' table_id {} must be > 255",
                    p.name, p.table_id
                ));
            }
            if !(p.max_loss_ratio.is_finite() && (0.0..=1.0).contains(&p.max_loss_ratio)) {
                return Err(format!(
                    "policy '{}' max_loss_ratio {} must be finite and in [0.0, 1.0]",
                    p.name, p.max_loss_ratio
                ));
            }
            if let Some(m) = p.min_path_mtu {
                if !(1280..=9000).contains(&m) {
                    return Err(format!(
                        "policy '{}' min_path_mtu {} out of range 1280..=9000",
                        p.name, m
                    ));
                }
            }
            if let Some(pen) = p.low_capacity_penalty_ms {
                if !matches!(
                    p.objective,
                    ObjectiveKind::MinLatency | ObjectiveKind::DisjointPair
                ) {
                    return Err(format!(
                        "policy '{}' low_capacity_penalty_ms is only supported on min-latency and disjoint-pair objectives",
                        p.name
                    ));
                }
                if !(pen.is_finite() && pen > 0.0) {
                    return Err(format!(
                        "policy '{}' low_capacity_penalty_ms {} must be finite and > 0.0",
                        p.name, pen
                    ));
                }
                let has_min_cap = p
                    .min_capacity_mbps
                    .is_some_and(|c| c.is_finite() && c > 0.0);
                if !has_min_cap {
                    return Err(format!(
                        "policy '{}' low_capacity_penalty_ms requires min_capacity_mbps > 0.0",
                        p.name
                    ));
                }
            }
            if flex_tables_seen.contains(&p.table_id) {
                return Err(format!(
                    "policy '{}' table_id {} conflicts with flex_algo table_id",
                    p.name, p.table_id
                ));
            }
            let (ip, plen) = parse_ipv4_cidr(&p.dst_prefix)?;
            if !table_dsts.insert((p.table_id, ip, plen)) {
                return Err(format!(
                    "duplicate policy (table_id={}, dst_prefix={})",
                    p.table_id, p.dst_prefix
                ));
            }
            if let Some(dst_probe) = p.fast_probe_dst {
                if p.fast_probe_src.is_none() {
                    return Err(format!(
                        "policy '{}' sets fast_probe_dst without explicit fast_probe_src",
                        p.name
                    ));
                }
                let (Some(pt), Some(bt)) = (p.primary_probe_table, p.backup_probe_table) else {
                    return Err(format!(
                        "policy '{}' sets fast_probe_dst without primary_probe_table/backup_probe_table",
                        p.name
                    ));
                };
                if pt <= 255
                    || bt <= 255
                    || pt == bt
                    || pt == p.table_id
                    || bt == p.table_id
                    || flex_tables_seen.contains(&pt)
                    || flex_tables_seen.contains(&bt)
                {
                    return Err(format!(
                        "policy '{}' has invalid/colliding probe tables ({pt}, {bt})",
                        p.name
                    ));
                }
                if !probe_tables.insert(pt) || !probe_tables.insert(bt) {
                    return Err(format!(
                        "policy '{}' reuses probe table id already assigned",
                        p.name
                    ));
                }
                let mask = if plen == 0 {
                    0u32
                } else {
                    !0u32 << (32 - plen)
                };
                if (u32::from(dst_probe) & mask) != (u32::from(ip) & mask) {
                    return Err(format!(
                        "policy '{}' fast_probe_dst {dst_probe} is outside dst_prefix {}",
                        p.name, p.dst_prefix
                    ));
                }
            } else if p.fast_probe_src.is_some()
                || p.primary_probe_table.is_some()
                || p.backup_probe_table.is_some()
            {
                return Err(format!(
                    "policy '{}' sets fast_probe_src/primary_probe_table/backup_probe_table without fast_probe_dst",
                    p.name
                ));
            }
            if let Some(sf) = p.service_func {
                if sf < crate::sid_space::L3_DECAP_MIN {
                    return Err(format!(
                        "policy '{}' service_func 0x{:04x} must be >= 0xD000",
                        p.name, sf
                    ));
                }
                if p.objective == ObjectiveKind::FlexAlgo && crate::sid_space::is_ua_range(sf) {
                    return Err(format!(
                        "policy '{}' Flex-Algo service_func 0x{:04x} falls in reserved uA range 0xE000..=0xEFFF",
                        p.name, sf
                    ));
                }
            }
            if p.objective == ObjectiveKind::FlexAlgo {
                let Some(aid) = p.flex_algo else {
                    return Err(format!(
                        "policy '{}' with objective=flex-algo requires flex_algo ID",
                        p.name
                    ));
                };
                if !flex_algos_seen.contains(&aid) {
                    return Err(format!(
                        "policy '{}' references unconfigured flex_algo {aid}",
                        p.name
                    ));
                }
            } else if p.flex_algo.is_some() {
                return Err(format!(
                    "policy '{}' sets flex_algo without objective=flex-algo",
                    p.name
                ));
            }
            if !p.service_chain_sids.is_empty() {
                let eff_backend = p.backend.unwrap_or(self.default_backend);
                if eff_backend != DataplaneKind::Srv6Full {
                    return Err(format!(
                        "policy '{}' service_chain_sids requires backend=srv6-full (got {})",
                        p.name,
                        eff_backend.as_str()
                    ));
                }
                if p.service_chain_sids.len() >= 5 {
                    return Err(format!(
                        "policy '{}' too many service_chain_sids ({}, max 4)",
                        p.name,
                        p.service_chain_sids.len()
                    ));
                }
                for sid_s in &p.service_chain_sids {
                    sid_s.parse::<std::net::Ipv6Addr>().map_err(|e| {
                        format!(
                            "policy '{}' invalid service_chain_sid '{sid_s}': {e}",
                            p.name
                        )
                    })?;
                    if !sid_s.to_ascii_lowercase().starts_with(&full_pfx_norm) {
                        return Err(format!(
                            "policy '{}' service_chain_sid '{sid_s}' outside full_prefix '{}'",
                            p.name, self.full_prefix
                        ));
                    }
                }
            }
        }
        for p in &self.policies {
            if probe_tables.contains(&p.table_id) {
                return Err(format!(
                    "policy '{}' table_id {} collides with another policy's probe table",
                    p.name, p.table_id
                ));
            }
        }
        if self.fast_probe_interval_ms == 0
            || self.fast_probe_timeout_ms < self.fast_probe_interval_ms.saturating_mul(3)
        {
            return Err("fast_probe_timeout_ms must be >= 3 * fast_probe_interval_ms".to_string());
        }
        if let Some(ref url) = self.victorialogs_url {
            let rest = url
                .strip_prefix("http://")
                .ok_or_else(|| format!("victorialogs_url '{url}' must start with http://"))?;
            if rest
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_whitespace())
            {
                return Err(format!(
                    "victorialogs_url '{url}' must not contain whitespace/CRLF"
                ));
            }
            let host_port = rest.split('/').next().unwrap_or("");
            if host_port.is_empty() || host_port.contains('@') {
                return Err(format!(
                    "victorialogs_url '{url}' must not contain userinfo"
                ));
            }
            let (host, port_s) = host_port
                .rsplit_once(':')
                .ok_or_else(|| format!("victorialogs_url '{url}' must specify host:port"))?;
            let port: u16 = port_s
                .parse()
                .map_err(|_| format!("invalid port '{port_s}' in victorialogs_url"))?;
            if host.is_empty() || port == 0 {
                return Err(format!("invalid host:port in victorialogs_url '{url}'"));
            }
        }
        for (k, &[lat, lon]) in &self.node_coords {
            let _ = NodeId::new(
                k.parse::<u16>()
                    .map_err(|_| format!("bad node_coords key '{k}'"))?,
            )?;
            if !lat.is_finite()
                || !lon.is_finite()
                || !(-90.0..=90.0).contains(&lat)
                || !(-180.0..=180.0).contains(&lon)
            {
                return Err(format!("invalid node_coords for '{k}': [{lat}, {lon}]"));
            }
        }
        if self.wg_write_enabled
            && self.nat_role == crate::config::NatRole::Disabled
            && !self.wg_pq_psk_enabled
        {
            return Err(
                "wg_write_enabled=true requires nat_role != disabled or wg_pq_psk_enabled=true"
                    .to_string(),
            );
        }
        if self.wg_endpoint_write_enabled == Some(true)
            && self.nat_role == crate::config::NatRole::Disabled
        {
            return Err("wg_endpoint_write_enabled=true requires nat_role != disabled".to_string());
        }
        if self.wg_psk_write_enabled == Some(true) && !self.wg_pq_psk_enabled {
            return Err("wg_psk_write_enabled=true requires wg_pq_psk_enabled=true".to_string());
        }
        if self.wg_endpoint_writes()
            && self.nat_role != crate::config::NatRole::Disabled
            && self
                .wg_state_path
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(
                "WireGuard endpoint writes (wg_endpoint_write_enabled, default wg_write_enabled) with nat_role != disabled require wg_state_path for rollback safety"
                    .to_string(),
            );
        }
        if self.wg_pq_drain && !self.wg_pq_psk_enabled {
            return Err("wg_pq_drain=true requires wg_pq_psk_enabled=true".to_string());
        }
        if self.wg_pq_psk_enabled {
            if self.identity.mode == crate::identity::IdentityMode::Off {
                return Err("wg_pq_psk_enabled=true requires identity.mode != off".to_string());
            }
            if !self.wg_psk_writes() {
                return Err(
                    "wg_pq_psk_enabled=true requires wg_psk_write_enabled=true (default: wg_write_enabled)"
                        .to_string(),
                );
            }
            if self.wg_pq_port < 1024
                || self.wg_pq_port == self.probe.probe_port
                || self.wg_pq_port == self.fast_probe_port
            {
                return Err(format!(
                    "wg_pq_port {} must be >= 1024 and distinct from probe_port ({}) and fast_probe_port ({})",
                    self.wg_pq_port, self.probe.probe_port, self.fast_probe_port
                ));
            }
        }
        for ifname in &self.wg_reflector_ifaces {
            if ifname.is_empty()
                || ifname.len() > 15
                || !ifname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(format!("invalid wg_reflector_ifaces entry '{ifname}'"));
            }
        }
        if self.agent_write_enabled {
            let bind_addr: std::net::SocketAddr = self.probe.metrics_bind.parse().map_err(|e| {
                format!(
                    "agent_write_enabled requires valid loopback metrics_bind '{}': {e}",
                    self.probe.metrics_bind
                )
            })?;
            if !bind_addr.ip().is_loopback() {
                return Err(format!(
                    "agent_write_enabled requires loopback metrics_bind (got '{}')",
                    self.probe.metrics_bind
                ));
            }
            match self.api_write_token.as_deref() {
                Some(t) if t.len() >= 32 => {}
                _ => {
                    return Err(
                        "agent_write_enabled requires api_write_token with length >= 32 bytes"
                            .to_string(),
                    );
                }
            }
        }
        if let Some(ref pdir) = self.l2_pw_pin_dir {
            validate_bpf_pin_path("l2_pw_pin_dir", pdir)?;
        }
        if let Some(ref pdir) = self.ebpf_pin_dir {
            validate_bpf_pin_path("ebpf_pin_dir", pdir)?;
        }
        if self.tenant_tunnels != TenantTunnels::DropAll && self.ebpf_pin_dir.is_none() {
            return Err(
                "tenant_tunnels = \"drop-local\" needs ebpf_pin_dir: veerd fills the classifier's list of local addresses there"
                    .to_string(),
            );
        }
        if let Some(ref path) = self.end_bpf_pin_path {
            validate_bpf_pin_path("end_bpf_pin_path", path)?;
        }
        if self.l2_services.len() > L2_MAX_SERVICES {
            return Err(format!(
                "l2_services count {} exceeds maximum {L2_MAX_SERVICES}",
                self.l2_services.len()
            ));
        }
        if !self.l2_services.is_empty() {
            let mut underlay_ifaces: BTreeSet<&str> = BTreeSet::new();
            underlay_ifaces.insert("lo");
            underlay_ifaces.insert(self.sr_dev.as_str());
            underlay_ifaces.insert(self.vrf_name.as_str());
            for adj in &self.probe.adjacencies {
                underlay_ifaces.insert(adj.iface.as_str());
                for t in &adj.transports {
                    underlay_ifaces.insert(t.iface.as_str());
                }
            }
            for mn in self.mpls_neighbors.values() {
                underlay_ifaces.insert(mn.iface.as_str());
            }

            let mut l2_names: BTreeSet<&str> = BTreeSet::new();
            let mut l2_dx2_funcs: BTreeSet<u16> = BTreeSet::new();
            let mut l2_ac_vlans: BTreeSet<(&str, u16)> = BTreeSet::new();
            for svc in &self.l2_services {
                if svc.name.is_empty()
                    || svc.name.len() > 64
                    || !svc
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                {
                    return Err(format!("invalid l2_services name '{}'", svc.name));
                }
                if !l2_names.insert(svc.name.as_str()) {
                    return Err(format!("duplicate l2_services name '{}'", svc.name));
                }
                if svc.egress == self.probe.node_id {
                    return Err(format!(
                        "l2_services '{}' egress {} cannot equal local node_id",
                        svc.name, svc.egress
                    ));
                }
                let is_l3_color = matches!(svc.color, 10 | 20 | 30);
                let is_flex_color = svc.color >= 128;
                if !is_l3_color && !is_flex_color {
                    return Err(format!(
                        "l2_services '{}' invalid color {} (expected 10, 20, 30, or 128..=255)",
                        svc.name, svc.color
                    ));
                }
                if svc.ac_iface.is_empty()
                    || svc.ac_iface.len() > 15
                    || svc.ac_iface == "."
                    || svc.ac_iface == ".."
                    || !svc
                        .ac_iface
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                {
                    return Err(format!(
                        "l2_services '{}' invalid ac_iface '{}'",
                        svc.name, svc.ac_iface
                    ));
                }
                if underlay_ifaces.contains(svc.ac_iface.as_str()) {
                    return Err(format!(
                        "l2_services '{}' ac_iface '{}' conflicts with loopback/sr_dev/vrf/underlay interface",
                        svc.name, svc.ac_iface
                    ));
                }
                if svc.vlan > 4094 {
                    return Err(format!(
                        "l2_services '{}' vlan {} out of range 0..=4094",
                        svc.name, svc.vlan
                    ));
                }
                if svc.vlan == 0 && svc.vlan_strip {
                    return Err(format!(
                        "l2_services '{}' vlan_strip=true requires 802.1Q vlan in 1..=4094 (not port mode vlan=0)",
                        svc.name
                    ));
                }
                if !l2_ac_vlans.insert((svc.ac_iface.as_str(), svc.vlan)) {
                    return Err(format!(
                        "l2_services '{}' duplicate (ac_iface='{}', vlan={})",
                        svc.name, svc.ac_iface, svc.vlan
                    ));
                }
                if !(crate::sid_space::L2_DX2_MIN..=crate::sid_space::L2_DX2_MAX)
                    .contains(&svc.local_dx2_func)
                {
                    return Err(format!(
                        "l2_services '{}' local_dx2_func 0x{:04x} out of End.DX2 range 0x{:04x}..=0x{:04x}",
                        svc.name,
                        svc.local_dx2_func,
                        crate::sid_space::L2_DX2_MIN,
                        crate::sid_space::L2_DX2_MAX
                    ));
                }
                if !(crate::sid_space::L2_DX2_MIN..=crate::sid_space::L2_DX2_MAX)
                    .contains(&svc.remote_dx2_func)
                {
                    return Err(format!(
                        "l2_services '{}' remote_dx2_func 0x{:04x} out of End.DX2 range 0x{:04x}..=0x{:04x}",
                        svc.name,
                        svc.remote_dx2_func,
                        crate::sid_space::L2_DX2_MIN,
                        crate::sid_space::L2_DX2_MAX
                    ));
                }
                if !l2_dx2_funcs.insert(svc.local_dx2_func) {
                    return Err(format!(
                        "l2_services '{}' duplicate local_dx2_func 0x{:04x}",
                        svc.name, svc.local_dx2_func
                    ));
                }
                // Gate W4 P2-14: Hard-reject DX2 function colliding with any L3 service_func
                // (prevents metric-128 End.DX2 overwriting an L3 End.DT4/End.DT6 decap /64).
                if svc.local_dx2_func == self.service_func
                    || self
                        .policies
                        .iter()
                        .any(|p| p.service_func == Some(svc.local_dx2_func))
                {
                    return Err(format!(
                        "l2_services '{}' local_dx2_func 0x{:04x} collides with L3 service_func",
                        svc.name, svc.local_dx2_func
                    ));
                }
                if is_l3_color {
                    let parent = self.policies.iter().find(|p| {
                        p.endpoint == svc.egress
                            && p.color.0 == svc.color
                            && p.objective != ObjectiveKind::FlexAlgo
                    });
                    let Some(parent) = parent else {
                        return Err(format!(
                            "l2_services '{}' has no matching [[policies]] for (egress={}, color={})",
                            svc.name, svc.egress, svc.color
                        ));
                    };
                    let eff_backend = parent.backend.unwrap_or(self.default_backend);
                    if eff_backend != DataplaneKind::Srv6Usid {
                        return Err(format!(
                            "l2_services '{}' parent policy '{}' uses backend '{}' (Route C L2 requires srv6-usid)",
                            svc.name,
                            parent.name,
                            eff_backend.as_str()
                        ));
                    }
                } else if !flex_algos_seen.contains(&svc.color) {
                    return Err(format!(
                        "l2_services '{}' references unconfigured flex_algo {}",
                        svc.name, svc.color
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Strictly parses a canonical IPv4 CIDR (rejects non-zero host bits like `10.99.4.1/24`).
pub fn parse_ipv4_cidr(cidr: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip_s, len_s) = cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR '{cidr}' (expected a.b.c.d/len)"))?;
    let ip: Ipv4Addr = ip_s
        .parse()
        .map_err(|e| format!("invalid IPv4 in CIDR '{cidr}': {e}"))?;
    let len: u8 = len_s
        .parse()
        .map_err(|e| format!("invalid prefix length in CIDR '{cidr}': {e}"))?;
    if len > 32 {
        return Err(format!("prefix length {len} > 32 in '{cidr}'"));
    }
    let mask = if len == 0 { 0u32 } else { !0u32 << (32 - len) };
    let raw = u32::from(ip);
    if (raw & !mask) != 0 {
        return Err(format!(
            "non-canonical CIDR '{cidr}': host bits must be zero"
        ));
    }
    Ok((ip, len))
}

#[derive(Debug, Clone, Serialize)]
pub struct TeEvent {
    pub ts_unix_ms: u64,
    pub node: String,
    pub policy: String,
    pub color: u8,
    pub backend: String,
    pub reason: String,
    pub old_hops: Vec<u16>,
    pub new_hops: Vec<u16>,
    #[serde(default)]
    pub old_summary: String,
    #[serde(default)]
    pub new_summary: String,
    pub old_cost_ms: Option<f64>,
    pub new_cost_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_age_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_wait_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_replies_during_evidence_wait: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_cidr_rejects_host_bits() {
        assert!(parse_ipv4_cidr("10.99.4.0/24").is_ok());
        assert!(parse_ipv4_cidr("10.99.4.20/32").is_ok());
        assert!(parse_ipv4_cidr("10.99.4.1/24").is_err());
    }

    #[test]
    fn locator_prefix_parser_is_strict_and_ula_scoped() {
        assert_eq!(parse_ula_prefix_32("fd7e:7e00").unwrap().1, 32);
        assert_eq!(parse_ula_prefix_32("fd7e:7e00:").unwrap().1, 32);
        for invalid in [
            "",
            "::",
            "fd7e",
            "fd7e:7e00::",
            "fd7e:7e00:1234",
            "2001:db8",
        ] {
            assert!(
                parse_ula_prefix_32(invalid).is_err(),
                "accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn agent_write_requires_loopback_and_strong_token() {
        let base_toml = |bind: &str, tok: &str| {
            format!(
                r#"
agent_write_enabled = true
api_write_token = "{tok}"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab-s5"
metrics_bind = "{bind}"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
adjacencies = []
"#
            )
        };
        let non_loop: AgentConfig =
            basic_toml::from_str(&base_toml("192.0.2.1:9186", "a".repeat(32).as_str())).unwrap();
        assert!(non_loop.validate().is_err());
        let short_tok: AgentConfig =
            basic_toml::from_str(&base_toml("127.0.0.1:19186", "too-short")).unwrap();
        assert!(short_tok.validate().is_err());
        let ok_cfg: AgentConfig =
            basic_toml::from_str(&base_toml("127.0.0.1:19186", "a".repeat(32).as_str())).unwrap();
        assert!(ok_cfg.validate().is_ok());
    }

    fn wg_gate_cfg(top: &str) -> Result<AgentConfig, String> {
        let raw = format!(
            r#"
{top}
[identity]
mode = "enforce"
mesh_admin_pk = "{}"
node_key_path = "/tmp/k"
registry_path = "/tmp/r"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab-wg"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
adjacencies = []
"#,
            "aa".repeat(32)
        );
        let cfg: AgentConfig = basic_toml::from_str(&raw).map_err(|e| e.to_string())?;
        cfg.validate()?;
        Ok(cfg)
    }

    const NAT_UMBRELLA: &str =
        "nat_role = \"nat-dynamic\"\nwg_state_path = \"/tmp/wg.json\"\nwg_write_enabled = true\n";

    #[test]
    fn wg_gates_inherit_legacy_umbrella() {
        let off = wg_gate_cfg("").unwrap();
        assert!(!off.wg_endpoint_writes() && !off.wg_psk_writes());
        let on = wg_gate_cfg(NAT_UMBRELLA).unwrap();
        assert!(on.wg_endpoint_writes() && on.wg_psk_writes());
    }

    #[test]
    fn wg_gate_override_narrows_and_grants_independently() {
        let narrowed = wg_gate_cfg(&format!(
            "{NAT_UMBRELLA}wg_endpoint_write_enabled = false\n"
        ))
        .unwrap();
        assert!(!narrowed.wg_endpoint_writes() && narrowed.wg_psk_writes());
        let psk = wg_gate_cfg("wg_pq_psk_enabled = true\nwg_psk_write_enabled = true\n").unwrap();
        assert!(!psk.wg_endpoint_writes() && psk.wg_psk_writes());
        let ep = wg_gate_cfg(
            "nat_role = \"nat-dynamic\"\nwg_state_path = \"/tmp/wg.json\"\nwg_endpoint_write_enabled = true\n",
        )
        .unwrap();
        assert!(ep.wg_endpoint_writes() && !ep.wg_psk_writes());
    }

    #[test]
    fn wg_psk_gate_false_with_pq_enabled_rejected() {
        let err = wg_gate_cfg(
            "wg_write_enabled = true\nwg_pq_psk_enabled = true\nwg_psk_write_enabled = false\n",
        )
        .unwrap_err();
        assert!(
            err.contains("wg_psk_write_enabled") && err.contains("wg_write_enabled"),
            "{err}"
        );
        let err = wg_gate_cfg("wg_psk_write_enabled = true\n").unwrap_err();
        assert!(err.contains("requires wg_pq_psk_enabled"), "{err}");
    }

    #[test]
    fn wg_explicit_endpoint_true_with_nat_disabled_rejected() {
        let err = wg_gate_cfg("wg_endpoint_write_enabled = true\n").unwrap_err();
        assert!(err.contains("wg_endpoint_write_enabled"), "{err}");
    }

    #[test]
    fn wg_legacy_pq_only_config_still_valid() {
        let cfg = wg_gate_cfg("wg_write_enabled = true\nwg_pq_psk_enabled = true\n").unwrap();
        assert!(cfg.wg_endpoint_writes() && cfg.wg_psk_writes());
    }

    #[test]
    fn wg_state_path_required_only_for_endpoint_writes() {
        let nat = "nat_role = \"nat-dynamic\"\n";
        let err = wg_gate_cfg(&format!("{nat}wg_write_enabled = true\n")).unwrap_err();
        assert!(err.contains("wg_state_path"), "{err}");
        let err = wg_gate_cfg(&format!("{nat}wg_endpoint_write_enabled = true\n")).unwrap_err();
        assert!(err.contains("wg_state_path"), "{err}");
        wg_gate_cfg(&format!(
            "{nat}wg_write_enabled = true\nwg_endpoint_write_enabled = false\n"
        ))
        .unwrap();
    }

    #[test]
    fn block_wg_writes_overrides_explicit_true() {
        let mut cfg = wg_gate_cfg(&format!(
            "{NAT_UMBRELLA}wg_pq_psk_enabled = true\nwg_endpoint_write_enabled = true\nwg_psk_write_enabled = true\n"
        ))
        .unwrap();
        cfg.block_wg_writes();
        assert!(!cfg.wg_write_enabled);
        assert!(!cfg.wg_endpoint_writes() && !cfg.wg_psk_writes());
    }

    #[test]
    fn flex_algo_rejects_shared_iface_and_validates_policy_binding() {
        let dup_iface = r#"
[[flex_algos]]
algo = 128

[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab-fa"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg0"
local_addr = "10.98.0.1"
remote_addr = "10.98.0.2"
configured_mtu = 1420
capacity_mbps = 100.0

[[probe.adjacencies]]
peer_id = 3
peer_name = "n3"
iface = "wg0"
local_addr = "10.98.0.1"
remote_addr = "10.98.0.3"
configured_mtu = 1420
capacity_mbps = 100.0
"#;
        let cfg: AgentConfig = basic_toml::from_str(dup_iface).unwrap();
        assert!(cfg.validate().is_err());

        let bad_pol = r#"
[[flex_algos]]
algo = 128

[[policies]]
name = "fa-missing"
endpoint = 4
color = 10
objective = "flex-algo"
dst_prefix = "10.99.4.0/24"
table_id = 1040

[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab-fa"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#;
        let cfg2: AgentConfig = basic_toml::from_str(bad_pol).unwrap();
        assert!(cfg2.validate().is_err());

        let ok_pol = bad_pol.replace("table_id = 1040", "table_id = 1040\nflex_algo = 128");
        let cfg3: AgentConfig = basic_toml::from_str(&ok_pol).unwrap();
        assert!(cfg3.validate().is_ok());

        let mut bad_decay = cfg3.clone();
        bad_decay.decay_s = 0;
        assert!(bad_decay.validate().is_err());

        let mut bad_loss = cfg3;
        bad_loss.policies[0].max_loss_ratio = 1.5;
        assert!(bad_loss.validate().is_err());
        bad_loss.policies[0].max_loss_ratio = f64::NAN;
        assert!(bad_loss.validate().is_err());
    }

    #[test]
    fn allowed_custom_netns_opt_in_and_reserved_guard() {
        let mk = |netns: &str, custom: &str| {
            format!(
                r#"
allowed_custom_netns = [{custom}]
[probe]
node_id = 1
node_name = "n1"
netns = "{netns}"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
adjacencies = []
"#
            )
        };
        assert!(basic_toml::from_str::<AgentConfig>(&mk("corp-te1", ""))
            .unwrap()
            .validate()
            .is_err());
        assert!(
            basic_toml::from_str::<AgentConfig>(&mk("corp-te1", "\"corp-te1\""))
                .unwrap()
                .validate()
                .is_ok()
        );
        assert!(basic_toml::from_str::<AgentConfig>(&mk("root", "\"root\""))
            .unwrap()
            .validate()
            .is_err());
        assert!(
            basic_toml::from_str::<AgentConfig>(&mk("srv6-lab", "\"prod-net\""))
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn reject_probe_tables_without_fast_probe_dst_or_reserved_table() {
        let orphan_main = r#"
[[policies]]
name = "p1"
endpoint = 2
color = 30
objective = "disjoint-pair"
dst_prefix = "10.99.2.0/24"
table_id = 1030
primary_probe_table = 1031
backup_probe_table = 254

[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#;
        let cfg: AgentConfig = basic_toml::from_str(orphan_main).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn execution_mode_only_downgrades_privilege() {
        assert_eq!(
            ExecutionMode::effective(None, ExecutionMode::Apply),
            ExecutionMode::Apply
        );
        assert_eq!(
            ExecutionMode::effective(Some(ExecutionMode::Simulate), ExecutionMode::Apply),
            ExecutionMode::Simulate
        );
        assert_eq!(
            ExecutionMode::effective(Some(ExecutionMode::Observe), ExecutionMode::Simulate),
            ExecutionMode::Observe
        );
        // CLI cannot upgrade observe/simulate to apply.
        assert_eq!(
            ExecutionMode::effective(Some(ExecutionMode::Apply), ExecutionMode::Observe),
            ExecutionMode::Observe
        );
        assert_eq!(
            ExecutionMode::effective(Some(ExecutionMode::Apply), ExecutionMode::Simulate),
            ExecutionMode::Simulate
        );
        assert!(!ExecutionMode::Observe.allows_dataplane_writes());
        assert!(!ExecutionMode::Simulate.allows_dataplane_writes());
        assert!(ExecutionMode::Apply.allows_dataplane_writes());
    }

    #[test]
    fn agent_validate_enforces_multi_transport_boundaries() {
        let base = r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2-4"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
remote_addr6 = "fd7e:7e01:12::2"
configured_mtu = 1420
capacity_mbps = 300.0
transport_mode = "per-direction"

[[probe.adjacencies.transports]]
id = 2
name = "v6"
iface = "wg-n2-6"
local_addr = "10.98.212.1"
remote_addr = "10.98.212.2"
remote_addr6 = "fd7e:7e01:212::2"
configured_mtu = 1400
underlay = "ipv6"
"#;
        AgentConfig::from_toml_str(base).unwrap();

        // Pure sr-mpls with non-primary-only transport_mode must fail fast.
        let mpls = base.replace("srv6-usid", "sr-mpls");
        assert!(AgentConfig::from_toml_str(&mpls).is_err());

        // Flex-Algo rejects link-local remote_addr6 on extra transports too.
        let flex_ll = format!(
            "{}\n[[flex_algos]]\nalgo = 128\nula_prefix = \"fd7e:7e80\"\ntable_id = 1128\nroute_proto = 200\n",
            base.replace("fd7e:7e01:212::2", "fe80::2")
        );
        assert!(AgentConfig::from_toml_str(&flex_ll).is_err());
    }

    #[test]
    fn v06_configs_without_penalty_unchanged() {
        let v06 = r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
probe_port = 52010
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 1000.0

[[policies]]
name = "to-n2-c10"
endpoint = 2
color = 10
objective = "min-latency"
dst_prefix = "10.97.2.0/24"
table_id = 1010
"#;
        let cfg = AgentConfig::from_toml_str(v06).expect("v0.6 config must remain valid");
        assert_eq!(cfg.policies[0].low_capacity_penalty_ms, None);

        // Valid H21 config with both min_capacity_mbps > 0 and low_capacity_penalty_ms > 0.
        let valid_h21 = format!("{v06}min_capacity_mbps = 100.0\nlow_capacity_penalty_ms = 50.0\n");
        let cfg_h21 = AgentConfig::from_toml_str(&valid_h21).expect("valid H21 config");
        assert_eq!(cfg_h21.policies[0].low_capacity_penalty_ms, Some(50.0));

        // Penalty without min_capacity_mbps must fail validation.
        let missing_cap = format!("{v06}low_capacity_penalty_ms = 50.0\n");
        assert!(AgentConfig::from_toml_str(&missing_cap).is_err());

        // Non-positive or non-finite penalty must fail validation.
        let zero_pen = format!("{v06}min_capacity_mbps = 100.0\nlow_capacity_penalty_ms = 0.0\n");
        assert!(AgentConfig::from_toml_str(&zero_pen).is_err());
        let neg_pen = format!("{v06}min_capacity_mbps = 100.0\nlow_capacity_penalty_ms = -5.0\n");
        assert!(AgentConfig::from_toml_str(&neg_pen).is_err());
        // Gate W3 P2-12: WidestPath must reject low_capacity_penalty_ms to keep cost units consistent.
        let widest_pen = format!(
            "{}min_capacity_mbps = 100.0\nlow_capacity_penalty_ms = 50.0\n",
            v06.replace("min-latency", "widest-path")
        );
        assert!(AgentConfig::from_toml_str(&widest_pen).is_err());
    }

    #[test]
    fn v06_configs_still_validate() {
        // Representative v0.6.0 config with Regime A + Flex-Algo + multi-transport + policies
        // and zero v0.7.0 L2/PQ keys must continue to parse and validate with default l2_write_enabled=false.
        let v06 = r#"
execution_mode = "apply"
default_backend = "srv6-usid"
route_proto = 199
usid_prefix = "fd7e:7e00"
service_func = 0xD010
metric_refresh_s = 30
structure_refresh_s = 300
usid_max_containers = 1

[probe]
node_id = 1
node_name = "pe1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "pe2"
iface = "wg-pe2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
remote_addr6 = "fd7e:7e01:12::2"
configured_mtu = 1420
capacity_mbps = 500.0

[[flex_algos]]
algo = 128
ula_prefix = "fd7e:7e80"
table_id = 1601
route_proto = 201

[[policies]]
name = "to-pe2-c10"
endpoint = 2
color = 10
objective = "min-latency"
dst_prefix = "10.99.2.0/24"
table_id = 1010
"#;
        let cfg = AgentConfig::from_toml_str(v06).expect("v0.6 config must remain valid");
        assert!(!cfg.l2_write_enabled);
        assert!(cfg.l2_services.is_empty());
        assert_eq!(cfg.effective_l2_pw_pin_dir(), DEFAULT_L2_PW_PIN_DIR);
        assert!(crate::sid_space::audit_config_sid_partition(&cfg).is_empty());
    }

    #[test]
    fn l2_services_validation_matrix() {
        let base = r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "pe1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 7
peer_name = "pe7"
iface = "wg-pe7"
local_addr = "10.98.17.1"
remote_addr = "10.98.17.2"
remote_addr6 = "fd7e:7e01:17::2"
configured_mtu = 1420
capacity_mbps = 500.0

[[flex_algos]]
algo = 128
ula_prefix = "fd7e:7e80"
table_id = 1601
route_proto = 201

[[policies]]
name = "to-pe7-c10"
endpoint = 7
color = 10
objective = "min-latency"
dst_prefix = "10.99.7.0/24"
table_id = 1010

[[policies]]
name = "to-pe7-c20-full"
endpoint = 7
color = 20
objective = "widest-path"
dst_prefix = "10.99.7.128/25"
table_id = 1020
backend = "srv6-full"
"#;
        // Valid: two PWs multiplexing on the same (egress=7, color=10) policy + one Flex-Algo PW.
        let valid = format!(
            "{base}
[[l2_services]]
name = \"eline-a\"
egress = 7
color = 10
ac_iface = \"veth-ac1\"
vlan = 0
vlan_strip = false
local_dx2_func = 0xF801
remote_dx2_func = 0xF801

[[l2_services]]
name = \"eline-b\"
egress = 7
color = 10
ac_iface = \"veth-ac1\"
vlan = 100
vlan_strip = true
local_dx2_func = 0xF802
remote_dx2_func = 0xF802

[[l2_services]]
name = \"eline-flex\"
egress = 7
color = 128
ac_iface = \"veth-ac2\"
vlan = 0
vlan_strip = false
local_dx2_func = 0xFEFF
remote_dx2_func = 0xF800
"
        );
        let cfg = AgentConfig::from_toml_str(&valid).expect("valid L2 services config");
        assert!(!cfg.l2_write_enabled);
        assert_eq!(cfg.l2_services.len(), 3);
        assert!(crate::sid_space::audit_config_sid_partition(&cfg).is_empty());

        let mk_one = |extra: &str| {
            format!(
                "{base}
[[l2_services]]
{extra}
"
            )
        };

        // 1. Out-of-range local_dx2_func (< 0xF800 and > 0xFEFF)
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nlocal_dx2_func=0xF7FF\nremote_dx2_func=0xF801"
        )).is_err());
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nlocal_dx2_func=0xFF00\nremote_dx2_func=0xF801"
        )).is_err());
        // 2. Out-of-range remote_dx2_func
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xD010"
        )).is_err());
        // 3. Invalid color (neither 10/20/30 nor 128..=255)
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=40\nac_iface=\"ac0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        // 4. Missing matching policy (egress=7, color=30 not configured)
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=30\nac_iface=\"ac0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        // 5. Parent policy uses srv6-full instead of srv6-usid
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=20\nac_iface=\"ac0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        // 6. Unconfigured Flex-Algo 129
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=129\nac_iface=\"ac0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        // 7. Self egress
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=1\ncolor=128\nac_iface=\"ac0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        // 8. AC collides with underlay/sr_dev/lo
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=10\nac_iface=\"wg-pe7\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=10\nac_iface=\"sr0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        // 9. VLAN out of range and vlan_strip in port mode
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nvlan=4095\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        assert!(AgentConfig::from_toml_str(&mk_one(
            "name=\"a\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nvlan=0\nvlan_strip=true\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801"
        )).is_err());
        // 10. Duplicate name, duplicate local_dx2_func, duplicate (ac_iface, vlan)
        let dup_name = format!(
            "{base}
[[l2_services]]
name=\"dup\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801
[[l2_services]]
name=\"dup\"\negress=7\ncolor=10\nac_iface=\"ac1\"\nlocal_dx2_func=0xF802\nremote_dx2_func=0xF802
"
        );
        assert!(AgentConfig::from_toml_str(&dup_name).is_err());
        let dup_dx2 = format!(
            "{base}
[[l2_services]]
name=\"a\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801
[[l2_services]]
name=\"b\"\negress=7\ncolor=10\nac_iface=\"ac1\"\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF802
"
        );
        assert!(AgentConfig::from_toml_str(&dup_dx2).is_err());
        let dup_ac_vlan = format!(
            "{base}
[[l2_services]]
name=\"a\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nvlan=10\nlocal_dx2_func=0xF801\nremote_dx2_func=0xF801
[[l2_services]]
name=\"b\"\negress=7\ncolor=10\nac_iface=\"ac0\"\nvlan=10\nlocal_dx2_func=0xF802\nremote_dx2_func=0xF802
"
        );
        assert!(AgentConfig::from_toml_str(&dup_ac_vlan).is_err());
        // 11. Bad l2_pw_pin_dir
        let bad_pin = format!("l2_pw_pin_dir = \"/tmp/evil\"\n{base}");
        assert!(AgentConfig::from_toml_str(&bad_pin).is_err());
        assert_eq!(
            AgentConfig::from_toml_str(base).unwrap().tenant_tunnels,
            TenantTunnels::DropAll
        );
        let no_pins = format!("tenant_tunnels = \"drop-local\"\n{base}");
        assert!(AgentConfig::from_toml_str(&no_pins)
            .unwrap_err()
            .contains("needs ebpf_pin_dir"));
        let local = format!("ebpf_pin_dir = \"/sys/fs/bpf/te_stage3/maps\"\n{no_pins}");
        assert_eq!(
            AgentConfig::from_toml_str(&local).unwrap().tenant_tunnels,
            TenantTunnels::DropLocal
        );
        let bad_ebpf_pin = format!("ebpf_pin_dir = \"/tmp/evil\"\n{base}");
        assert!(AgentConfig::from_toml_str(&bad_ebpf_pin).is_err());
        let bad_end_bpf = format!("end_bpf_pin_path = \"/sys/fs/bpf/../evil\"\n{base}");
        assert!(AgentConfig::from_toml_str(&bad_end_bpf).is_err());
        // 11b. Gate W4 P2-14: DX2 colliding with legacy L3 service_func is a hard validation error
        let mut l3_coll = cfg.clone();
        l3_coll.service_func = 0xF801;
        assert!(l3_coll.validate().is_err());
        let mut pol_coll = cfg.clone();
        pol_coll.policies[0].service_func = Some(0xF801);
        assert!(pol_coll.validate().is_err());
        // 12. Exceeding 1,792 services rejected
        let mut over = cfg.clone();
        over.l2_services.clear();
        for i in 0..=(L2_MAX_SERVICES as u16) {
            over.l2_services.push(L2ServiceConfig {
                name: format!("pw-{i}"),
                egress: NodeId::new(7).unwrap(),
                color: 10,
                ac_iface: format!("ac{}", i / 4000),
                vlan: (i % 4000) + 1,
                vlan_strip: false,
                local_dx2_func: 0xF800 + (i % 1792),
                remote_dx2_func: 0xF800,
            });
        }
        assert!(over.validate().is_err());
    }

    #[test]
    fn local_index_relaxes_flex_node_id_to_0xcfff() {
        let mk = |extra_fa: &str, peer_id: u16| {
            format!(
                r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = {peer_id}
peer_name = "p-hi"
iface = "wg-hi"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
remote_addr6 = "fd7e:7e01:12::2"
configured_mtu = 1420
capacity_mbps = 500.0

[[flex_algos]]
algo = 128
ula_prefix = "fd7e:7e80"
table_id = 1601
route_proto = 201
{extra_fa}
"#
            )
        };
        // Default (ua_alloc = None) MUST reject peer_id > 0x0FFF.
        assert!(AgentConfig::from_toml_str(&mk("", 0x1001)).is_err());
        // Opt-in ua_alloc = "local-index" accepts peer_id up to 0xCFFF and passes L14!
        let cfg = AgentConfig::from_toml_str(&mk("ua_alloc = \"local-index\"", 0xCFFF)).unwrap();
        assert_eq!(cfg.usid_max_containers, 2);
        let rep = crate::scale::assess(&cfg);
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.id == "L14" && f.severity == crate::scale::ScaleSeverity::Fail),
            "L14 should allow 0xCFFF under ua_alloc=local-index: {:?}",
            rep.findings
        );
    }
}
