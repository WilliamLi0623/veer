use crate::config::ProbeConfig;
use crate::types::{Color, NodeId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

/// Pluggable Linux kernel data-plane backend selector (ADR-001 Decision 1).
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObjectiveKind {
    /// Color 10: directed Bellman-Ford shortest path on asymmetric one-way latency.
    MinLatency,
    /// Color 20: widest path avoiding low-capacity edges (tie-break by min latency).
    WidestPath,
    /// Color 30: node-disjoint (fallback edge-disjoint) primary/backup pair (Suurballe).
    DisjointPair,
}

/// A single headend SR Policy intent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub name: String,
    pub endpoint: NodeId,
    pub color: Color,
    pub objective: ObjectiveKind,
    /// Destination IPv4 prefix in CIDR form (e.g., "10.99.4.0/24" or "10.99.4.20/32").
    pub dst_prefix: String,
    /// Routing table ID (> 255 supported via RTA_TABLE).
    pub table_id: u32,
    /// Optional per-policy backend override.
    #[serde(default)]
    pub backend: Option<DataplaneKind>,
    /// Minimum capacity threshold (Mbps) for Color 20 pruning (soft fallback if unreachable).
    #[serde(default)]
    pub min_capacity_mbps: Option<f64>,
    /// Maximum allowed one-way loss ratio (e.g., 0.02 = 2%) for Color 10 pruning.
    #[serde(default = "default_max_loss")]
    pub max_loss_ratio: f64,
    /// Optional Color 30 fast-probe destination IP inside endpoint VRF.
    #[serde(default)]
    pub fast_probe_dst: Option<Ipv4Addr>,
    /// Optional Color 30 primary/backup probe fwmarks & tables.
    #[serde(default)]
    pub primary_probe_table: Option<u32>,
    #[serde(default)]
    pub backup_probe_table: Option<u32>,
    /// Enable residual bandwidth in Color 20 (default false to prevent self-oscillation).
    #[serde(default)]
    pub use_residual_bw: bool,
}

fn default_max_loss() -> f64 {
    0.02
}

/// Abstract directed hop sequence emitted by CSPF (100% backend-agnostic).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbstractPath {
    pub hops: Vec<NodeId>, // includes [headend, ..., endpoint]
    pub cost_ms: f64,
    pub path_rtt_ms: f64,
    pub min_capacity_mbps: f64,
    pub min_residual_mbps: f64,
    pub min_verified_mtu: u16,
    pub all_mtu_verified: bool,
}

/// Complete `te-agent` configuration file schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub probe: ProbeConfig,
    #[serde(default)]
    pub default_backend: DataplaneKind,
    /// Unassigned rt_protos ID (199 avoids 186=bgp on Debian/Proxmox).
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
    /// Optional explicit MPLS adjacency labels keyed by "src->dst" (for `sr-mpls` backend).
    #[serde(default)]
    pub mpls_adj_labels: BTreeMap<String, u32>,
    /// Optional explicit MPLS node service labels keyed by node_id string.
    #[serde(default)]
    pub mpls_node_labels: BTreeMap<String, u32>,
    #[serde(default)]
    pub policies: Vec<PolicyRule>,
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

impl AgentConfig {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read agent config {}: {e}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .map_err(|e| format!("failed to parse agent TOML {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.probe.validate()?;
        if self.route_proto < 16 || self.route_proto == 186 {
            return Err(format!(
                "invalid route_proto {} (must be >=16 and avoid 186=bgp)",
                self.route_proto
            ));
        }
        if self.service_func < 0xD000 {
            return Err(format!(
                "service_func 0x{:04x} must be in reserved function range 0xD000..=0xFFFF",
                self.service_func
            ));
        }
        for p in &self.policies {
            if p.endpoint == self.probe.node_id {
                return Err(format!("policy '{}' endpoint cannot equal headend", p.name));
            }
            if p.table_id <= 255 {
                return Err(format!(
                    "policy '{}' table_id {} must be > 255",
                    p.name, p.table_id
                ));
            }
            let _ = parse_ipv4_cidr(&p.dst_prefix)?;
        }
        Ok(())
    }
}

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
    Ok((ip, len))
}

#[derive(Debug, Clone, Serialize)]
pub struct TeEvent {
    pub ts_unix_s: u64,
    pub node: String,
    pub policy: String,
    pub color: u8,
    pub backend: String,
    pub reason: String,
    pub old_hops: Vec<u16>,
    pub new_hops: Vec<u16>,
    pub old_cost_ms: Option<f64>,
    pub new_cost_ms: f64,
}
