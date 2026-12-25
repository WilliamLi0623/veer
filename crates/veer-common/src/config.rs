use crate::types::{NodeId, TransportId, MAX_TRANSPORTS_PER_ADJ};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfig {
    pub node_id: NodeId,
    pub node_name: String,
    #[serde(default = "default_netns")]
    pub netns: String,
    #[serde(default = "default_probe_port")]
    pub probe_port: u16,
    #[serde(default = "default_probe_bind")]
    pub probe_bind: Ipv4Addr,
    pub metrics_bind: String,
    /// Hex-encoded 32-byte cluster root PSK (per-node keys derived via BLAKE3 derive_key).
    pub psk_hex: String,
    #[serde(default = "default_probe_interval_ms")]
    pub probe_interval_ms: u64,
    #[serde(default = "default_mtu_interval_s")]
    pub mtu_interval_s: u64,
    #[serde(default = "default_lsa_interval_s")]
    pub lsa_interval_s: u64,
    #[serde(default = "default_lsa_ttl_s")]
    pub lsa_ttl_s: u64,
    #[serde(default = "default_ewma_alpha")]
    pub ewma_alpha: f64,
    /// Optional DSCP codepoint (0..=63) applied to control-plane UDP probe, LSA, and S-BFD
    /// sockets (`IP_TOS = dscp << 2` plus Linux `SO_PRIORITY = 6` when non-zero; default 48 = CS6;
    /// 0 disables QoS marking).
    #[serde(default = "default_probe_dscp")]
    pub probe_dscp: u8,
    #[serde(default)]
    pub so_timestamping: bool,
    #[serde(default)]
    pub allow_nonzero_nf_hooks: bool,
    #[serde(default)]
    pub allow_wildcard_metrics_bind: bool,
    /// Optional expected cluster size upper bound (2..=256) used to derive flood DB caps.
    /// Values up to 1024 still load but add no `LsaDb` capacity.
    /// Unset defaults to 256 origins (with v0.5 default caps >= v0.4.1).
    #[serde(default)]
    pub max_nodes: Option<u16>,
    /// Monotonic silence window (seconds) after which dead `highest_seen` replay entries
    /// are evicted (0 = never evict legacy mode; default 3600; otherwise max(90, 3*lsa_ttl_s)..=86400).
    #[serde(default = "default_flood_evict_after_s")]
    pub flood_evict_after_s: u64,
    /// Optional H17 adaptive cadence step cap (`0..=3`, default `0`) for quiet non-S-BFD
    /// active policy first hops. `0` pins them strictly to `k = 0` (`probe_interval_ms`);
    /// `1` allows quiet active first hops to step down to `2 * probe_interval_ms` while
    /// preserving `RTMGRP_LINK` fast failover and instant drop to `k = 0` on any trigger.
    /// Whatever this is set to, a link whose interfaces carry bulk data is always at `k = 0`.
    #[serde(default)]
    pub adaptive_active_max_k: u8,
    #[serde(default)]
    pub adjacencies: Vec<AdjConfig>,
}

impl fmt::Debug for ProbeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProbeConfig")
            .field("node_id", &self.node_id)
            .field("node_name", &self.node_name)
            .field("netns", &self.netns)
            .field("probe_port", &self.probe_port)
            .field("metrics_bind", &self.metrics_bind)
            .field("psk_hex", &"<redacted>")
            .field("adjacencies_len", &self.adjacencies.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NatRole {
    #[default]
    Disabled,
    StaticPublic,
    NatDynamic,
}

/// Multi-transport selection policy for a peer adjacency (v0.4.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TransportMode {
    /// Legacy v0.3 behavior: always use transport 1 (primary) for forwarding.
    #[default]
    PrimaryOnly,
    /// Switch off primary when it fails, at once, or loses packets heavily, behind damping.
    Failover,
    /// Independently select the best transport per direction using clock-free OWD deltas.
    PerDirection,
}

impl TransportMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryOnly => "primary-only",
            Self::Failover => "failover",
            Self::PerDirection => "per-direction",
        }
    }
}

/// Informational underlay address-family tag for `doctor` cross-checks and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum UnderlayFamily {
    #[default]
    Unknown,
    Ipv4,
    Ipv6,
}

impl UnderlayFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

/// Additional pre-provisioned transport (`id = 2..=4`) under a logical peer adjacency.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    pub id: TransportId,
    pub name: String,
    pub iface: String,
    pub local_addr: Ipv4Addr,
    pub remote_addr: Ipv4Addr,
    #[serde(default = "default_probe_port")]
    pub remote_port: u16,
    pub configured_mtu: u16,
    #[serde(default)]
    pub local_addr6: Option<Ipv6Addr>,
    #[serde(default)]
    pub remote_addr6: Option<Ipv6Addr>,
    #[serde(default)]
    pub underlay: UnderlayFamily,
    /// Optional non-negative administrative cost penalty (ms), e.g. for metered uplinks.
    #[serde(default)]
    pub bias_ms: f64,
    /// Optional per-transport capacity cap (Mbps); falls back to adjacency `capacity_mbps`.
    #[serde(default)]
    pub capacity_mbps: Option<f64>,
    #[serde(default)]
    pub wg_public_key: Option<String>,
    #[serde(default)]
    pub peer_nat_role: Option<NatRole>,
}

/// Normalized view of any transport (`id = 1` primary or `id = 2..=4` extra) on an adjacency.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedTransport {
    pub id: TransportId,
    pub name: String,
    pub iface: String,
    pub local_addr: Ipv4Addr,
    pub remote_addr: Ipv4Addr,
    pub remote_port: u16,
    pub configured_mtu: u16,
    pub local_addr6: Option<Ipv6Addr>,
    pub remote_addr6: Option<Ipv6Addr>,
    pub underlay: UnderlayFamily,
    pub bias_ms: f64,
    pub capacity_mbps: f64,
    pub wg_public_key: Option<String>,
    pub peer_nat_role: NatRole,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdjConfig {
    pub peer_id: NodeId,
    pub peer_name: String,
    pub iface: String,
    pub local_addr: Ipv4Addr,
    pub remote_addr: Ipv4Addr,
    #[serde(default = "default_probe_port")]
    pub remote_port: u16,
    pub configured_mtu: u16,
    pub capacity_mbps: f64,
    /// Optional Stage 6A Flex-Algo link affinity bitmask (default 0).
    #[serde(default)]
    pub affinity_bits: u32,
    /// Optional Stage 6A Flex-Algo SRLG IDs (default empty).
    #[serde(default)]
    pub srlg_ids: Vec<u32>,
    /// Optional IPv6 link address on the adjacency interface (used for Flex-Algo `End.X` / `via <gw>`).
    #[serde(default)]
    pub local_addr6: Option<Ipv6Addr>,
    /// Optional peer IPv6 link address on the adjacency interface (used for Flex-Algo `End.X` / `via <gw>`).
    #[serde(default)]
    pub remote_addr6: Option<Ipv6Addr>,
    /// Optional WireGuard public key (64-char hex or 44-char standard base64) for NAT traversal.
    #[serde(default)]
    pub wg_public_key: Option<String>,
    /// Peer NAT role; only `nat-dynamic` peers with `wg_public_key` may ever be updated via genl.
    #[serde(default)]
    pub peer_nat_role: NatRole,
    /// Multi-transport selection mode (default `primary-only`, byte-compatible with v0.3).
    #[serde(default)]
    pub transport_mode: TransportMode,
    /// Informational underlay family tag for transport 1 (primary).
    #[serde(default)]
    pub underlay: UnderlayFamily,
    /// Optional non-negative administrative cost penalty (ms) for transport 1 (primary).
    #[serde(default)]
    pub bias_ms: f64,
    /// Optional additional pre-provisioned transports (`id = 2..=4`) toward the same peer.
    #[serde(default)]
    pub transports: Vec<TransportConfig>,
}

impl AdjConfig {
    /// Returns all transports (`id = 1` primary plus any `id = 2..=4` extras), sorted by `id`.
    pub fn resolved_transports(&self) -> Vec<ResolvedTransport> {
        let mut out = Vec::with_capacity(1 + self.transports.len());
        out.push(ResolvedTransport {
            id: TransportId::PRIMARY,
            name: "primary".to_string(),
            iface: self.iface.clone(),
            local_addr: self.local_addr,
            remote_addr: self.remote_addr,
            remote_port: self.remote_port,
            configured_mtu: self.configured_mtu,
            local_addr6: self.local_addr6,
            remote_addr6: self.remote_addr6,
            underlay: self.underlay,
            bias_ms: self.bias_ms,
            capacity_mbps: self.capacity_mbps,
            wg_public_key: self.wg_public_key.clone(),
            peer_nat_role: self.peer_nat_role,
        });
        for t in &self.transports {
            out.push(ResolvedTransport {
                id: t.id,
                name: t.name.clone(),
                iface: t.iface.clone(),
                local_addr: t.local_addr,
                remote_addr: t.remote_addr,
                remote_port: t.remote_port,
                configured_mtu: t.configured_mtu,
                local_addr6: t.local_addr6,
                remote_addr6: t.remote_addr6,
                underlay: t.underlay,
                bias_ms: t.bias_ms,
                capacity_mbps: t.capacity_mbps.unwrap_or(self.capacity_mbps),
                wg_public_key: t.wg_public_key.clone(),
                peer_nat_role: t.peer_nat_role.unwrap_or(self.peer_nat_role),
            });
        }
        out.sort_by_key(|t| t.id);
        out
    }

    pub fn has_extra_transports(&self) -> bool {
        !self.transports.is_empty()
    }

    pub fn transport_by_id(&self, id: TransportId) -> Option<ResolvedTransport> {
        self.resolved_transports().into_iter().find(|t| t.id == id)
    }
}

fn default_netns() -> String {
    "srv6-lab".to_string()
}
fn default_probe_port() -> u16 {
    52010
}
fn default_probe_bind() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}
fn default_probe_interval_ms() -> u64 {
    100 // 10 pps
}
fn default_mtu_interval_s() -> u64 {
    60
}
fn default_lsa_interval_s() -> u64 {
    1
}
fn default_lsa_ttl_s() -> u64 {
    10
}
fn default_ewma_alpha() -> f64 {
    0.2
}
fn default_probe_dscp() -> u8 {
    48 // CS6 network control
}
fn default_flood_evict_after_s() -> u64 {
    3600
}

fn valid_ident_name(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl ProbeConfig {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        let cfg: Self = basic_toml::from_str(&raw)
            .map_err(|e| format!("failed to parse TOML {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn psk_bytes(&self) -> Result<[u8; 32], String> {
        parse_hex_32(&self.psk_hex)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !valid_ident_name(&self.node_name, 32) {
            return Err(format!("invalid node_name '{}'", self.node_name));
        }
        crate::netns::validate_netns_name(&self.netns, &[], false)?;
        if self.probe_interval_ms < 10 || self.probe_interval_ms > 5_000 {
            return Err(format!(
                "probe_interval_ms {} out of range 10..=5000",
                self.probe_interval_ms
            ));
        }
        if self.lsa_interval_s == 0 || self.lsa_interval_s > 60 {
            return Err(format!(
                "lsa_interval_s {} out of range 1..=60",
                self.lsa_interval_s
            ));
        }
        if self.lsa_ttl_s < self.lsa_interval_s.saturating_mul(3) || self.lsa_ttl_s > 300 {
            return Err(format!(
                "lsa_ttl_s {} must be >= 3*lsa_interval_s and <= 300",
                self.lsa_ttl_s
            ));
        }
        if !(self.ewma_alpha.is_finite() && 0.0 < self.ewma_alpha && self.ewma_alpha <= 1.0) {
            return Err(format!("ewma_alpha {} must be in (0, 1]", self.ewma_alpha));
        }
        if self.probe_dscp > 63 {
            return Err(format!(
                "probe_dscp {} out of range 0..=63",
                self.probe_dscp
            ));
        }
        if self.adaptive_active_max_k > 3 {
            return Err(format!(
                "adaptive_active_max_k {} out of range 0..=3",
                self.adaptive_active_max_k
            ));
        }
        if !self.allow_wildcard_metrics_bind {
            let is_wild = self
                .metrics_bind
                .parse::<std::net::SocketAddr>()
                .map(|sa| sa.ip().is_unspecified())
                .unwrap_or_else(|_| {
                    self.metrics_bind.starts_with("0.0.0.0:")
                        || self.metrics_bind.starts_with("[::]:")
                });
            if is_wild {
                return Err(
                    "refusing wildcard metrics_bind (bind to management IP or set allow_wildcard_metrics_bind=true)"
                        .to_string(),
                );
            }
        }
        let _ = self.psk_bytes()?;
        if let Some(mn) = self.max_nodes {
            if !(2..=1024).contains(&mn) {
                return Err(format!("max_nodes {mn} out of range 2..=1024"));
            }
            if self.adjacencies.len() + 1 > mn as usize {
                return Err(format!(
                    "max_nodes ({mn}) must be >= adjacencies.len() + 1 ({})",
                    self.adjacencies.len() + 1
                ));
            }
        }
        if self.flood_evict_after_s != 0 {
            let min_evict = 90u64.max(self.lsa_ttl_s.saturating_mul(3));
            if self.flood_evict_after_s < min_evict || self.flood_evict_after_s > 86_400 {
                return Err(format!(
                    "flood_evict_after_s {} must be 0 (disabled) or in {min_evict}..=86400",
                    self.flood_evict_after_s
                ));
            }
        }
        if self.adjacencies.len() > 256 {
            return Err(format!(
                "too many adjacencies ({} > 256 max for fragmented LSA)",
                self.adjacencies.len()
            ));
        }
        let mut peers = BTreeSet::new();
        let mut iface_pubkeys: BTreeSet<(String, [u8; 32])> = BTreeSet::new();
        let mut global_iface_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for adj in &self.adjacencies {
            *global_iface_counts.entry(adj.iface.as_str()).or_insert(0) += 1;
            for t in &adj.transports {
                *global_iface_counts.entry(t.iface.as_str()).or_insert(0) += 1;
            }
        }
        for adj in &self.adjacencies {
            if !valid_ident_name(&adj.iface, 15) {
                return Err(format!("invalid iface name '{}'", adj.iface));
            }
            if adj.peer_id == self.node_id {
                return Err(format!(
                    "self-adjacency not allowed for node {}",
                    self.node_id
                ));
            }
            if !peers.insert(adj.peer_id) {
                return Err(format!("duplicate adjacency for peer {}", adj.peer_id));
            }
            let mut peer_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
            if let Some(ref pk_str) = adj.wg_public_key {
                let pk = parse_wg_key_32(pk_str)?;
                if !iface_pubkeys.insert((adj.iface.clone(), pk)) {
                    return Err(format!(
                        "duplicate wg_public_key on iface '{}' (peer {})",
                        adj.iface, adj.peer_id
                    ));
                }
                peer_pubkeys.insert(pk);
            }
            // Enforce <= 9000 to match UDP MTU probe wire bound (Mythos Stage 1 M3)
            if adj.configured_mtu < 1280 || adj.configured_mtu > 9000 {
                return Err(format!(
                    "configured_mtu {} out of range 1280..=9000 for peer {}",
                    adj.configured_mtu, adj.peer_id
                ));
            }
            if !(adj.capacity_mbps.is_finite() && adj.capacity_mbps > 0.0) {
                return Err(format!(
                    "capacity_mbps must be finite positive for peer {}",
                    adj.peer_id
                ));
            }
            if !(adj.bias_ms.is_finite() && (0.0..=10_000.0).contains(&adj.bias_ms)) {
                return Err(format!(
                    "bias_ms {} must be finite in [0.0, 10000.0] for peer {}",
                    adj.bias_ms, adj.peer_id
                ));
            }
            if adj.transports.len() > MAX_TRANSPORTS_PER_ADJ - 1 {
                return Err(format!(
                    "peer {} defines {} extra transports (max {} total transports per adjacency)",
                    adj.peer_id,
                    adj.transports.len(),
                    MAX_TRANSPORTS_PER_ADJ
                ));
            }
            if adj.transport_mode != TransportMode::PrimaryOnly && adj.transports.is_empty() {
                return Err(format!(
                    "peer {} sets transport_mode='{}' without any [[probe.adjacencies.transports]] entries",
                    adj.peer_id,
                    adj.transport_mode.as_str()
                ));
            }
            if !adj.transports.is_empty() {
                if global_iface_counts
                    .get(adj.iface.as_str())
                    .copied()
                    .unwrap_or(0)
                    > 1
                {
                    return Err(format!(
                        "multi-transport peer {} primary iface '{}' must be globally unique across all adjacencies and transports",
                        adj.peer_id, adj.iface
                    ));
                }
                if adj.local_addr == adj.remote_addr {
                    return Err(format!(
                        "multi-transport peer {} primary local_addr equals remote_addr ({})",
                        adj.peer_id, adj.local_addr
                    ));
                }
                let mut seen_ids = BTreeSet::from([TransportId::PRIMARY]);
                let mut seen_names = BTreeSet::from(["primary".to_string()]);
                let mut seen_locals = BTreeSet::from([adj.local_addr]);
                let mut seen_remotes = BTreeSet::from([adj.remote_addr]);
                for t in &adj.transports {
                    if t.id.is_primary() {
                        return Err(format!(
                            "peer {} extra transport '{}' cannot use reserved id 1 (primary)",
                            adj.peer_id, t.name
                        ));
                    }
                    if !seen_ids.insert(t.id) {
                        return Err(format!(
                            "peer {} duplicate transport id {}",
                            adj.peer_id, t.id
                        ));
                    }
                    if !valid_ident_name(&t.name, 32) {
                        return Err(format!(
                            "peer {} invalid transport name '{}'",
                            adj.peer_id, t.name
                        ));
                    }
                    if !seen_names.insert(t.name.to_ascii_lowercase()) {
                        return Err(format!(
                            "peer {} duplicate transport name '{}'",
                            adj.peer_id, t.name
                        ));
                    }
                    if !valid_ident_name(&t.iface, 15) {
                        return Err(format!(
                            "peer {} transport '{}' invalid iface '{}'",
                            adj.peer_id, t.name, t.iface
                        ));
                    }
                    if global_iface_counts
                        .get(t.iface.as_str())
                        .copied()
                        .unwrap_or(0)
                        > 1
                    {
                        return Err(format!(
                            "peer {} transport '{}' iface '{}' must be globally unique across all adjacencies and transports",
                            adj.peer_id, t.name, t.iface
                        ));
                    }
                    if t.local_addr == t.remote_addr {
                        return Err(format!(
                            "peer {} transport '{}' local_addr equals remote_addr ({})",
                            adj.peer_id, t.name, t.local_addr
                        ));
                    }
                    if !seen_locals.insert(t.local_addr) {
                        return Err(format!(
                            "peer {} transport '{}' reuses local_addr {}",
                            adj.peer_id, t.name, t.local_addr
                        ));
                    }
                    if !seen_remotes.insert(t.remote_addr) {
                        return Err(format!(
                            "peer {} transport '{}' reuses remote_addr {}",
                            adj.peer_id, t.name, t.remote_addr
                        ));
                    }
                    if t.configured_mtu < 1280 || t.configured_mtu > 9000 {
                        return Err(format!(
                            "peer {} transport '{}' configured_mtu {} out of range 1280..=9000",
                            adj.peer_id, t.name, t.configured_mtu
                        ));
                    }
                    if !(t.bias_ms.is_finite() && (0.0..=10_000.0).contains(&t.bias_ms)) {
                        return Err(format!(
                            "peer {} transport '{}' bias_ms {} must be finite in [0.0, 10000.0]",
                            adj.peer_id, t.name, t.bias_ms
                        ));
                    }
                    if let Some(cap) = t.capacity_mbps {
                        if !(cap.is_finite() && cap > 0.0) {
                            return Err(format!(
                                "peer {} transport '{}' capacity_mbps must be finite positive",
                                adj.peer_id, t.name
                            ));
                        }
                    }
                    if let Some(ref pk_str) = t.wg_public_key {
                        let pk = parse_wg_key_32(pk_str)?;
                        if !iface_pubkeys.insert((t.iface.clone(), pk)) {
                            return Err(format!(
                                "duplicate wg_public_key on iface '{}' (peer {}, transport '{}')",
                                t.iface, adj.peer_id, t.name
                            ));
                        }
                        if !peer_pubkeys.insert(pk) {
                            return Err(format!(
                                "peer {} transport '{}' reuses wg_public_key already assigned to another transport on the same peer",
                                adj.peer_id, t.name
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

pub fn parse_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let s = hex.trim();
    if s.len() != 64 {
        return Err(format!(
            "psk_hex must be exactly 64 hex chars, got {}",
            s.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi =
            hex_nibble(bytes[2 * i]).ok_or_else(|| "invalid hex char in psk_hex".to_string())?;
        let lo = hex_nibble(bytes[2 * i + 1])
            .ok_or_else(|| "invalid hex char in psk_hex".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Parses a 32-byte WireGuard key in either 64-char hex or standard 44-char base64 (`...=`).
pub fn parse_wg_key_32(raw: &str) -> Result<[u8; 32], String> {
    let s = raw.trim();
    if s.len() == 64 {
        return parse_hex_32(s);
    }
    if s.len() != 44 || !s.ends_with('=') {
        return Err(format!(
            "wg_public_key must be 64 hex chars or 44 base64 chars, got len {}",
            s.len()
        ));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    let mut o = 0usize;
    for chunk in bytes[..40].as_chunks::<4>().0 {
        let a = b64_val(chunk[0]).ok_or_else(|| "invalid base64 in wg_public_key".to_string())?;
        let b = b64_val(chunk[1]).ok_or_else(|| "invalid base64 in wg_public_key".to_string())?;
        let c = b64_val(chunk[2]).ok_or_else(|| "invalid base64 in wg_public_key".to_string())?;
        let d = b64_val(chunk[3]).ok_or_else(|| "invalid base64 in wg_public_key".to_string())?;
        out[o] = (a << 2) | (b >> 4);
        out[o + 1] = ((b & 0x0f) << 4) | (c >> 2);
        out[o + 2] = ((c & 0x03) << 6) | d;
        o += 3;
    }
    let a = b64_val(bytes[40]).ok_or_else(|| "invalid base64 in wg_public_key".to_string())?;
    let b = b64_val(bytes[41]).ok_or_else(|| "invalid base64 in wg_public_key".to_string())?;
    let c = b64_val(bytes[42]).ok_or_else(|| "invalid base64 in wg_public_key".to_string())?;
    if (c & 0x03) != 0 {
        return Err("non-zero trailing padding bits in wg_public_key".to_string());
    }
    out[30] = (a << 2) | (b >> 4);
    out[31] = ((b & 0x0f) << 4) | (c >> 2);
    Ok(out)
}

/// Computes a compact 16-byte BLAKE3 digest of a WireGuard public key for control-plane binding.
pub fn wg_pubkey_hash16(pubkey: &[u8; 32]) -> [u8; 16] {
    let mut h = blake3::Hasher::new_derive_key("veer/v2/wg-pubkey-hash");
    h.update(pubkey);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.finalize().as_bytes()[..16]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_config() {
        let raw = r#"
node_id = 1
node_name = "wat"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[adjacencies]]
peer_id = 2
peer_name = "sjc"
iface = "wg-sjc"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 300.0
"#;
        let cfg: ProbeConfig = basic_toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert!(!format!("{cfg:?}").contains("01020304"));
    }

    #[test]
    fn reject_unsafe_fields() {
        let base = r#"
node_id = 1
node_name = "wat"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#;
        assert!(
            basic_toml::from_str::<ProbeConfig>(&format!("{base}netns = \"prod-net\"\n"))
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(
            basic_toml::from_str::<ProbeConfig>(&format!("{base}netns = \"../etc\"\n"))
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(
            basic_toml::from_str::<ProbeConfig>(&format!("{base}unknown_key = 123\n")).is_err()
        );
        assert!(
            basic_toml::from_str::<ProbeConfig>(&format!("{base}lsa_ttl_s = 0\n"))
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(basic_toml::from_str::<ProbeConfig>(
            &base.replace("127.0.0.1:9186", "0.0.0.0:9186")
        )
        .unwrap()
        .validate()
        .is_err());
    }

    #[test]
    fn parse_wg_key_hex_and_base64() {
        let hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let k_hex = parse_wg_key_32(hex).unwrap();
        let k_b64 = parse_wg_key_32(b64).unwrap();
        assert_eq!(k_hex, k_b64);
        assert_eq!(wg_pubkey_hash16(&k_hex), wg_pubkey_hash16(&k_b64));
        assert!(parse_wg_key_32("not-a-valid-key").is_err());
        assert!(parse_wg_key_32("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=").is_err());
    }

    #[test]
    fn multi_transport_config_validation_and_resolution() {
        let valid = r#"
node_id = 1
node_name = "wat"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[adjacencies]]
peer_id = 2
peer_name = "sjc"
iface = "wg-sjc-4"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
remote_addr6 = "fd7e:7e01:12::2"
configured_mtu = 1420
capacity_mbps = 300.0
underlay = "ipv4"
transport_mode = "per-direction"

[[adjacencies.transports]]
id = 2
name = "v6"
iface = "wg-sjc-6"
local_addr = "10.98.212.1"
remote_addr = "10.98.212.2"
remote_addr6 = "fd7e:7e01:212::2"
configured_mtu = 1400
underlay = "ipv6"
bias_ms = 0.5
capacity_mbps = 200.0
"#;
        let cfg: ProbeConfig = basic_toml::from_str(valid).unwrap();
        cfg.validate().unwrap();
        let resolved = cfg.adjacencies[0].resolved_transports();
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].id, TransportId::PRIMARY);
        assert_eq!(resolved[0].iface, "wg-sjc-4");
        assert_eq!(resolved[0].underlay, UnderlayFamily::Ipv4);
        assert_eq!(resolved[1].id, TransportId::new(2).unwrap());
        assert_eq!(resolved[1].iface, "wg-sjc-6");
        assert_eq!(resolved[1].underlay, UnderlayFamily::Ipv6);
        assert_eq!(resolved[1].capacity_mbps, 200.0);

        // Reject per-direction without extra transports
        let missing_tx = r#"
node_id = 1
node_name = "wat"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[adjacencies]]
peer_id = 2
peer_name = "sjc"
iface = "wg-sjc-4"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
configured_mtu = 1420
capacity_mbps = 300.0
transport_mode = "per-direction"
"#;
        assert!(basic_toml::from_str::<ProbeConfig>(missing_tx)
            .unwrap()
            .validate()
            .is_err());

        // Reject id = 1 in extra transports
        let bad_id = valid.replace("id = 2", "id = 1");
        assert!(basic_toml::from_str::<ProbeConfig>(&bad_id)
            .unwrap()
            .validate()
            .is_err());

        // Reject id = 5 (out of range at parse time)
        let bad_id5 = valid.replace("id = 2", "id = 5");
        assert!(basic_toml::from_str::<ProbeConfig>(&bad_id5).is_err());

        // Reject duplicate iface across transports
        let dup_iface = valid.replace("wg-sjc-6", "wg-sjc-4");
        assert!(basic_toml::from_str::<ProbeConfig>(&dup_iface)
            .unwrap()
            .validate()
            .is_err());

        // Reject duplicate inner remote_addr across transports
        let dup_ip = valid.replace("10.98.212.2", "10.98.12.2");
        assert!(basic_toml::from_str::<ProbeConfig>(&dup_ip)
            .unwrap()
            .validate()
            .is_err());

        // Reject negative bias_ms
        let neg_bias = valid.replace("bias_ms = 0.5", "bias_ms = -1.0");
        assert!(basic_toml::from_str::<ProbeConfig>(&neg_bias)
            .unwrap()
            .validate()
            .is_err());

        // Reject duplicate wg_public_key across transports of the same peer
        let dup_pk = format!(
            "{valid}wg_public_key = \"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\"\n"
        )
        .replace(
            "underlay = \"ipv4\"",
            "underlay = \"ipv4\"\nwg_public_key = \"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\"",
        );
        assert!(basic_toml::from_str::<ProbeConfig>(&dup_pk)
            .unwrap()
            .validate()
            .is_err());
    }

    #[test]
    fn probe_dscp_validation_and_default_cs6() {
        let base = r#"
node_id = 1
node_name = "wat"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#;
        let def: ProbeConfig = basic_toml::from_str(base).unwrap();
        assert_eq!(def.probe_dscp, 48);
        def.validate().unwrap();

        let off: ProbeConfig = basic_toml::from_str(&format!("{base}probe_dscp = 0\n")).unwrap();
        assert_eq!(off.probe_dscp, 0);
        off.validate().unwrap();

        let max_ok: ProbeConfig =
            basic_toml::from_str(&format!("{base}probe_dscp = 63\n")).unwrap();
        max_ok.validate().unwrap();

        let bad: ProbeConfig = basic_toml::from_str(&format!("{base}probe_dscp = 64\n")).unwrap();
        assert!(bad.validate().is_err());
    }
}
