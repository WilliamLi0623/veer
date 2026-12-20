use crate::types::NodeId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
    #[serde(default)]
    pub so_timestamping: bool,
    #[serde(default)]
    pub allow_nonzero_nf_hooks: bool,
    #[serde(default)]
    pub allow_wildcard_metrics_bind: bool,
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
        let cfg: Self = toml::from_str(&raw)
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
        if !valid_ident_name(&self.netns, 32) || self.netns == "prod-net" {
            return Err(format!("refusing unsafe netns '{}'", self.netns));
        }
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
        if self.adjacencies.len() > 256 {
            return Err(format!(
                "too many adjacencies ({} > 256 max for fragmented LSA)",
                self.adjacencies.len()
            ));
        }
        let mut peers = BTreeSet::new();
        let mut iface_pubkeys: BTreeSet<(String, [u8; 32])> = BTreeSet::new();
        for adj in &self.adjacencies {
            if !valid_ident_name(&adj.iface, 15) {
                return Err(format!("invalid iface name '{}'", adj.iface));
            }
            if adj.peer_id == self.node_id {
                return Err(format!("self-adjacency not allowed for node {}", self.node_id));
            }
            if !peers.insert(adj.peer_id) {
                return Err(format!("duplicate adjacency for peer {}", adj.peer_id));
            }
            if let Some(ref pk_str) = adj.wg_public_key {
                let pk = parse_wg_key_32(pk_str)?;
                if !iface_pubkeys.insert((adj.iface.clone(), pk)) {
                    return Err(format!(
                        "duplicate wg_public_key on iface '{}' (peer {})",
                        adj.iface, adj.peer_id
                    ));
                }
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
        }
        Ok(())
    }
}

pub fn parse_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let s = hex.trim();
    if s.len() != 64 {
        return Err(format!("psk_hex must be exactly 64 hex chars, got {}", s.len()));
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
        let cfg: ProbeConfig = toml::from_str(raw).unwrap();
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
        assert!(toml::from_str::<ProbeConfig>(&format!("{base}netns = \"prod-net\"\n"))
            .unwrap()
            .validate()
            .is_err());
        assert!(toml::from_str::<ProbeConfig>(&format!("{base}netns = \"../etc\"\n"))
            .unwrap()
            .validate()
            .is_err());
        assert!(toml::from_str::<ProbeConfig>(&format!("{base}unknown_key = 123\n")).is_err());
        assert!(toml::from_str::<ProbeConfig>(&format!("{base}lsa_ttl_s = 0\n"))
            .unwrap()
            .validate()
            .is_err());
        assert!(toml::from_str::<ProbeConfig>(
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
}
