use crate::types::NodeId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// Hex-encoded 32-byte pre-shared key for keyed BLAKE3 packet authentication.
    pub psk_hex: String,
    #[serde(default = "default_probe_interval_ms")]
    pub probe_interval_ms: u64,
    #[serde(default = "default_train_interval_s")]
    pub train_interval_s: u64,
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
    pub adjacencies: Vec<AdjConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
fn default_train_interval_s() -> u64 {
    60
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
        if self.node_name.trim().is_empty() {
            return Err("node_name must not be empty".to_string());
        }
        if self.netns.trim().is_empty() || self.netns == "prod-net" {
            return Err(format!("refusing unsafe netns '{}'", self.netns));
        }
        if self.probe_interval_ms < 10 || self.probe_interval_ms > 5_000 {
            return Err(format!(
                "probe_interval_ms {} out of range 10..=5000",
                self.probe_interval_ms
            ));
        }
        if !(0.0 < self.ewma_alpha && self.ewma_alpha <= 1.0) {
            return Err(format!("ewma_alpha {} must be in (0, 1]", self.ewma_alpha));
        }
        let _ = self.psk_bytes()?;
        let mut peers = BTreeSet::new();
        for adj in &self.adjacencies {
            if adj.peer_id == self.node_id {
                return Err(format!("self-adjacency not allowed for node {}", self.node_id));
            }
            if !peers.insert(adj.peer_id) {
                return Err(format!("duplicate adjacency for peer {}", adj.peer_id));
            }
            if adj.configured_mtu < 1280 || adj.configured_mtu > 9200 {
                return Err(format!(
                    "configured_mtu {} out of range 1280..=9200 for peer {}",
                    adj.configured_mtu, adj.peer_id
                ));
            }
            if adj.capacity_mbps <= 0.0 {
                return Err(format!("capacity_mbps must be positive for peer {}", adj.peer_id));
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
        let hi = hex_nibble(bytes[2 * i]).ok_or_else(|| "invalid hex char in psk_hex".to_string())?;
        let lo =
            hex_nibble(bytes[2 * i + 1]).ok_or_else(|| "invalid hex char in psk_hex".to_string())?;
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
        assert_eq!(cfg.psk_bytes().unwrap()[0], 0x01);
    }

    #[test]
    fn reject_prod-net_and_bad_node_id() {
        let raw = r#"
node_id = 1
node_name = "wat"
netns = "prod-net"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#;
        let cfg: ProbeConfig = toml::from_str(raw).unwrap();
        assert!(cfg.validate().is_err());

        let bad_id = raw.replace("prod-net", "srv6-lab").replace("node_id = 1", "node_id = 53264");
        assert!(toml::from_str::<ProbeConfig>(&bad_id).is_err());
    }
}
