// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::types::NodeId;
use serde::{Deserialize, Serialize};

/// Additive per-link metric used by Flex-Algo (RFC 9350 semantics).
/// Only quantized, gauge-invariant additive metrics are legal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum FlexMetricKind {
    /// Quantized baseline one-way delay (ms), flooded by originator to guarantee LSDB determinism.
    #[default]
    QuantizedBaselineDelay,
    /// Additive negative log survival probability `-ln(1 - p)` (clamped for `p < 1`).
    LogLoss,
}

/// Opt-in Flex-Algo `uA` adjacency SID allocation strategy (Wave 5 PR 11).
/// Excluded from `FlexAlgoDef::digest()` when `None` so `v0.6.0` digests stay bit-identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UaAlloc {
    /// Sticky first-fit local-index allocation (`0xE000..=0xEFFF`) advertised in
    /// `StructureAdjEntry.ua_sid`; relaxes Flex-Algo participant `NodeId` up to `0xCFFF`
    /// and requires `CAP16_FAD_SEMANTICS_2` from all participants.
    LocalIndex,
}

/// Static Flexible Algorithm Definition (FAD) configuration (RFC 9350 semantics).
/// Flooded over the wire as a compact 16-byte BLAKE3 digest in `MsgType::FlexAlgo (5)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlexAlgoDef {
    /// Flex-Algo ID in standard range `128..=255`.
    pub algo: u8,
    /// Election priority (higher wins, tie-break by highest originator NodeId).
    #[serde(default = "default_flex_priority")]
    pub priority: u8,
    #[serde(default)]
    pub metric: FlexMetricKind,
    /// Optional include-any link affinity bitmask (0 = disabled).
    #[serde(default)]
    pub include_any_affinity: u32,
    /// Optional exclude-any link affinity bitmask (0 = disabled).
    #[serde(default)]
    pub exclude_any_affinity: u32,
    /// Optional excluded SRLG IDs.
    #[serde(default)]
    pub exclude_srlg: Vec<u32>,
    /// Optional hard minimum verified underlay link MTU (`1280..=9000`, `F3`).
    /// Enters `digest()` ONLY when `Some`; `None` preserves bit-identical v0.5.0 FAD digests.
    #[serde(default)]
    pub min_link_mtu: Option<u16>,
    /// Optional local-index `uA` adjacency SID allocator (`"local-index"`, Wave 5 PR 11).
    /// Enters `digest()` ONLY when `Some`; `None` preserves bit-identical v0.6.0 FAD digests
    /// and `v0.6.0` nodes fail closed on digest mismatch when `Some`.
    #[serde(default)]
    pub ua_alloc: Option<UaAlloc>,
    /// Minimum strictly positive directed cycle weight (ms or log-loss units) required for loop freedom.
    #[serde(default = "default_cycle_epsilon_ms")]
    pub cycle_epsilon_ms: f64,
    /// Maximum uSID slots available for TI-LFA repair segment lists (exceeding flags unprotected, never truncates).
    #[serde(default = "default_usid_slot_budget")]
    pub usid_slot_budget: usize,
    /// PLR hold timer (seconds, RFC 8333 style) before transitioning from repair to post-convergence route.
    #[serde(default = "default_plr_hold_s")]
    pub plr_hold_s: u64,
    /// Dedicated ULA prefix block for this algo (must not overlap `AgentConfig::usid_prefix`).
    #[serde(default = "default_flex_ula_prefix")]
    pub ula_prefix: String,
    /// Dedicated Linux `rt_protos` ID (default 201; must not conflict with `AgentConfig::route_proto`).
    #[serde(default = "default_flex_route_proto")]
    pub route_proto: u8,
    /// Dedicated routing table ID (default 1601; must be > 255).
    #[serde(default = "default_flex_table_id")]
    pub table_id: u32,
    /// Optional local VRF table ID for `End.DT6`/`End.DT4` VRF termination (excluded from `digest()`).
    #[serde(default)]
    pub flex_vrf_table: Option<u32>,
}

fn default_flex_priority() -> u8 {
    128
}
fn default_cycle_epsilon_ms() -> f64 {
    0.1
}
fn default_usid_slot_budget() -> usize {
    5
}
fn default_plr_hold_s() -> u64 {
    3
}
fn default_flex_ula_prefix() -> String {
    "fd7e:7e80".to_string()
}
fn default_flex_route_proto() -> u8 {
    201
}
fn default_flex_table_id() -> u32 {
    1601
}

impl FlexAlgoDef {
    /// Canonical 128-bit BLAKE3 digest of the FAD semantics (independent of SRLG list input ordering).
    pub fn digest(&self) -> [u8; 16] {
        let mut srlgs = self.exclude_srlg.clone();
        srlgs.sort_unstable();
        srlgs.dedup();
        let mut h = blake3::Hasher::new_derive_key("veer/stage6a/flex-algo-fad/v1");
        // Hash algo ID only (priority is election metadata, never part of FAD semantics — Opus P1-3).
        h.update(&[self.algo]);
        h.update(&[match self.metric {
            FlexMetricKind::QuantizedBaselineDelay => 0,
            FlexMetricKind::LogLoss => 1,
        }]);
        h.update(&self.include_any_affinity.to_be_bytes());
        h.update(&self.exclude_any_affinity.to_be_bytes());
        h.update(&(srlgs.len() as u32).to_be_bytes());
        for s in srlgs {
            h.update(&s.to_be_bytes());
        }
        h.update(&self.cycle_epsilon_ms.to_bits().to_be_bytes());
        // F3: Include min_link_mtu in FAD digest ONLY when Some so v0.5.0 None digests stay bit-identical.
        if let Some(min_mtu) = self.min_link_mtu {
            h.update(b"min_link_mtu");
            h.update(&min_mtu.to_be_bytes());
        }
        // Wave 5 PR 11: Include ua_alloc ONLY when Some so v0.6.0 None digests stay bit-identical
        // and v0.6.0 nodes see a digest mismatch (fail closed) on local-index algos.
        if let Some(alloc) = self.ua_alloc {
            h.update(b"ua_alloc");
            h.update(&[match alloc {
                UaAlloc::LocalIndex => 1,
            }]);
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&h.finalize().as_bytes()[..16]);
        out
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(128..=255).contains(&self.algo) {
            return Err(format!("flex_algo algo {} must be in 128..=255", self.algo));
        }
        if !(self.cycle_epsilon_ms.is_finite() && self.cycle_epsilon_ms > 0.0) {
            return Err(format!(
                "flex_algo {} cycle_epsilon_ms ({}) must be finite and > 0",
                self.algo, self.cycle_epsilon_ms
            ));
        }
        if self.usid_slot_budget == 0 || self.usid_slot_budget > 5 {
            return Err(format!(
                "flex_algo {} usid_slot_budget {} must be in 1..=5",
                self.algo, self.usid_slot_budget
            ));
        }
        if self.table_id <= 255 {
            return Err(format!(
                "flex_algo {} table_id {} must be > 255",
                self.algo, self.table_id
            ));
        }
        if let Some(vt) = self.flex_vrf_table {
            if vt <= 255 {
                return Err(format!(
                    "flex_algo {} flex_vrf_table {} must be > 255",
                    self.algo, vt
                ));
            }
        }
        if let Some(min_mtu) = self.min_link_mtu {
            if !(1280..=9000).contains(&min_mtu) {
                return Err(format!(
                    "flex_algo {} min_link_mtu {} out of range 1280..=9000",
                    self.algo, min_mtu
                ));
            }
        }
        if self.route_proto <= 15
            || self.route_proto == 42
            || (186..=192).contains(&self.route_proto)
        {
            return Err(format!(
                "flex_algo {} route_proto {} conflicts with reserved rt_protos",
                self.algo, self.route_proto
            ));
        }
        Ok(())
    }
}

/// Directed edge metadata for Flex-Algo link pruning and additive metric computation.
/// Exactly one owner node (`owner`) defines the authoritative affinity/SRLG attributes for the edge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeFlexMeta {
    pub owner: NodeId,
    pub affinity_bits: u32,
    pub srlg_ids: Vec<u32>,
    /// Quantized baseline one-way delay (ms), may be negative prior to Johnson reweighting.
    pub quantized_delay_ms: f64,
    /// Loss ratio in `[0.0, 1.0)`.
    pub loss_ratio: f64,
    /// Independent symmetric RTT (ms), used for deterministic LSDB-derived cycle-sum fallback.
    pub rtt_ms: f64,
    /// Flooded verified underlay MTU (1280 when unverified; used by `FlexAlgoDef::min_link_mtu`, `F3`).
    #[serde(default = "default_flex_edge_mtu")]
    pub effective_mtu: u16,
}

fn default_flex_edge_mtu() -> u16 {
    1280
}

impl EdgeFlexMeta {
    pub fn additive_metric(&self, kind: FlexMetricKind, cycle_epsilon_ms: f64) -> f64 {
        match kind {
            FlexMetricKind::QuantizedBaselineDelay => self.quantized_delay_ms,
            FlexMetricKind::LogLoss => {
                let p = self.loss_ratio.clamp(0.0, 0.999_999);
                // Floor so healthy 0%-loss links still form strictly positive cycles >= cycle_epsilon (Opus P1-1).
                (-(1.0 - p).ln()).max(cycle_epsilon_ms * 0.5)
            }
        }
    }

    pub fn passes_constraints(&self, fad: &FlexAlgoDef) -> bool {
        if fad.include_any_affinity != 0 && (self.affinity_bits & fad.include_any_affinity) == 0 {
            return false;
        }
        if fad.exclude_any_affinity != 0 && (self.affinity_bits & fad.exclude_any_affinity) != 0 {
            return false;
        }
        if !fad.exclude_srlg.is_empty()
            && self.srlg_ids.iter().any(|s| fad.exclude_srlg.contains(s))
        {
            return false;
        }
        if let Some(min_mtu) = fad.min_link_mtu {
            if self.effective_mtu < min_mtu {
                return false;
            }
        }
        true
    }
}

/// Compact advertisement carried in `MsgType::FlexAlgo (5)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlexAlgoAdvert {
    pub origin: NodeId,
    pub algo: u8,
    pub participating: bool,
    pub priority: u8,
    pub fad_digest: [u8; 16],
}

/// Shadow-mode edge degradation risk score in `[0.0, 1.0]` (Stage 6A logging only;
/// NEVER feeds into routing weights or SPF until empirically calibrated).
pub fn compute_shadow_risk_score(
    loss_short: f64,
    loss_long: f64,
    jitter_ms: f64,
    rtt_ms: f64,
) -> f64 {
    let loss_term = (loss_short.max(loss_long).max(0.0) * 10.0).clamp(0.0, 1.0);
    let jitter_ratio = if rtt_ms > 1.0 {
        (jitter_ms.max(0.0) / rtt_ms).clamp(0.0, 1.0)
    } else {
        (jitter_ms.max(0.0) / 20.0).clamp(0.0, 1.0)
    };
    (0.7 * loss_term + 0.3 * jitter_ratio).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fad_digest_ignores_priority_and_srlg_order() {
        let f1 = FlexAlgoDef {
            algo: 128,
            priority: 200,
            metric: FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0x1,
            exclude_any_affinity: 0x2,
            exclude_srlg: vec![20, 10, 20],
            min_link_mtu: None,
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        };
        let f2 = FlexAlgoDef {
            priority: 100,
            exclude_srlg: vec![10, 20],
            ..f1.clone()
        };
        assert_eq!(f1.digest(), f2.digest());
        assert!(compute_shadow_risk_score(0.0, 0.0, 0.0, 20.0) < 1e-6);
        assert!(compute_shadow_risk_score(0.5, 0.5, 50.0, 20.0) > 0.9);
    }

    #[test]
    fn fad_digest_v1_unchanged_and_min_link_mtu_changes_digest() {
        let base = FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: None,
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        };
        // Exact v0.5.0 canonical BLAKE3 digest for default algo 128 without min_link_mtu.
        let mut h = blake3::Hasher::new_derive_key("veer/stage6a/flex-algo-fad/v1");
        h.update(&[128u8, 0u8]);
        h.update(&0u32.to_be_bytes());
        h.update(&0u32.to_be_bytes());
        h.update(&0u32.to_be_bytes());
        h.update(&0.1f64.to_bits().to_be_bytes());
        let expected_v05: [u8; 16] = h.finalize().as_bytes()[..16].try_into().unwrap();
        assert_eq!(
            base.digest(),
            expected_v05,
            "None min_link_mtu MUST stay bit-identical to v0.5.0"
        );

        let with_mtu = FlexAlgoDef {
            min_link_mtu: Some(1500),
            ..base.clone()
        };
        assert_ne!(base.digest(), with_mtu.digest());
        assert!(with_mtu.validate().is_ok());

        let bad_mtu = FlexAlgoDef {
            min_link_mtu: Some(1200),
            ..base.clone()
        };
        assert!(bad_mtu.validate().is_err());

        let edge_1420 = EdgeFlexMeta {
            owner: NodeId::new(1).unwrap(),
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            quantized_delay_ms: 10.0,
            loss_ratio: 0.0,
            rtt_ms: 20.0,
            effective_mtu: 1420,
        };
        assert!(edge_1420.passes_constraints(&base));
        assert!(!edge_1420.passes_constraints(&with_mtu));
    }

    #[test]
    fn fad_digest_unchanged_without_ua_alloc() {
        let base = FlexAlgoDef {
            algo: 128,
            priority: 128,
            metric: FlexMetricKind::QuantizedBaselineDelay,
            include_any_affinity: 0,
            exclude_any_affinity: 0,
            exclude_srlg: Vec::new(),
            min_link_mtu: None,
            ua_alloc: None,
            cycle_epsilon_ms: 0.1,
            usid_slot_budget: 5,
            plr_hold_s: 3,
            ula_prefix: "fd7e:7e80".to_string(),
            route_proto: 201,
            table_id: 1601,
            flex_vrf_table: None,
        };
        let mut h = blake3::Hasher::new_derive_key("veer/stage6a/flex-algo-fad/v1");
        h.update(&[128u8, 0u8]);
        h.update(&0u32.to_be_bytes());
        h.update(&0u32.to_be_bytes());
        h.update(&0u32.to_be_bytes());
        h.update(&0.1f64.to_bits().to_be_bytes());
        let expected_v06: [u8; 16] = h.finalize().as_bytes()[..16].try_into().unwrap();
        assert_eq!(
            base.digest(),
            expected_v06,
            "ua_alloc=None MUST match v0.6.0 FAD digest"
        );

        let local_idx = FlexAlgoDef {
            ua_alloc: Some(UaAlloc::LocalIndex),
            ..base.clone()
        };
        assert_ne!(
            base.digest(),
            local_idx.digest(),
            "ua_alloc=local-index MUST change FAD digest so v0.6.0 fails closed"
        );
    }
}
