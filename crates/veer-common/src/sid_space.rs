// SPDX-License-Identifier: MIT OR Apache-2.0
//! 16-bit SRv6 NEXT-C-SID function and node slot partition (`F1`, v0.6.0).
//!
//! Defines a total, disjoint partition of the entire `0x0000..=0xFFFF` 16-bit slot space so
//! L3 VRF decap (`service_func`), Flex-Algo per-algo DT, OAM, `uA` adjacency SIDs, future L3
//! BSIDs, and v0.7 L2 `End.DX2` pseudowire functions never collide.

use crate::policy::AgentConfig;

pub const NULL_SLOT: u16 = 0x0000;
pub const NODE_ID_MIN: u16 = 0x0001;
pub const NODE_ID_MAX: u16 = 0xCFFF;
/// Maximum `NodeId` supported under Flex-Algo `uA` encoding (`0xE000 | (peer & 0x0FFF)`).
pub const FLEX_PEER_ID_MAX: u16 = 0x0FFF;

pub const L3_DECAP_MIN: u16 = 0xD000;
pub const L3_DECAP_MAX: u16 = 0xD0FF;
pub const FLEX_PER_ALGO_DT_MIN: u16 = 0xD100;
pub const FLEX_PER_ALGO_DT_MAX: u16 = 0xD17F;
pub const OAM_MIN: u16 = 0xD180;
pub const OAM_MAX: u16 = 0xD1FF;
pub const RESERVED_L3_MIN: u16 = 0xD200;
pub const RESERVED_L3_MAX: u16 = 0xDFFE;
/// Legacy Flex-Algo hard-validation range (`0xD000..=0xDFFE`, preserving C1 compatibility).
pub const FLEX_SERVICE_FUNC_MIN: u16 = 0xD000;
pub const FLEX_SERVICE_FUNC_MAX: u16 = 0xDFFE;
pub const FORBIDDEN_MID: u16 = 0xDFFF;
pub const UA_MIN: u16 = 0xE000;
pub const UA_MAX: u16 = 0xEFFF;
pub const BSID_MIN: u16 = 0xF000;
pub const BSID_MAX: u16 = 0xF7FF;
pub const L2_DX2_MIN: u16 = 0xF800;
pub const L2_DX2_MAX: u16 = 0xFEFF;
pub const EXPERIMENTAL_MIN: u16 = 0xFF00;
pub const EXPERIMENTAL_MAX: u16 = 0xFFFE;
pub const FORBIDDEN_TOP: u16 = 0xFFFF;

/// Total, disjoint classification of any 16-bit NEXT-C-SID slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SidClass {
    /// `0x0000`: Null slot (carrier end).
    Null,
    /// `0x0001..=0xCFFF`: `uN` `NodeId` space (53,247 slots).
    NodeId,
    /// `0xD000..=0xD0FF`: L3 VRF decap (`DT4`/`DT6`/`DT46`); global and per-policy `service_func`.
    L3VrfDecap,
    /// `0xD100..=0xD17F`: Reserved Flex per-algo DT (`0xD100 + (algo - 128)`).
    FlexPerAlgoDt,
    /// `0xD180..=0xD1FF`: OAM / S-BFD reflect / counters.
    Oam,
    /// `0xD200..=0xDFFE`: Reserved L3 expansion.
    ReservedL3,
    /// `0xDFFF` and `0xFFFF`: Forbidden sentinel slots.
    Forbidden,
    /// `0xE000..=0xEFFF`: `uA` adjacency SID (`/48` under Flex prefixes only; `/64` forbidden).
    AdjacencyUa,
    /// `0xF000..=0xF7FF`: BSID / stitching (v0.9+, L3 only).
    BsidStitching,
    /// `0xF800..=0xFEFF`: L2 `End.DX2` pseudowire decap (v0.7).
    L2EndDx2,
    /// `0xFF00..=0xFFFE`: Experimental.
    Experimental,
}

impl SidClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::NodeId => "uN-node-id",
            Self::L3VrfDecap => "l3-vrf-decap",
            Self::FlexPerAlgoDt => "flex-per-algo-dt",
            Self::Oam => "oam",
            Self::ReservedL3 => "reserved-l3",
            Self::Forbidden => "forbidden",
            Self::AdjacencyUa => "uA-adjacency",
            Self::BsidStitching => "bsid-stitching",
            Self::L2EndDx2 => "l2-end-dx2",
            Self::Experimental => "experimental",
        }
    }
}

/// Classifies any 16-bit slot into its exact partition class.
#[inline]
pub const fn classify(slot: u16) -> SidClass {
    match slot {
        NULL_SLOT => SidClass::Null,
        NODE_ID_MIN..=NODE_ID_MAX => SidClass::NodeId,
        L3_DECAP_MIN..=L3_DECAP_MAX => SidClass::L3VrfDecap,
        FLEX_PER_ALGO_DT_MIN..=FLEX_PER_ALGO_DT_MAX => SidClass::FlexPerAlgoDt,
        OAM_MIN..=OAM_MAX => SidClass::Oam,
        RESERVED_L3_MIN..=RESERVED_L3_MAX => SidClass::ReservedL3,
        FORBIDDEN_MID | FORBIDDEN_TOP => SidClass::Forbidden,
        UA_MIN..=UA_MAX => SidClass::AdjacencyUa,
        BSID_MIN..=BSID_MAX => SidClass::BsidStitching,
        L2_DX2_MIN..=L2_DX2_MAX => SidClass::L2EndDx2,
        EXPERIMENTAL_MIN..=EXPERIMENTAL_MAX => SidClass::Experimental,
    }
}

/// Returns `true` iff `func` belongs to the canonical L3 VRF decap partition (`0xD000..=0xD0FF`).
#[inline]
pub const fn is_l3_vrf_decap(func: u16) -> bool {
    matches!(classify(func), SidClass::L3VrfDecap)
}

/// Returns `true` iff `func` falls in the `uA` adjacency partition (`0xE000..=0xEFFF`),
/// which MUST NEVER be installed as a `/64` local SID under any prefix.
#[inline]
pub const fn is_ua_range(func: u16) -> bool {
    matches!(classify(func), SidClass::AdjacencyUa)
}

/// Audits global `service_func`, per-policy `service_func` overrides, and `l2_services`
/// `End.DX2` function slots against the disjoint 16-bit NEXT-C-SID partition (`F1`),
/// including cross-partition DX2 collisions with legacy L3 `service_func` values.
pub fn audit_config_sid_partition(cfg: &AgentConfig) -> Vec<String> {
    let mut findings = Vec::new();
    let mut l3_funcs = std::collections::BTreeSet::new();
    l3_funcs.insert(cfg.service_func);
    if !is_l3_vrf_decap(cfg.service_func) {
        let cls = classify(cfg.service_func);
        findings.push(format!(
            "global service_func=0x{:04x} falls in '{}' partition (expected 0x{:04x}..=0x{:04x} l3-vrf-decap)",
            cfg.service_func,
            cls.as_str(),
            L3_DECAP_MIN,
            L3_DECAP_MAX,
        ));
    }
    for p in &cfg.policies {
        if let Some(sf) = p.service_func {
            l3_funcs.insert(sf);
            if !is_l3_vrf_decap(sf) {
                let cls = classify(sf);
                findings.push(format!(
                    "policy '{}' service_func=0x{:04x} falls in '{}' partition (expected 0x{:04x}..=0x{:04x} l3-vrf-decap)",
                    p.name,
                    sf,
                    cls.as_str(),
                    L3_DECAP_MIN,
                    L3_DECAP_MAX,
                ));
            }
        }
    }
    let mut seen_dx2 = std::collections::BTreeMap::<u16, &str>::new();
    for svc in &cfg.l2_services {
        if classify(svc.local_dx2_func) != SidClass::L2EndDx2 {
            findings.push(format!(
                "l2_service '{}' local_dx2_func=0x{:04x} falls in '{}' partition (expected 0x{:04x}..=0x{:04x} l2-end-dx2)",
                svc.name,
                svc.local_dx2_func,
                classify(svc.local_dx2_func).as_str(),
                L2_DX2_MIN,
                L2_DX2_MAX,
            ));
        }
        if classify(svc.remote_dx2_func) != SidClass::L2EndDx2 {
            findings.push(format!(
                "l2_service '{}' remote_dx2_func=0x{:04x} falls in '{}' partition (expected 0x{:04x}..=0x{:04x} l2-end-dx2)",
                svc.name,
                svc.remote_dx2_func,
                classify(svc.remote_dx2_func).as_str(),
                L2_DX2_MIN,
                L2_DX2_MAX,
            ));
        }
        if let Some(prev) = seen_dx2.insert(svc.local_dx2_func, svc.name.as_str()) {
            findings.push(format!(
                "l2_service '{}' local_dx2_func=0x{:04x} collides with l2_service '{}'",
                svc.name, svc.local_dx2_func, prev,
            ));
        }
        if l3_funcs.contains(&svc.local_dx2_func) {
            findings.push(format!(
                "l2_service '{}' local_dx2_func=0x{:04x} collides with L3 service_func",
                svc.name, svc.local_dx2_func,
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_partition_table_is_total_and_disjoint() {
        let mut counts = std::collections::BTreeMap::<&'static str, usize>::new();
        for v in 0u16..=u16::MAX {
            *counts.entry(classify(v).as_str()).or_insert(0) += 1;
        }
        assert_eq!(counts["null"], 1);
        assert_eq!(counts["uN-node-id"], 53_247);
        assert_eq!(counts["l3-vrf-decap"], 256);
        assert_eq!(counts["flex-per-algo-dt"], 128);
        assert_eq!(counts["oam"], 128);
        assert_eq!(counts["reserved-l3"], 3_583);
        assert_eq!(counts["forbidden"], 2);
        assert_eq!(counts["uA-adjacency"], 4_096);
        assert_eq!(counts["bsid-stitching"], 2_048);
        assert_eq!(counts["l2-end-dx2"], 1_792);
        assert_eq!(counts["experimental"], 255);
        let total: usize = counts.values().sum();
        assert_eq!(total, 65_536);

        // Spot-check boundary transitions.
        assert_eq!(classify(0x0000), SidClass::Null);
        assert_eq!(classify(0x0001), SidClass::NodeId);
        assert_eq!(classify(0xCFFF), SidClass::NodeId);
        assert_eq!(classify(0xD000), SidClass::L3VrfDecap);
        assert_eq!(classify(0xD010), SidClass::L3VrfDecap);
        assert_eq!(classify(0xD0FF), SidClass::L3VrfDecap);
        assert_eq!(classify(0xD100), SidClass::FlexPerAlgoDt);
        assert_eq!(classify(0xD17F), SidClass::FlexPerAlgoDt);
        assert_eq!(classify(0xD180), SidClass::Oam);
        assert_eq!(classify(0xD1FF), SidClass::Oam);
        assert_eq!(classify(0xD200), SidClass::ReservedL3);
        assert_eq!(classify(0xDFFE), SidClass::ReservedL3);
        assert_eq!(classify(0xDFFF), SidClass::Forbidden);
        assert_eq!(classify(0xE000), SidClass::AdjacencyUa);
        assert_eq!(classify(0xEFFF), SidClass::AdjacencyUa);
        assert_eq!(classify(0xF000), SidClass::BsidStitching);
        assert_eq!(classify(0xF7FF), SidClass::BsidStitching);
        assert_eq!(classify(0xF800), SidClass::L2EndDx2);
        assert_eq!(classify(0xFEFF), SidClass::L2EndDx2);
        assert_eq!(classify(0xFF00), SidClass::Experimental);
        assert_eq!(classify(0xFFFE), SidClass::Experimental);
        assert_eq!(classify(0xFFFF), SidClass::Forbidden);
    }

    #[test]
    fn v05_configs_still_validate() {
        // C1-safe: legacy configs using service_func outside 0xD000..=0xD0FF (including 0xF800
        // without flex_algos, or 0xD200 with flex_algos) still pass AgentConfig::validate(), while
        // audit_config_sid_partition flags them for --check-config WARN and doctor #15 FAIL.
        let legacy_no_flex = r#"
service_func = 0xF800
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
[[policies]]
name = "p1"
endpoint = 2
color = 10
objective = "min-latency"
dst_prefix = "10.99.2.0/24"
table_id = 1010
service_func = 0xD200
"#;
        let cfg =
            AgentConfig::from_toml_str(legacy_no_flex).expect("v0.5 config must still validate");
        let findings = audit_config_sid_partition(&cfg);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].contains("l2-end-dx2"));
        assert!(findings[1].contains("reserved-l3"));

        // Default 0xD010 passes cleanly with zero findings.
        let clean = legacy_no_flex
            .replace("service_func = 0xF800", "service_func = 0xD010")
            .replace("service_func = 0xD200", "service_func = 0xD020");
        let cfg_clean = AgentConfig::from_toml_str(&clean).unwrap();
        assert!(audit_config_sid_partition(&cfg_clean).is_empty());

        // Gate W4 P2-14: DX2 collision with legacy service_func = 0xF800 is a hard validation error
        // in AgentConfig::validate(), while audit_config_sid_partition also flags it explicitly.
        let dx2_collide = format!(
            "{legacy_no_flex}
[[l2_services]]
name = \"pw1\"
egress = 2
color = 10
ac_iface = \"ac0\"
local_dx2_func = 0xF800
remote_dx2_func = 0xF801
"
        );
        let err = AgentConfig::from_toml_str(&dx2_collide).unwrap_err();
        assert!(
            err.contains("collides with L3 service_func"),
            "expected hard DX2 collision error, got: {err}"
        );
        let mut manual_col = cfg.clone();
        manual_col.l2_services.push(crate::L2ServiceConfig {
            name: "pw1".to_string(),
            egress: crate::NodeId::new(2).unwrap(),
            color: 10,
            ac_iface: "ac0".to_string(),
            vlan: 0,
            vlan_strip: false,
            local_dx2_func: 0xF800,
            remote_dx2_func: 0xF801,
        });
        let f_col = audit_config_sid_partition(&manual_col);
        assert!(
            f_col
                .iter()
                .any(|s| s.contains("collides with L3 service_func")),
            "expected DX2 collision finding, got {f_col:?}"
        );
    }
}
