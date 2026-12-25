// SPDX-License-Identifier: MIT OR Apache-2.0
//! Telemetry correlator: turns raw multi-node snapshots into compact, structured anomaly evidence.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EdgeSample {
    pub src: u16,
    pub dst: u16,
    pub delay_ms: f64,
    pub baseline_delay_ms: f64,
    pub jitter_ms: f64,
    pub loss_long: f64,
    pub link_down: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SwitchEventSample {
    pub node: String,
    pub policy: String,
    pub color: u8,
    pub reason: String,
    pub old_hops: Vec<u16>,
    pub new_hops: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NodeHealthSample {
    pub node_id: u16,
    pub node_name: String,
    pub heartbeat_stalled: bool,
    pub event_ship_errors_delta: u64,
    pub sbfd_primary_failed: bool,
    pub runtime_switches: u64,
    pub in_sync: bool,
    pub degraded: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RcaGroundTruth {
    pub expected_root_cause: String,
    pub expected_edges: Vec<String>,
    pub expected_direction: String,
    #[serde(default)]
    pub expected_node: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RcaCase {
    pub case_id: String,
    pub description: String,
    pub edges: Vec<EdgeSample>,
    pub events: Vec<SwitchEventSample>,
    pub nodes: Vec<NodeHealthSample>,
    #[serde(default)]
    pub ground_truth: Option<RcaGroundTruth>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnomalySummary {
    pub latency_spikes: Vec<String>,
    pub loss_spikes: Vec<String>,
    pub down_edges: Vec<String>,
    pub all_edges_down_nodes: Vec<u16>,
    pub jitter_edges: Vec<String>,
    pub stalled_nodes: Vec<u16>,
    pub ship_error_nodes: Vec<u16>,
    pub sbfd_blackhole_nodes: Vec<u16>,
    pub total_runtime_switches: u64,
    pub event_reasons: Vec<String>,
    pub degraded_nodes: Vec<u16>,
}

pub fn correlate_case(c: &RcaCase) -> AnomalySummary {
    let mut latency_spikes = Vec::new();
    let mut loss_spikes = Vec::new();
    let mut down_edges = Vec::new();
    let mut jitter_edges = Vec::new();
    let mut node_peers: std::collections::BTreeMap<u16, std::collections::BTreeSet<u16>> =
        std::collections::BTreeMap::new();
    let mut node_down_peers: std::collections::BTreeMap<u16, std::collections::BTreeSet<u16>> =
        std::collections::BTreeMap::new();

    for e in &c.edges {
        let label = format!("{}->{}", e.src, e.dst);
        node_peers.entry(e.src).or_default().insert(e.dst);
        node_peers.entry(e.dst).or_default().insert(e.src);
        if e.link_down {
            down_edges.push(label.clone());
            node_down_peers.entry(e.src).or_default().insert(e.dst);
            node_down_peers.entry(e.dst).or_default().insert(e.src);
        }
        let delta = e.delay_ms - e.baseline_delay_ms;
        if delta >= 10.0 {
            latency_spikes.push(format!("{label} (+{delta:.1}ms)"));
        } else if delta.abs() >= 1.0 && delta.abs() < 3.5 && e.jitter_ms >= 0.5 && !e.link_down {
            jitter_edges.push(format!(
                "{label} (delta={delta:.1}ms, jit={:.1}ms)",
                e.jitter_ms
            ));
        }
        if e.loss_long >= 0.015 {
            loss_spikes.push(format!("{label} ({:.2}%)", e.loss_long * 100.0));
        }
    }

    let mut all_edges_down_nodes = Vec::new();
    for (&nid, peers) in &node_peers {
        let down_count = node_down_peers.get(&nid).map(|s| s.len()).unwrap_or(0);
        // Require at least 2 distinct neighbors so a single bidirectional link failure
        // is not misclassified as a whole-node outage or partition.
        if peers.len() >= 2 && down_count == peers.len() {
            all_edges_down_nodes.push(nid);
        }
    }

    let mut stalled_nodes = Vec::new();
    let mut ship_error_nodes = Vec::new();
    let mut sbfd_blackhole_nodes = Vec::new();
    let mut degraded_nodes = Vec::new();
    let mut total_runtime_switches = 0u64;

    for n in &c.nodes {
        total_runtime_switches += n.runtime_switches;
        if n.heartbeat_stalled {
            stalled_nodes.push(n.node_id);
        }
        if n.event_ship_errors_delta > 0 {
            ship_error_nodes.push(n.node_id);
        }
        if n.sbfd_primary_failed && down_edges.is_empty() {
            sbfd_blackhole_nodes.push(n.node_id);
        }
        if n.degraded {
            degraded_nodes.push(n.node_id);
        }
    }

    let event_reasons: Vec<String> = c
        .events
        .iter()
        .map(|ev| {
            format!(
                "{}:{} {:?}->{:?}",
                ev.policy, ev.reason, ev.old_hops, ev.new_hops
            )
        })
        .collect();

    AnomalySummary {
        latency_spikes,
        loss_spikes,
        down_edges,
        all_edges_down_nodes,
        jitter_edges,
        stalled_nodes,
        ship_error_nodes,
        sbfd_blackhole_nodes,
        total_runtime_switches,
        event_reasons,
        degraded_nodes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_skips_case_id_and_single_bidir_link_is_not_node_outage() {
        let c = RcaCase {
            case_id: "secret_label_leak_check".to_string(),
            description: "single bidir link down".to_string(),
            edges: vec![
                EdgeSample {
                    src: 1,
                    dst: 2,
                    delay_ms: 0.0,
                    baseline_delay_ms: 10.0,
                    jitter_ms: 0.0,
                    loss_long: 1.0,
                    link_down: true,
                },
                EdgeSample {
                    src: 2,
                    dst: 1,
                    delay_ms: 0.0,
                    baseline_delay_ms: 10.0,
                    jitter_ms: 0.0,
                    loss_long: 1.0,
                    link_down: true,
                },
            ],
            events: vec![],
            nodes: vec![],
            ground_truth: None,
        };
        let s = correlate_case(&c);
        let serialized = serde_json::to_string(&s).unwrap();
        assert!(!serialized.contains("secret_label_leak_check"));
        assert!(!serialized.contains("case_id"));
        assert!(s.all_edges_down_nodes.is_empty());
        assert_eq!(s.down_edges.len(), 2);
    }
}
