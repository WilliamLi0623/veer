// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pluggable read-only RCA backends: deterministic heuristic, local Claude CLI, or OpenAI-compatible HTTP.

use crate::correlator::{AnomalySummary, RcaCase};
use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RcaVerdict {
    pub root_cause_type: String,
    pub faulty_edges: Vec<String>,
    pub direction: String,
    pub affected_node: Option<u16>,
    pub confidence: f64,
    pub reasoning: String,
    #[serde(default)]
    pub suggested_bounded_tune: Option<String>,
}

#[derive(Debug, Clone)]
pub enum RcaBackend {
    Heuristic,
    LocalClaude { model: String },
}

pub fn run_heuristic(summary: &AnomalySummary) -> RcaVerdict {
    if !summary.stalled_nodes.is_empty() {
        let nid = summary.stalled_nodes[0];
        return RcaVerdict {
            root_cause_type: "process_freeze".to_string(),
            faulty_edges: vec![],
            direction: "node".to_string(),
            affected_node: Some(nid),
            confidence: 0.92,
            reasoning: format!("Node {nid} heartbeat stalled while underlay links remained up."),
            suggested_bounded_tune: None,
        };
    }
    if !summary.ship_error_nodes.is_empty()
        && summary.down_edges.is_empty()
        && summary.latency_spikes.is_empty()
        && summary.loss_spikes.is_empty()
    {
        let nid = summary.ship_error_nodes[0];
        return RcaVerdict {
            root_cause_type: "controller_outage".to_string(),
            faulty_edges: vec![],
            direction: "oob".to_string(),
            affected_node: Some(nid),
            confidence: 0.95,
            reasoning: "Out-of-band event shipper errors spiked with zero data-plane or forwarding anomalies.".to_string(),
            suggested_bounded_tune: None,
        };
    }
    if !summary.all_edges_down_nodes.is_empty() {
        let nid = summary.all_edges_down_nodes[0];
        let is_partition = !summary.degraded_nodes.is_empty();
        let rc = if is_partition { "network_partition" } else { "transit_node_outage" };
        let edges: Vec<String> = summary
            .down_edges
            .iter()
            .filter(|e| e.starts_with(&format!("{nid}->")) || e.ends_with(&format!("->{nid}")))
            .cloned()
            .collect();
        return RcaVerdict {
            root_cause_type: rc.to_string(),
            faulty_edges: edges,
            direction: "bidirectional".to_string(),
            affected_node: Some(nid),
            confidence: 0.90,
            reasoning: format!("All adjacencies attached to node {nid} are down (degraded={is_partition})."),
            suggested_bounded_tune: None,
        };
    }
    if !summary.down_edges.is_empty() {
        let rev_present = summary.down_edges.iter().any(|e| {
            if let Some((a, b)) = e.split_once("->") {
                summary.down_edges.contains(&format!("{b}->{a}"))
            } else {
                false
            }
        });
        return RcaVerdict {
            root_cause_type: "link_flap_or_down".to_string(),
            faulty_edges: summary.down_edges.clone(),
            direction: if rev_present { "bidirectional" } else { "forward" }.to_string(),
            affected_node: None,
            confidence: 0.88,
            reasoning: format!("Adjacency link_down detected on {:?}.", summary.down_edges),
            suggested_bounded_tune: Some("increase min_hold_s within [10, 120] if flapping continues".to_string()),
        };
    }
    if !summary.loss_spikes.is_empty() {
        let edges: Vec<String> = summary
            .loss_spikes
            .iter()
            .map(|s| s.split_whitespace().next().unwrap_or(s).to_string())
            .collect();
        return RcaVerdict {
            root_cause_type: "one_way_loss".to_string(),
            faulty_edges: edges,
            direction: "forward".to_string(),
            affected_node: None,
            confidence: 0.90,
            reasoning: format!("Directed one-way packet loss spike detected: {:?}.", summary.loss_spikes),
            suggested_bounded_tune: None,
        };
    }
    if !summary.latency_spikes.is_empty() {
        let edges: Vec<String> = summary
            .latency_spikes
            .iter()
            .map(|s| s.split_whitespace().next().unwrap_or(s).to_string())
            .collect();
        return RcaVerdict {
            root_cause_type: "one_way_latency".to_string(),
            faulty_edges: edges,
            direction: "forward".to_string(),
            affected_node: None,
            confidence: 0.91,
            reasoning: format!("Directed one-way latency jump detected: {:?}.", summary.latency_spikes),
            suggested_bounded_tune: None,
        };
    }
    RcaVerdict {
        root_cause_type: "sub_hysteresis_jitter".to_string(),
        faulty_edges: vec![],
        direction: "none".to_string(),
        affected_node: None,
        confidence: 0.85,
        reasoning: "No significant fault edge; sub-hysteresis jitter suppressed with zero runtime switches.".to_string(),
        suggested_bounded_tune: None,
    }
}

fn extract_json_object(raw: &str) -> Option<String> {
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    if end > start {
        Some(raw[start..=end].to_string())
    } else {
        None
    }
}

pub fn run_local_claude(
    case: &RcaCase,
    summary: &AnomalySummary,
    model: &str,
) -> Result<RcaVerdict, String> {
    let prompt = format!(
        "You are a read-only SRv6/SR-MPLS network RCA assistant. Analyze the anonymized telemetry evidence below and output ONLY a single raw JSON object (no markdown fences, no prose) matching this exact schema:\n\
{{\"root_cause_type\":\"one_way_latency|one_way_loss|sub_hysteresis_jitter|link_flap_or_down|transit_node_outage|controller_outage|process_freeze|network_partition\",\"faulty_edges\":[\"src->dst\"],\"direction\":\"forward|reverse|bidirectional|none|node|oob\",\"affected_node\":null_or_int,\"confidence\":0.0_to_1.0,\"reasoning\":\"brief\",\"suggested_bounded_tune\":null_or_string}}\n\n\
Rules:\n\
- For sub_hysteresis_jitter (small delta <3.5ms, runtime_switches=0), faulty_edges must be [] and direction must be \"none\".\n\
- For controller_outage (only event_ship_errors spiked, edges healthy), faulty_edges must be [] and direction must be \"oob\".\n\
- For process_freeze (heartbeat_stalled=true), set affected_node and direction \"node\".\n\
- For transit_node_outage vs network_partition: all edges of a transit node (e.g. node 2) down while egress/headend still reach each other = transit_node_outage; all edges of an endpoint (e.g. node 4) down with degraded=true on headend = network_partition.\n\n\
EVIDENCE:\n{}\n\nRAW_CASE_NODES:\n{}\n\nRAW_CASE_EVENTS:\n{}",
        serde_json::to_string(summary).unwrap_or_default(),
        serde_json::to_string(&case.nodes).unwrap_or_default(),
        serde_json::to_string(&case.events).unwrap_or_default()
    );

    let mut cmd = Command::new("claude");
    cmd.env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .env_remove("ANTHROPIC_BASE_URL")
        .args([
            "-p",
            "--model",
            model,
            "--max-turns",
            "1",
            "--disable-slash-commands",
            "--no-chrome",
            "--no-session-persistence",
            "--disallowedTools",
            "Bash,PowerShell,Read,Write,Edit,Glob,Grep,Agent,WebFetch,WebSearch,NotebookEdit,Skill,ToolSearch",
        ]);
    // Feed prompt on stdin cleanly
    use std::io::Write;
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn claude CLI: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(prompt.as_bytes())
            .map_err(|e| format!("failed writing prompt to claude stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("claude wait failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "claude CLI failed (exit={:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json_s = extract_json_object(&stdout)
        .ok_or_else(|| format!("claude output lacked JSON object: {stdout}"))?;
    serde_json::from_str(&json_s)
        .map_err(|e| format!("failed to parse claude RCA JSON '{json_s}': {e}"))
}

pub fn analyze(case: &RcaCase, summary: &AnomalySummary, backend: &RcaBackend) -> Result<RcaVerdict, String> {
    match backend {
        RcaBackend::Heuristic => Ok(run_heuristic(summary)),
        RcaBackend::LocalClaude { model } => run_local_claude(case, summary, model),
    }
}
