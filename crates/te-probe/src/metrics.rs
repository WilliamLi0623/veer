use crate::clock::process_rss_bytes;
use crate::gauge::GaugeSolution;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use te_common::NodeId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Default)]
pub struct Counters {
    pub auth_failures: u64,
    pub replay_drops: u64,
    pub cycle_inconsistencies: u64,
    pub cycle_inconsistencies_raw: u64,
    pub peer_epoch_resets: BTreeMap<NodeId, u64>,
    pub clock_event_resets: BTreeMap<NodeId, u64>,
    pub adj_configured_mtu: BTreeMap<(NodeId, String), u16>,
    pub adj_effective_mtu: BTreeMap<(NodeId, String), u16>,
    pub adj_train_est_mbps: BTreeMap<(NodeId, NodeId), f64>,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetrySnapshot {
    pub node_id: u16,
    pub node_name: String,
    pub boot_epoch: u16,
    pub node_names: BTreeMap<NodeId, String>,
    pub solution: Option<GaugeSolution>,
    pub counters: Counters,
}

#[derive(Debug, Serialize)]
struct GraphJson {
    node_id: u16,
    node_name: String,
    boot_epoch: u16,
    rss_bytes: u64,
    anchor_node: Option<u16>,
    negative_cycle: bool,
    nodes: Vec<GraphNodeJson>,
    edges: Vec<GraphEdgeJson>,
    cycles: Vec<GraphCycleJson>,
}

#[derive(Debug, Serialize)]
struct GraphNodeJson {
    id: u16,
    name: String,
    clock_potential_ms: f64,
}

#[derive(Debug, Serialize)]
struct GraphEdgeJson {
    src: u16,
    dst: u16,
    delay_ms: f64,
    baseline_delay_ms: f64,
    p95_delay_ms: f64,
    raw_offset_ms: f64,
    rtt_ms: Option<f64>,
    jitter_ms: f64,
    loss_ratio: f64,
    loss_short_ratio: f64,
    capacity_mbps: f64,
    residual_mbps: f64,
    effective_mtu: u16,
}

#[derive(Debug, Serialize)]
struct GraphCycleJson {
    label: String,
    forward_sum_ms: f64,
    reverse_sum_ms: Option<f64>,
    rtt_sum_ms: Option<f64>,
    closure_error_ms: Option<f64>,
}

pub fn render_prometheus(snap: &TelemetrySnapshot) -> String {
    let mut out = String::with_capacity(4096);
    let rss = process_rss_bytes();
    let _ = writeln!(
        out,
        "# HELP te_process_rss_bytes Current resident set size in bytes.\n# TYPE te_process_rss_bytes gauge\nte_process_rss_bytes {rss}"
    );
    let _ = writeln!(
        out,
        "# HELP te_auth_failures_total Dropped packets failing BLAKE3 auth.\n# TYPE te_auth_failures_total counter\nte_auth_failures_total {}",
        snap.counters.auth_failures
    );
    let _ = writeln!(
        out,
        "# HELP te_replay_drops_total Dropped replayed or stale probe packets.\n# TYPE te_replay_drops_total counter\nte_replay_drops_total {}",
        snap.counters.replay_drops
    );
    let _ = writeln!(
        out,
        "# HELP te_cycle_inconsistency_total Ticks where a directed cycle sum was < -1.0 ms.\n# TYPE te_cycle_inconsistency_total counter\nte_cycle_inconsistency_total {}",
        snap.counters.cycle_inconsistencies
    );
    let _ = writeln!(
        out,
        "# HELP te_cycle_inconsistency_raw_total Ticks where a directed cycle sum was < 0.0 ms.\n# TYPE te_cycle_inconsistency_raw_total counter\nte_cycle_inconsistency_raw_total {}",
        snap.counters.cycle_inconsistencies_raw
    );

    let _ = writeln!(
        out,
        "# HELP te_peer_epoch_resets_total Filter resets triggered by peer boot_epoch changes.\n# TYPE te_peer_epoch_resets_total counter"
    );
    for (peer, count) in &snap.counters.peer_epoch_resets {
        let _ = writeln!(out, "te_peer_epoch_resets_total{{peer=\"{peer}\"}} {count}");
    }

    let _ = writeln!(
        out,
        "# HELP te_clock_event_resets_total Filter resets triggered by local clock-step signatures.\n# TYPE te_clock_event_resets_total counter"
    );
    for (node, count) in &snap.counters.clock_event_resets {
        let _ = writeln!(out, "te_clock_event_resets_total{{node=\"{node}\"}} {count}");
    }

    let _ = writeln!(
        out,
        "# HELP te_adj_configured_mtu Configured underlay MTU per adjacency.\n# TYPE te_adj_configured_mtu gauge"
    );
    for ((peer, iface), mtu) in &snap.counters.adj_configured_mtu {
        let _ = writeln!(
            out,
            "te_adj_configured_mtu{{peer=\"{peer}\",iface=\"{iface}\"}} {mtu}"
        );
    }
    let _ = writeln!(
        out,
        "# HELP te_adj_effective_mtu Last DF-verified underlay MTU per adjacency.\n# TYPE te_adj_effective_mtu gauge"
    );
    for ((peer, iface), mtu) in &snap.counters.adj_effective_mtu {
        let _ = writeln!(
            out,
            "te_adj_effective_mtu{{peer=\"{peer}\",iface=\"{iface}\"}} {mtu}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP te_edge_train_est_mbps Packet-train dispersion bandwidth estimate.\n# TYPE te_edge_train_est_mbps gauge"
    );
    for ((src, dst), mbps) in &snap.counters.adj_train_est_mbps {
        let _ = writeln!(
            out,
            "te_edge_train_est_mbps{{src=\"{src}\",dst=\"{dst}\"}} {mbps:.3}"
        );
    }

    if let Some(sol) = &snap.solution {
        let _ = writeln!(
            out,
            "# HELP te_node_clock_potential_ms Baseline-anchored clock potential relative to anchor node.\n# TYPE te_node_clock_potential_ms gauge"
        );
        for (node, pot) in &sol.node_potentials_ms {
            let _ = writeln!(
                out,
                "te_node_clock_potential_ms{{node=\"{node}\"}} {pot:.6}"
            );
        }

        let _ = writeln!(
            out,
            "# HELP te_edge_delay_ms Gauge-fixed live one-way latency in ms.\n# TYPE te_edge_delay_ms gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_baseline_delay_ms Gauge-fixed baseline minimum one-way latency in ms.\n# TYPE te_edge_baseline_delay_ms gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_p95_delay_ms Gauge-fixed 1s p95 one-way latency in ms.\n# TYPE te_edge_p95_delay_ms gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_raw_offset_ms Raw un-gauged clock offset + latency in ms.\n# TYPE te_edge_raw_offset_ms gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_rtt_ms Round-trip time m(u->v)+m(v->u) in ms.\n# TYPE te_edge_rtt_ms gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_loss_ratio Long-window (1000 pkt) one-way loss ratio.\n# TYPE te_edge_loss_ratio gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_loss_short_ratio Short-window (100 pkt) one-way loss ratio.\n# TYPE te_edge_loss_short_ratio gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_jitter_ms RFC 3550 one-way jitter in ms.\n# TYPE te_edge_jitter_ms gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_capacity_mbps Static link capacity in Mbps.\n# TYPE te_edge_capacity_mbps gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_edge_residual_mbps Residual link capacity in Mbps.\n# TYPE te_edge_residual_mbps gauge"
        );

        for (k, e) in &sol.edges {
            let lbl = format!("src=\"{}\",dst=\"{}\"", k.src, k.dst);
            let _ = writeln!(out, "te_edge_delay_ms{{{lbl}}} {:.4}", e.delay_ms);
            let _ = writeln!(
                out,
                "te_edge_baseline_delay_ms{{{lbl}}} {:.4}",
                e.baseline_delay_ms
            );
            let _ = writeln!(out, "te_edge_p95_delay_ms{{{lbl}}} {:.4}", e.p95_delay_ms);
            let _ = writeln!(out, "te_edge_raw_offset_ms{{{lbl}}} {:.4}", e.raw_offset_ms);
            if let Some(rtt) = e.rtt_ms {
                let _ = writeln!(out, "te_edge_rtt_ms{{{lbl}}} {rtt:.4}");
            }
            let _ = writeln!(out, "te_edge_loss_ratio{{{lbl}}} {:.6}", e.loss_long);
            let _ = writeln!(
                out,
                "te_edge_loss_short_ratio{{{lbl}}} {:.6}",
                e.loss_short
            );
            let _ = writeln!(out, "te_edge_jitter_ms{{{lbl}}} {:.4}", e.jitter_ms);
            let _ = writeln!(
                out,
                "te_edge_capacity_mbps{{{lbl}}} {:.2}",
                e.capacity_mbps
            );
            let _ = writeln!(
                out,
                "te_edge_residual_mbps{{{lbl}}} {:.2}",
                e.residual_mbps
            );
        }

        let _ = writeln!(
            out,
            "# HELP te_cycle_sum_ms Directed cycle sum of measured one-way offsets in ms.\n# TYPE te_cycle_sum_ms gauge"
        );
        let _ = writeln!(
            out,
            "# HELP te_cycle_rtt_closure_error_ms Absolute difference between (fwd+rev cycle sum) and sum(RTT).\n# TYPE te_cycle_rtt_closure_error_ms gauge"
        );
        for c in &sol.cycles {
            let _ = writeln!(
                out,
                "te_cycle_sum_ms{{cycle=\"{}\"}} {:.4}",
                c.label, c.forward_sum_ms
            );
            if let Some(err) = c.closure_error_ms {
                let _ = writeln!(
                    out,
                    "te_cycle_rtt_closure_error_ms{{cycle=\"{}\"}} {err:.6}",
                    c.label
                );
            }
        }
    }

    out
}

pub fn render_graph_json(snap: &TelemetrySnapshot) -> String {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut cycles = Vec::new();
    let mut anchor_node = None;
    let mut negative_cycle = false;

    if let Some(sol) = &snap.solution {
        anchor_node = Some(sol.anchor_node.get());
        negative_cycle = sol.negative_cycle_detected;
        for (&id, &pot) in &sol.node_potentials_ms {
            let name = snap
                .node_names
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("node-{id}"));
            nodes.push(GraphNodeJson {
                id: id.get(),
                name,
                clock_potential_ms: pot,
            });
        }
        for (&k, e) in &sol.edges {
            edges.push(GraphEdgeJson {
                src: k.src.get(),
                dst: k.dst.get(),
                delay_ms: e.delay_ms,
                baseline_delay_ms: e.baseline_delay_ms,
                p95_delay_ms: e.p95_delay_ms,
                raw_offset_ms: e.raw_offset_ms,
                rtt_ms: e.rtt_ms,
                jitter_ms: e.jitter_ms,
                loss_ratio: e.loss_long,
                loss_short_ratio: e.loss_short,
                capacity_mbps: e.capacity_mbps,
                residual_mbps: e.residual_mbps,
                effective_mtu: e.effective_mtu,
            });
        }
        for c in &sol.cycles {
            cycles.push(GraphCycleJson {
                label: c.label.clone(),
                forward_sum_ms: c.forward_sum_ms,
                reverse_sum_ms: c.reverse_sum_ms,
                rtt_sum_ms: c.rtt_sum_ms,
                closure_error_ms: c.closure_error_ms,
            });
        }
    }

    let g = GraphJson {
        node_id: snap.node_id,
        node_name: snap.node_name.clone(),
        boot_epoch: snap.boot_epoch,
        rss_bytes: process_rss_bytes(),
        anchor_node,
        negative_cycle,
        nodes,
        edges,
        cycles,
    };
    serde_json::to_string(&g).unwrap_or_else(|_| "{}".to_string())
}

/// Minimal HTTP/1.1 read-only server (zero hyper/http2 bloat, bounded concurrency).
pub async fn serve_http(
    listener: TcpListener,
    state: Arc<RwLock<TelemetrySnapshot>>,
) -> Result<(), String> {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    const MAX_CONNS: usize = 16;
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        if active.load(std::sync::atomic::Ordering::Relaxed) >= MAX_CONNS {
            drop(stream);
            continue;
        }
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active_c = Arc::clone(&active);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            struct Guard(Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let _guard = Guard(active_c);
            let mut req = [0u8; 1024];
            let read_res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut req)).await;
            let Ok(Ok(n)) = read_res else { return };
            if n == 0 {
                return;
            }
            let first_line = std::str::from_utf8(&req[..n])
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            let (status, content_type, body) = match path {
                "/metrics" => {
                    let snap = st.read().unwrap().clone();
                    (
                        "200 OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        render_prometheus(&snap),
                    )
                }
                "/v1/graph.json" | "/v1/graph" => {
                    let snap = st.read().unwrap().clone();
                    ("200 OK", "application/json", render_graph_json(&snap))
                }
                "/healthz" => ("200 OK", "text/plain; charset=utf-8", "ok\n".to_string()),
                _ => ("404 Not Found", "text/plain; charset=utf-8", "not found\n".to_string()),
            };
            let hdr = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
            })
            .await;
        });
    }
}
