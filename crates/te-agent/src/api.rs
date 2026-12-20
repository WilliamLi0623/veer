// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::policy_guard::{PolicyGuard, TuneCommand};
use serde::Serialize;
use std::fmt::Write as _;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use te_common::TeEvent;
use te_ebpf::{ColorStatsSnapshot, EndBpfStats};
use te_probe::metrics::{render_graph_json, render_prometheus, TelemetrySnapshot};

#[derive(Debug, Clone, Default)]
pub struct SbfdMetricsSnapshot {
    pub enabled: bool,
    pub policy: String,
    pub primary_up: bool,
    pub backup_up: bool,
    pub primary_failed: bool,
    pub failover_total: u64,
    pub primary_rtt_ms: f64,
    pub backup_rtt_ms: f64,
    pub replay_drops: u64,
    pub stale_drops: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AgentExtraCounters {
    pub verify_errors: u64,
    pub apply_errors: u64,
    pub rx_drops: u64,
    pub ebpf_read_errors: u64,
    pub locator_repair_errors: u64,
    pub event_ship_ok: u64,
    pub event_ship_errors: u64,
    pub event_ship_drops: u64,
    pub event_log_errors: u64,
    pub start_time_unix_s: u64,
    pub heartbeat_unix_ms: u64,
    pub write_commits: u64,
    pub write_rejects: std::collections::BTreeMap<String, u64>,
    pub sbfd: Vec<SbfdMetricsSnapshot>,
}
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Serialize)]
pub struct PolicyPathSnapshot {
    pub name: String,
    pub endpoint: u16,
    pub color: u8,
    pub table_id: u32,
    pub dst_prefix: String,
    pub backend: String,
    pub active_hops: Vec<u16>,
    pub backup_hops: Vec<u16>,
    pub active_cost_ms: f64,
    pub route_mtu: u32,
    pub inner_mtu: u16,
    pub summary: String,
    pub switches: u64,
    pub runtime_switches: u64,
    pub frozen: bool,
    pub degraded: bool,
    pub in_sync: bool,
    pub using_backup: bool,
}

/// Pre-rendered response cache updated once per second by `sec_tick` (fixes Mythos M6:
/// HTTP scrapes never clone state or stall the probe loop!).
#[derive(Debug, Clone, Default)]
pub struct RenderedApi {
    pub metrics_text: String,
    pub graph_json: String,
    pub geomap_json: String,
    pub paths_json: String,
    pub events_jsonl: String,
}

#[derive(Serialize)]
struct GeomapNode {
    id: u16,
    name: String,
    lat: Option<f64>,
    lon: Option<f64>,
}

#[derive(Serialize)]
struct GeomapEdge {
    source: u16,
    target: u16,
    src_lat: Option<f64>,
    src_lon: Option<f64>,
    dst_lat: Option<f64>,
    dst_lon: Option<f64>,
    delay_ms: f64,
    jitter_ms: f64,
    loss_long: f64,
    capacity_mbps: f64,
    residual_mbps: f64,
    link_down: bool,
}

#[derive(Serialize)]
struct GeomapActiveRoute<'a> {
    policy: &'a str,
    color: u8,
    hops: &'a [u16],
    sid_stack: &'a str,
    cost_ms: f64,
    using_backup: bool,
}

#[derive(Serialize)]
struct GeomapRoutePoint<'a> {
    policy: &'a str,
    color: u8,
    seq: usize,
    node_id: u16,
    lat: Option<f64>,
    lon: Option<f64>,
    sid_stack: &'a str,
}

#[derive(Serialize)]
struct GeomapFrame<'a> {
    headend: u16,
    nodes: Vec<GeomapNode>,
    edges: Vec<GeomapEdge>,
    active_routes: Vec<GeomapActiveRoute<'a>>,
    route_points: Vec<GeomapRoutePoint<'a>>,
}

pub fn build_geomap_json(
    telemetry: &TelemetrySnapshot,
    paths: &[PolicyPathSnapshot],
    coords: &std::collections::BTreeMap<String, [f64; 2]>,
) -> String {
    // Normalize coordinate keys as u16 so "01" / "+1" match NodeId(1) (Mythos M2).
    let mut norm_coords: std::collections::BTreeMap<u16, [f64; 2]> = std::collections::BTreeMap::new();
    for (k, &v) in coords {
        if let Ok(id) = k.parse::<u16>() {
            norm_coords.insert(id, v);
        }
    }
    let coord_opt = |id: u16| -> (Option<f64>, Option<f64>) {
        match norm_coords.get(&id) {
            Some(&[la, lo]) => (Some(la), Some(lo)),
            None => (None, None),
        }
    };

    // Include ALL nodes seen in node_names OR in edges (fixes missing remote nodes like KIX — Mythos M2).
    let mut all_ids: std::collections::BTreeMap<u16, String> = std::collections::BTreeMap::new();
    for (nid, name) in &telemetry.node_names {
        all_ids.insert(nid.get(), name.clone());
    }
    if let Some(ref sol) = telemetry.solution {
        for k in sol.edges.keys() {
            all_ids.entry(k.src.get()).or_insert_with(|| format!("node-{}", k.src.get()));
            all_ids.entry(k.dst.get()).or_insert_with(|| format!("node-{}", k.dst.get()));
        }
    }
    let nodes: Vec<GeomapNode> = all_ids
        .into_iter()
        .map(|(id, name)| {
            let (lat, lon) = coord_opt(id);
            GeomapNode { id, name, lat, lon }
        })
        .collect();

    let mut edges = Vec::new();
    if let Some(ref sol) = telemetry.solution {
        for (k, e) in &sol.edges {
            let (src_lat, src_lon) = coord_opt(k.src.get());
            let (dst_lat, dst_lon) = coord_opt(k.dst.get());
            edges.push(GeomapEdge {
                source: k.src.get(),
                target: k.dst.get(),
                src_lat,
                src_lon,
                dst_lat,
                dst_lon,
                delay_ms: e.delay_ms,
                jitter_ms: e.jitter_ms,
                loss_long: e.loss_long,
                capacity_mbps: e.capacity_mbps,
                residual_mbps: e.residual_mbps,
                link_down: e.link_down,
            });
        }
    }
    let active_routes: Vec<GeomapActiveRoute<'_>> = paths
        .iter()
        .map(|p| GeomapActiveRoute {
            policy: &p.name,
            color: p.color,
            hops: &p.active_hops,
            sid_stack: &p.summary,
            cost_ms: p.active_cost_ms,
            using_backup: p.using_backup,
        })
        .collect();
    let mut route_points = Vec::new();
    for p in paths {
        for (seq, &hop) in p.active_hops.iter().enumerate() {
            let (lat, lon) = coord_opt(hop);
            route_points.push(GeomapRoutePoint {
                policy: &p.name,
                color: p.color,
                seq,
                node_id: hop,
                lat,
                lon,
                sid_stack: &p.summary,
            });
        }
    }
    serde_json::to_string(&GeomapFrame {
        headend: telemetry.node_id,
        nodes,
        edges,
        active_routes,
        route_points,
    })
    .unwrap_or_else(|_| "{}".to_string())
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[derive(Debug, Clone, Default)]
pub struct EbpfMetricsSnapshot {
    pub color_stats: ColorStatsSnapshot,
    pub oif_named: Vec<(String, u32, u64, u64)>,
    pub end_bpf: Option<EndBpfStats>,
}

pub fn build_rendered_api(
    telemetry: &TelemetrySnapshot,
    paths: &[PolicyPathSnapshot],
    events: &[TeEvent],
    extra: &AgentExtraCounters,
    ebpf: Option<&EbpfMetricsSnapshot>,
    coords: &std::collections::BTreeMap<String, [f64; 2]>,
) -> RenderedApi {
    let mut out = render_prometheus(telemetry);
    let _ = writeln!(
        out,
        "# HELP te_dataplane_verify_errors_total Read-back verification mismatches after route install.\n# TYPE te_dataplane_verify_errors_total counter\nte_dataplane_verify_errors_total {}",
        extra.verify_errors
    );
    let _ = writeln!(
        out,
        "# HELP te_dataplane_apply_errors_total Failed netlink route install attempts.\n# TYPE te_dataplane_apply_errors_total counter\nte_dataplane_apply_errors_total {}",
        extra.apply_errors
    );
    let _ = writeln!(
        out,
        "# HELP te_rx_channel_drops_total Probe/LSA packets dropped due to full internal channel.\n# TYPE te_rx_channel_drops_total counter\nte_rx_channel_drops_total {}",
        extra.rx_drops
    );
    let _ = writeln!(
        out,
        "# HELP te_ebpf_read_errors_total Failed pinned BPF map reads.\n# TYPE te_ebpf_read_errors_total counter\nte_ebpf_read_errors_total {}",
        extra.ebpf_read_errors
    );
    let _ = writeln!(
        out,
        "# HELP te_locator_repair_errors_total Failed static IPv6 locator route repairs.\n# TYPE te_locator_repair_errors_total counter\nte_locator_repair_errors_total {}",
        extra.locator_repair_errors
    );
    let _ = writeln!(
        out,
        "# HELP te_event_ship_ok_total Events delivered to VictoriaLogs sink.\n# TYPE te_event_ship_ok_total counter\nte_event_ship_ok_total {}",
        extra.event_ship_ok
    );
    let _ = writeln!(
        out,
        "# HELP te_event_ship_errors_total Failed VictoriaLogs event deliveries.\n# TYPE te_event_ship_errors_total counter\nte_event_ship_errors_total {}",
        extra.event_ship_errors
    );
    let _ = writeln!(
        out,
        "# HELP te_event_ship_drops_total Events dropped due to full shipper channel.\n# TYPE te_event_ship_drops_total counter\nte_event_ship_drops_total {}",
        extra.event_ship_drops
    );
    let _ = writeln!(
        out,
        "# HELP te_event_log_errors_total Local JSONL event log write errors.\n# TYPE te_event_log_errors_total counter\nte_event_log_errors_total {}",
        extra.event_log_errors
    );
    let _ = writeln!(
        out,
        "# HELP te_start_time_seconds Process start time in unix seconds (for restart detection).\n# TYPE te_start_time_seconds gauge\nte_start_time_seconds {}",
        extra.start_time_unix_s
    );
    let _ = writeln!(
        out,
        "# HELP te_heartbeat_unix_ms Main loop sec_tick heartbeat timestamp in unix ms.\n# TYPE te_heartbeat_unix_ms gauge\nte_heartbeat_unix_ms {}",
        extra.heartbeat_unix_ms
    );
    let _ = writeln!(
        out,
        "# HELP te_write_commits_total Total bounded-write AI agent parameter commits.\n# TYPE te_write_commits_total counter\nte_write_commits_total {}",
        extra.write_commits
    );
    if !extra.write_rejects.is_empty() {
        let _ = writeln!(out, "# HELP te_write_guardrail_rejects_total Rejected bounded-write requests by reason.\n# TYPE te_write_guardrail_rejects_total counter");
        for (reason, cnt) in &extra.write_rejects {
            let _ = writeln!(
                out,
                "te_write_guardrail_rejects_total{{reason=\"{}\"}} {cnt}",
                prom_escape(reason)
            );
        }
    }
    if !extra.sbfd.is_empty() {
        let _ = writeln!(out, "# HELP te_sbfd_enabled 1 if S-BFD session is active.\n# TYPE te_sbfd_enabled gauge");
        for s in &extra.sbfd {
            let _ = writeln!(out, "te_sbfd_enabled{{policy=\"{}\"}} {}", prom_escape(&s.policy), u8::from(s.enabled));
            let _ = writeln!(out, "te_sbfd_primary_up{{policy=\"{}\"}} {}", prom_escape(&s.policy), u8::from(s.primary_up));
            let _ = writeln!(out, "te_sbfd_backup_up{{policy=\"{}\"}} {}", prom_escape(&s.policy), u8::from(s.backup_up));
            let _ = writeln!(out, "te_sbfd_primary_failed{{policy=\"{}\"}} {}", prom_escape(&s.policy), u8::from(s.primary_failed));
            let _ = writeln!(out, "te_sbfd_failover_total{{policy=\"{}\"}} {}", prom_escape(&s.policy), s.failover_total);
            let _ = writeln!(out, "te_sbfd_rtt_ms{{policy=\"{}\",slot=\"primary\"}} {:.3}", prom_escape(&s.policy), s.primary_rtt_ms);
            let _ = writeln!(out, "te_sbfd_rtt_ms{{policy=\"{}\",slot=\"backup\"}} {:.3}", prom_escape(&s.policy), s.backup_rtt_ms);
            let _ = writeln!(out, "te_sbfd_replay_drops_total{{policy=\"{}\"}} {}", prom_escape(&s.policy), s.replay_drops);
            let _ = writeln!(out, "te_sbfd_stale_drops_total{{policy=\"{}\"}} {}", prom_escape(&s.policy), s.stale_drops);
        }
    }
    if !paths.is_empty() {
        let _ = writeln!(out, "# HELP te_policy_path_cost_ms Active path cost in ms per policy.\n# TYPE te_policy_path_cost_ms gauge");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_path_cost_ms{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {:.4}",
                telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.active_cost_ms
            );
        }
        let _ = writeln!(out, "# HELP te_policy_switch_total Total committed path switches per policy (incl. initial).\n# TYPE te_policy_switch_total counter");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_switch_total{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}",
                telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.switches
            );
        }
        let _ = writeln!(out, "# HELP te_policy_runtime_switch_total Runtime path switches excluding initial install.\n# TYPE te_policy_runtime_switch_total counter");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_runtime_switch_total{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}",
                telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.runtime_switches
            );
        }
        let _ = writeln!(out, "# HELP te_policy_dataplane_in_sync 1 if kernel route matches policy intent.\n# TYPE te_policy_dataplane_in_sync gauge");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_dataplane_in_sync{{policy=\"{}\"}} {}",
                prom_escape(&p.name), u8::from(p.in_sync)
            );
        }
        let _ = writeln!(out, "# HELP te_policy_degraded 1 if policy is running on relaxed constraint fallback.\n# TYPE te_policy_degraded gauge");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_degraded{{policy=\"{}\"}} {}",
                prom_escape(&p.name), u8::from(p.degraded)
            );
        }
        let _ = writeln!(out, "# HELP te_policy_using_backup 1 if Color 30 policy is currently on backup path.\n# TYPE te_policy_using_backup gauge");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_using_backup{{policy=\"{}\"}} {}",
                prom_escape(&p.name), u8::from(p.using_backup)
            );
        }
    }
    if let Some(eb) = ebpf {
        let _ = writeln!(out, "# HELP te_ebpf_color_packets_total Packets classified by TC eBPF per Color.\n# TYPE te_ebpf_color_packets_total counter");
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"0\"}} {}", eb.color_stats.unclassified.packets);
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"10\"}} {}", eb.color_stats.color10.packets);
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"20\"}} {}", eb.color_stats.color20.packets);
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"30\"}} {}", eb.color_stats.color30.packets);
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"other\"}} {}", eb.color_stats.other.packets);
        let _ = writeln!(out, "# HELP te_ebpf_security_drops_total Tenant packets dropped by TC eBPF guardrails.\n# TYPE te_ebpf_security_drops_total counter");
        let _ = writeln!(out, "te_ebpf_security_drops_total {}", eb.color_stats.security_drops.packets);
        let _ = writeln!(out, "# HELP te_ebpf_color_bytes_total Bytes classified by TC eBPF per Color.\n# TYPE te_ebpf_color_bytes_total counter");
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"0\"}} {}", eb.color_stats.unclassified.bytes);
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"10\"}} {}", eb.color_stats.color10.bytes);
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"20\"}} {}", eb.color_stats.color20.bytes);
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"30\"}} {}", eb.color_stats.color30.bytes);
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"other\"}} {}", eb.color_stats.other.bytes);
        if !eb.oif_named.is_empty() {
            let _ = writeln!(out, "# HELP te_ebpf_oif_packets_total Egress packets per interface and bucket (0=probe/LSA/SBFD).\n# TYPE te_ebpf_oif_packets_total counter");
            for (iface, bucket, pkts, _) in &eb.oif_named {
                let _ = writeln!(
                    out,
                    "te_ebpf_oif_packets_total{{iface=\"{}\",bucket=\"{bucket}\"}} {pkts}",
                    prom_escape(iface)
                );
            }
            let _ = writeln!(out, "# HELP te_ebpf_oif_bytes_total Egress bytes per interface and bucket (0=probe/LSA/SBFD).\n# TYPE te_ebpf_oif_bytes_total counter");
            for (iface, bucket, _, bytes) in &eb.oif_named {
                let _ = writeln!(
                    out,
                    "te_ebpf_oif_bytes_total{{iface=\"{}\",bucket=\"{bucket}\"}} {bytes}",
                    prom_escape(iface)
                );
            }
        }
        if let Some(ref end_st) = eb.end_bpf {
            let _ = writeln!(out, "# HELP te_end_bpf_packets_total Experimental End.BPF SID packet counter.\n# TYPE te_end_bpf_packets_total counter");
            let _ = writeln!(out, "te_end_bpf_packets_total{{result=\"ok\"}} {}", end_st.ok.packets);
            let _ = writeln!(out, "te_end_bpf_packets_total{{result=\"err\"}} {}", end_st.err.packets);
        }
    }

    let mut events_jsonl = String::new();
    for ev in events {
        if let Ok(line) = serde_json::to_string(ev) {
            events_jsonl.push_str(&line);
            events_jsonl.push('\n');
        }
    }

    RenderedApi {
        metrics_text: out,
        graph_json: render_graph_json(telemetry),
        geomap_json: build_geomap_json(telemetry, paths, coords),
        paths_json: serde_json::to_string(paths).unwrap_or_else(|_| "[]".to_string()),
        events_jsonl,
    }
}

fn mono_secs_since_boot() -> u64 {
    static BOOT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BOOT.get_or_init(std::time::Instant::now).elapsed().as_secs()
}

pub async fn serve_agent_http(
    listener: TcpListener,
    cache: Arc<RwLock<Arc<RenderedApi>>>,
    guard: Arc<PolicyGuard>,
    tune_tx: tokio::sync::mpsc::Sender<TuneCommand>,
) -> Result<(), String> {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    const MAX_CONNS: usize = 8;
    const MAX_REQ_BYTES: usize = 8192;
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if active.load(std::sync::atomic::Ordering::Relaxed) >= MAX_CONNS {
            drop(stream);
            continue;
        }
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active_c = Arc::clone(&active);
        let c = Arc::clone(&cache);
        let g = Arc::clone(&guard);
        let tx = tune_tx.clone();
        tokio::spawn(async move {
            struct Guard(Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let _guard = Guard(active_c);

            let (method, path, query, auth_header, req_body, framing_err) = {
                let read_res = tokio::time::timeout(Duration::from_secs(2), async {
                    let mut buf = Vec::with_capacity(2048);
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        let n = stream.read(&mut tmp).await.ok()?;
                        if n == 0 { return None; }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        if buf.len() >= MAX_REQ_BYTES {
                            return Some((String::new(), String::new(), String::new(), None, String::new(), Some(("413 Payload Too Large", "payload_too_large"))));
                        }
                    };
                    let (method, path, query, auth_header, content_len, framing_err) = {
                        let hdr_str = std::str::from_utf8(&buf[..header_end]).unwrap_or("");
                        let first = hdr_str.lines().next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let raw_path = parts.next().unwrap_or("/");
                        let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));

                        let mut auth_header: Option<String> = None;
                        let mut content_len: usize = 0;
                        let mut has_chunked = false;
                        let mut bad_cl: Option<(&'static str, &'static str)> = None;
                        for line in hdr_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                let kl = k.trim().to_ascii_lowercase();
                                if kl == "authorization" {
                                    auth_header = Some(v.trim().to_string());
                                } else if kl == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                                    has_chunked = true;
                                } else if kl == "content-length" {
                                    match v.trim().parse::<usize>() {
                                        Ok(n) if n > MAX_REQ_BYTES => {
                                            bad_cl = Some(("413 Payload Too Large", "payload_too_large"));
                                        }
                                        Ok(n) => content_len = n,
                                        Err(_) => {
                                            bad_cl = Some(("400 Bad Request", "invalid_content_length"));
                                        }
                                    }
                                }
                            }
                        }
                        let ferr = if method == "POST" && has_chunked {
                            Some(("411 Length Required", "chunked_unsupported"))
                        } else {
                            bad_cl
                        };
                        (method, path.to_string(), query.to_string(), auth_header, content_len, ferr)
                    };
                    if framing_err.is_some() {
                        return Some((method, path, query, auth_header, String::new(), framing_err));
                    }
                    while method == "POST" && buf.len() < header_end + content_len {
                        let n = stream.read(&mut tmp).await.ok()?;
                        if n == 0 { break; }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.len() > header_end + MAX_REQ_BYTES {
                            return Some((method, path, query, auth_header, String::new(), Some(("413 Payload Too Large", "payload_too_large"))));
                        }
                    }
                    let body = if method == "POST" && buf.len() >= header_end {
                        std::str::from_utf8(&buf[header_end..buf.len().min(header_end + content_len)])
                            .unwrap_or("")
                            .to_string()
                    } else {
                        String::new()
                    };
                    Some((method, path, query, auth_header, body, None))
                })
                .await;
                match read_res {
                    Ok(Some(v)) => v,
                    _ => return,
                }
            };
            let now_mono_s = mono_secs_since_boot();

            let snap = Arc::clone(&c.read().unwrap());
            let owned_body: String;
            let (status, ctype, body) = if let Some((st, code)) = framing_err {
                owned_body = format!("{{\"error\":\"{code}\"}}");
                (st, "application/json", owned_body.as_str())
            } else {
                match (method.as_str(), path.as_str()) {
                    ("GET" | "HEAD", "/metrics") => ("200 OK", "text/plain; version=0.0.4; charset=utf-8", snap.metrics_text.as_str()),
                    ("GET" | "HEAD", "/v1/graph") | ("GET" | "HEAD", "/v1/graph.json") => ("200 OK", "application/json", snap.graph_json.as_str()),
                    ("GET" | "HEAD", "/v1/geomap") | ("GET" | "HEAD", "/v1/geomap.json") => ("200 OK", "application/json", snap.geomap_json.as_str()),
                    ("GET" | "HEAD", "/v1/paths") | ("GET" | "HEAD", "/v1/policies") => ("200 OK", "application/json", snap.paths_json.as_str()),
                    ("GET" | "HEAD", "/v1/events") => ("200 OK", "application/x-ndjson", snap.events_jsonl.as_str()),
                    ("POST", "/v1/policies") if query.split('&').any(|kv| kv == "dry_run=1") => {
                        match g.dry_run(auth_header.as_deref(), &req_body, now_mono_s) {
                            Ok(j) => { owned_body = j; ("200 OK", "application/json", owned_body.as_str()) }
                            Err(e) => { owned_body = e.to_json(); (e.status, "application/json", owned_body.as_str()) }
                        }
                    }
                    ("POST", "/v1/policies/tune") if query.split('&').any(|kv| kv == "dry_run=1") => {
                        owned_body = "{\"error\":\"invalid_query\",\"message\":\"dry_run=1 is only valid on POST /v1/policies\"}".to_string();
                        ("400 Bad Request", "application/json", owned_body.as_str())
                    }
                    ("POST", "/v1/policies/tune") => {
                        match tx.try_reserve() {
                            Ok(permit) => match g.commit(auth_header.as_deref(), &req_body, now_mono_s) {
                                Ok((cmd, j)) => {
                                    permit.send(cmd);
                                    owned_body = j;
                                    ("200 OK", "application/json", owned_body.as_str())
                                }
                                Err(e) => { owned_body = e.to_json(); (e.status, "application/json", owned_body.as_str()) }
                            },
                            Err(_) => {
                                owned_body = "{\"error\":\"queue_full\",\"message\":\"agent tune queue full; token not consumed\"}".to_string();
                                ("503 Service Unavailable", "application/json", owned_body.as_str())
                            }
                        }
                    }
                    ("GET" | "HEAD", "/healthz") => ("200 OK", "text/plain; charset=utf-8", "ok\n"),
                    _ => ("404 Not Found", "text/plain; charset=utf-8", "not found\n"),
                }
            };
            let hdr = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_millis(500), async {
                let _ = stream.write_all(hdr.as_bytes()).await;
                if method != "HEAD" {
                    let _ = stream.write_all(body.as_bytes()).await;
                }
            })
            .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use te_common::{EdgeKey, NodeId};
    use te_probe::gauge::{GaugeSolution, SolvedEdge};
    use te_probe::metrics::Counters;

    #[test]
    fn geomap_includes_remote_edge_nodes_null_coords_and_route_points() {
        let mut names = BTreeMap::new();
        names.insert(NodeId::new(1).unwrap(), "wat".to_string());
        let mut edges = BTreeMap::new();
        edges.insert(
            EdgeKey::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap()),
            SolvedEdge {
                delay_ms: 80.0,
                baseline_delay_ms: 78.0,
                p95_delay_ms: 82.0,
                raw_offset_ms: 80.0,
                rtt_ms: Some(160.0),
                indep_rtt_ms: Some(160.0),
                jitter_ms: 0.5,
                loss_short: 0.0,
                loss_long: 0.0,
                capacity_mbps: 300.0,
                residual_mbps: 299.0,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: false,
            },
        );
        let tel = TelemetrySnapshot {
            node_id: 1,
            node_name: "wat".to_string(),
            boot_epoch: 1,
            node_names: names,
            solution: Some(GaugeSolution {
                anchor_node: NodeId::new(1).unwrap(),
                node_potentials_ms: BTreeMap::new(),
                edges,
                cycles: vec![],
                negative_cycle_detected: false,
                negative_cycle_raw_detected: false,
            }),
            counters: Counters::default(),
        };
        let mut coords = BTreeMap::new();
        coords.insert("01".to_string(), [43.46, -80.52]);
        let paths = vec![PolicyPathSnapshot {
            name: "p1".to_string(),
            endpoint: 4,
            color: 10,
            table_id: 1010,
            dst_prefix: "10.99.4.0/24".to_string(),
            backend: "srv6-usid".to_string(),
            active_hops: vec![1, 4],
            backup_hops: vec![],
            active_cost_ms: 80.0,
            route_mtu: 1444,
            inner_mtu: 1380,
            summary: "srv6-usid encap.red [fd7e:7e00:4:d010::]".to_string(),
            switches: 1,
            runtime_switches: 0,
            frozen: false,
            degraded: false,
            in_sync: true,
            using_backup: false,
        }];
        let v: serde_json::Value = serde_json::from_str(&build_geomap_json(&tel, &paths, &coords)).unwrap();
        let nodes = v["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0]["id"], 1);
        assert_eq!(nodes[0]["lat"], 43.46);
        assert_eq!(nodes[1]["id"], 4);
        assert!(nodes[1]["lat"].is_null());
        assert_eq!(v["edges"][0]["source"], 1);
        assert_eq!(v["edges"][0]["target"], 4);
        assert_eq!(v["route_points"].as_array().unwrap().len(), 2);
    }
}
