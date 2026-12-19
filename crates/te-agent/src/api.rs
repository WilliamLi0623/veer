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
    lat: f64,
    lon: f64,
}

#[derive(Serialize)]
struct GeomapEdge {
    src: u16,
    dst: u16,
    src_lat: f64,
    src_lon: f64,
    dst_lat: f64,
    dst_lon: f64,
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
struct GeomapFrame<'a> {
    headend: u16,
    nodes: Vec<GeomapNode>,
    edges: Vec<GeomapEdge>,
    active_routes: Vec<GeomapActiveRoute<'a>>,
}

fn build_geomap_json(
    telemetry: &TelemetrySnapshot,
    paths: &[PolicyPathSnapshot],
    coords: &std::collections::BTreeMap<String, [f64; 2]>,
) -> String {
    let nodes: Vec<GeomapNode> = telemetry
        .node_names
        .iter()
        .map(|(nid, name)| {
            let [lat, lon] = coords
                .get(&nid.get().to_string())
                .copied()
                .unwrap_or([0.0, 0.0]);
            GeomapNode {
                id: nid.get(),
                name: name.clone(),
                lat,
                lon,
            }
        })
        .collect();
    let mut edges = Vec::new();
    if let Some(ref sol) = telemetry.solution {
        for (k, e) in &sol.edges {
            let [slat, slon] = coords.get(&k.src.get().to_string()).copied().unwrap_or([0.0, 0.0]);
            let [dlat, dlon] = coords.get(&k.dst.get().to_string()).copied().unwrap_or([0.0, 0.0]);
            edges.push(GeomapEdge {
                src: k.src.get(),
                dst: k.dst.get(),
                src_lat: slat,
                src_lon: slon,
                dst_lat: dlat,
                dst_lon: dlon,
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
    serde_json::to_string(&GeomapFrame {
        headend: telemetry.node_id,
        nodes,
        edges,
        active_routes,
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
        let _ = writeln!(out, "# HELP te_policy_switch_total Total committed path switches per policy.\n# TYPE te_policy_switch_total counter");
        for p in paths {
            let _ = writeln!(
                out,
                "te_policy_switch_total{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}",
                telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.switches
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

pub async fn serve_agent_http(
    listener: TcpListener,
    cache: Arc<RwLock<Arc<RenderedApi>>>,
) -> Result<(), String> {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    const MAX_CONNS: usize = 8;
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
        tokio::spawn(async move {
            struct Guard(Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let _guard = Guard(active_c);

            let mut req = [0u8; 1024];
            let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut req)).await else {
                return;
            };
            if n == 0 {
                return;
            }
            let first = std::str::from_utf8(&req[..n])
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let raw_path = parts.next().unwrap_or("/");
            let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
            let snap = Arc::clone(&c.read().unwrap());

            let (status, ctype, body) = match (method, path) {
                ("GET" | "HEAD", "/metrics") => ("200 OK", "text/plain; version=0.0.4; charset=utf-8", snap.metrics_text.as_str()),
                ("GET" | "HEAD", "/v1/graph") | ("GET" | "HEAD", "/v1/graph.json") => ("200 OK", "application/json", snap.graph_json.as_str()),
                ("GET" | "HEAD", "/v1/geomap") | ("GET" | "HEAD", "/v1/geomap.json") => ("200 OK", "application/json", snap.geomap_json.as_str()),
                ("GET" | "HEAD", "/v1/paths") | ("GET" | "HEAD", "/v1/policies") => ("200 OK", "application/json", snap.paths_json.as_str()),
                ("GET" | "HEAD", "/v1/events") => ("200 OK", "application/x-ndjson", snap.events_jsonl.as_str()),
                ("POST", "/v1/policies") if query.split('&').any(|kv| kv == "dry_run=1") => (
                    "501 Not Implemented",
                    "application/json",
                    "{\"error\":\"dry_run policy diff API reserved for Stage 5\"}",
                ),
                ("GET" | "HEAD", "/healthz") => ("200 OK", "text/plain; charset=utf-8", "ok\n"),
                _ => ("404 Not Found", "text/plain; charset=utf-8", "not found\n"),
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
