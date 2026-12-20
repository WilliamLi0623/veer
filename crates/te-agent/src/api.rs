// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::flex_runtime::FlexAlgoStatusSnapshot;
use crate::policy_guard::{PolicyGuard, TuneCommand};
use crate::wg_nat::WgPeerStatusSnapshot;
use serde::Serialize;
use std::fmt::Write as _;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use te_common::TeEvent;
use te_ebpf::{ColorStatsSnapshot, EndBpfStats};
use te_probe::metrics::{render_graph_json, render_prometheus_scoped, TelemetrySnapshot};

/// P0-8: Per-phase `sec_tick` duration observability (microseconds).
#[derive(Debug, Clone, Copy, Default)]
pub struct SecTickTimingsUs {
    pub gauge: u64,
    pub cspf: u64,
    pub netlink: u64,
    pub ebpf: u64,
    pub render: u64,
    pub total: u64,
    pub max_total_60s: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SbfdMetricsSnapshot {
    pub enabled: bool,
    pub policy: String,
    pub primary_up: bool,
    pub backup_up: bool,
    pub primary_failed: bool,
    pub failover_total: u64,
    pub both_slots_dead_total: u64,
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
    pub timings_us: SecTickTimingsUs,
    pub reactor_max_stall_us: u64,
    pub lsa_encode_errors: u64,
    pub sbfd_stall_skips: u64,
    pub compute_offload_drops: u64,
    pub prometheus_local_edges_only: bool,
    /// Stage 6A shadow-mode risk scores `((src, dst), score in 0..=1)`. Logged only; never enters SPF.
    pub shadow_risk_scores: Vec<((u16, u16), f64)>,
    /// Stage 6B failed Flex-Algo netlink operations.
    pub flex_dataplane_errors: u64,
    /// WireGuard NAT traversal counters.
    pub wg_punch_attempts: u64,
    pub wg_punch_success: u64,
    pub wg_endpoint_updates: u64,
    pub wg_netlink_errors: u64,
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

/// P1-6: Raw immutable snapshot published by `sec_tick` in O(1).
#[derive(Debug, Clone, Default)]
pub struct ApiSnapshot {
    pub generation: u64,
    pub events_gen: u64,
    pub telemetry: TelemetrySnapshot,
    pub paths: Vec<PolicyPathSnapshot>,
    pub events: Vec<TeEvent>,
    pub extra: AgentExtraCounters,
    pub ebpf: Option<EbpfMetricsSnapshot>,
    pub coords: std::collections::BTreeMap<String, [f64; 2]>,
    pub flex_algos: Vec<FlexAlgoStatusSnapshot>,
    pub wg_peers: Vec<WgPeerStatusSnapshot>,
}

/// P1-6: Generation-keyed lazy response cache (eliminates 14/15 wasted per-second renders!).
#[derive(Default)]
pub struct LazyApiCache {
    snapshot: Arc<ApiSnapshot>,
    metrics: Option<(u64, Arc<str>)>,
    graph: Option<(u64, Arc<str>)>,
    geomap: Option<(u64, Arc<str>)>,
    paths: Option<(u64, Arc<str>)>,
    events: Option<(u64, Arc<str>)>,
    flex: Option<(u64, Arc<str>)>,
    wg: Option<(u64, Arc<str>)>,
    pub render_count: u64,
}

impl LazyApiCache {
    pub fn publish(&mut self, mut snap: ApiSnapshot) {
        snap.generation = self.snapshot.generation.wrapping_add(1);
        self.snapshot = Arc::new(snap);
    }

    pub fn get_metrics(&mut self) -> Arc<str> {
        let g = self.snapshot.generation;
        if let Some((cg, ref s)) = self.metrics {
            if cg == g {
                return Arc::clone(s);
            }
        }
        let s: Arc<str> = Arc::from(render_metrics_only(&self.snapshot));
        self.metrics = Some((g, Arc::clone(&s)));
        self.render_count += 1;
        s
    }

    pub fn get_graph(&mut self) -> Arc<str> {
        let g = self.snapshot.generation;
        if let Some((cg, ref s)) = self.graph {
            if cg == g {
                return Arc::clone(s);
            }
        }
        let s: Arc<str> = Arc::from(render_graph_json(&self.snapshot.telemetry));
        self.graph = Some((g, Arc::clone(&s)));
        self.render_count += 1;
        s
    }

    pub fn get_geomap(&mut self) -> Arc<str> {
        let g = self.snapshot.generation;
        if let Some((cg, ref s)) = self.geomap {
            if cg == g {
                return Arc::clone(s);
            }
        }
        let s: Arc<str> = Arc::from(build_geomap_json(
            &self.snapshot.telemetry,
            &self.snapshot.paths,
            &self.snapshot.coords,
        ));
        self.geomap = Some((g, Arc::clone(&s)));
        self.render_count += 1;
        s
    }

    pub fn get_paths(&mut self) -> Arc<str> {
        let g = self.snapshot.generation;
        if let Some((cg, ref s)) = self.paths {
            if cg == g {
                return Arc::clone(s);
            }
        }
        let s: Arc<str> = Arc::from(
            serde_json::to_string(&self.snapshot.paths).unwrap_or_else(|_| "[]".to_string()),
        );
        self.paths = Some((g, Arc::clone(&s)));
        self.render_count += 1;
        s
    }

    pub fn get_events(&mut self) -> Arc<str> {
        let eg = self.snapshot.events_gen;
        if let Some((cg, ref s)) = self.events {
            if cg == eg {
                return Arc::clone(s);
            }
        }
        let mut buf = String::new();
        for ev in &self.snapshot.events {
            if let Ok(line) = serde_json::to_string(ev) {
                buf.push_str(&line);
                buf.push('\n');
            }
        }
        let s: Arc<str> = Arc::from(buf);
        self.events = Some((eg, Arc::clone(&s)));
        self.render_count += 1;
        s
    }

    pub fn get_flex(&mut self) -> Arc<str> {
        let g = self.snapshot.generation;
        if let Some((cg, ref s)) = self.flex {
            if cg == g {
                return Arc::clone(s);
            }
        }
        let s: Arc<str> = Arc::from(
            serde_json::to_string(&self.snapshot.flex_algos).unwrap_or_else(|_| "[]".to_string()),
        );
        self.flex = Some((g, Arc::clone(&s)));
        self.render_count += 1;
        s
    }

    pub fn get_wg(&mut self) -> Arc<str> {
        let g = self.snapshot.generation;
        if let Some((cg, ref s)) = self.wg {
            if cg == g {
                return Arc::clone(s);
            }
        }
        let s: Arc<str> = Arc::from(
            serde_json::to_string(&self.snapshot.wg_peers).unwrap_or_else(|_| "[]".to_string()),
        );
        self.wg = Some((g, Arc::clone(&s)));
        self.render_count += 1;
        s
    }
}

/// Pre-rendered response cache (kept for compatibility and unit tests).
#[allow(dead_code)]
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

#[allow(dead_code)]
pub fn build_rendered_api(
    telemetry: &TelemetrySnapshot,
    paths: &[PolicyPathSnapshot],
    events: &[TeEvent],
    extra: &AgentExtraCounters,
    ebpf: Option<&EbpfMetricsSnapshot>,
    coords: &std::collections::BTreeMap<String, [f64; 2]>,
) -> RenderedApi {
    let mut out = render_prometheus_scoped(telemetry, extra.prometheus_local_edges_only);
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
        "# HELP te_sec_tick_duration_us Per-phase duration of sec_tick in microseconds.\n# TYPE te_sec_tick_duration_us gauge\nte_sec_tick_duration_us{{phase=\"gauge\"}} {}\nte_sec_tick_duration_us{{phase=\"cspf\"}} {}\nte_sec_tick_duration_us{{phase=\"netlink\"}} {}\nte_sec_tick_duration_us{{phase=\"ebpf\"}} {}\nte_sec_tick_duration_us{{phase=\"render\"}} {}\nte_sec_tick_duration_us{{phase=\"total\"}} {}",
        extra.timings_us.gauge,
        extra.timings_us.cspf,
        extra.timings_us.netlink,
        extra.timings_us.ebpf,
        extra.timings_us.render,
        extra.timings_us.total,
    );
    let _ = writeln!(
        out,
        "# HELP te_sec_tick_max_60s_us Sliding 60s max sec_tick duration in microseconds.\n# TYPE te_sec_tick_max_60s_us gauge\nte_sec_tick_max_60s_us {}",
        extra.timings_us.max_total_60s
    );
    let _ = writeln!(
        out,
        "# HELP te_reactor_max_stall_us Sliding 60s max timer scheduling stall in microseconds.\n# TYPE te_reactor_max_stall_us gauge\nte_reactor_max_stall_us {}",
        extra.reactor_max_stall_us
    );
    let _ = writeln!(
        out,
        "# HELP te_lsa_encode_errors_total Failed EdgeLSA encode attempts.\n# TYPE te_lsa_encode_errors_total counter\nte_lsa_encode_errors_total {}",
        extra.lsa_encode_errors
    );
    let _ = writeln!(
        out,
        "# HELP te_sbfd_stall_skips_total S-BFD death checks skipped due to reactor stall.\n# TYPE te_sbfd_stall_skips_total counter\nte_sbfd_stall_skips_total {}",
        extra.sbfd_stall_skips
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
            let _ = writeln!(out, "te_sbfd_both_slots_dead_total{{policy=\"{}\"}} {}", prom_escape(&s.policy), s.both_slots_dead_total);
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

fn render_metrics_only(snap: &ApiSnapshot) -> String {
    let mut out = render_prometheus_scoped(&snap.telemetry, snap.extra.prometheus_local_edges_only);
    let extra = &snap.extra;
    let paths = &snap.paths;
    let telemetry = &snap.telemetry;
    let _ = writeln!(out, "# HELP te_dataplane_verify_errors_total Failed netlink read-back verifications.\n# TYPE te_dataplane_verify_errors_total counter\nte_dataplane_verify_errors_total {}", extra.verify_errors);
    let _ = writeln!(out, "# HELP te_dataplane_apply_errors_total Failed netlink route install attempts.\n# TYPE te_dataplane_apply_errors_total counter\nte_dataplane_apply_errors_total {}", extra.apply_errors);
    let _ = writeln!(out, "# HELP te_rx_channel_drops_total Probe/LSA packets dropped due to full internal channel.\n# TYPE te_rx_channel_drops_total counter\nte_rx_channel_drops_total {}", extra.rx_drops);
    let _ = writeln!(out, "# HELP te_ebpf_read_errors_total Failed pinned BPF map reads.\n# TYPE te_ebpf_read_errors_total counter\nte_ebpf_read_errors_total {}", extra.ebpf_read_errors);
    let _ = writeln!(out, "# HELP te_locator_repair_errors_total Failed static IPv6 locator route repairs.\n# TYPE te_locator_repair_errors_total counter\nte_locator_repair_errors_total {}", extra.locator_repair_errors);
    let _ = writeln!(out, "# HELP te_event_ship_ok_total Events delivered to VictoriaLogs sink.\n# TYPE te_event_ship_ok_total counter\nte_event_ship_ok_total {}", extra.event_ship_ok);
    let _ = writeln!(out, "# HELP te_event_ship_errors_total Failed VictoriaLogs event deliveries.\n# TYPE te_event_ship_errors_total counter\nte_event_ship_errors_total {}", extra.event_ship_errors);
    let _ = writeln!(out, "# HELP te_event_ship_drops_total Events dropped due to full shipper channel.\n# TYPE te_event_ship_drops_total counter\nte_event_ship_drops_total {}", extra.event_ship_drops);
    if !snap.wg_peers.is_empty() || extra.wg_punch_attempts > 0 || extra.wg_netlink_errors > 0 {
        let _ = writeln!(out, "# HELP te_wg_punch_attempts_total Coordinated WireGuard hole-punch attempts.\n# TYPE te_wg_punch_attempts_total counter\nte_wg_punch_attempts_total {}", extra.wg_punch_attempts);
        let _ = writeln!(out, "# HELP te_wg_punch_success_total Successful WireGuard hole-punches.\n# TYPE te_wg_punch_success_total counter\nte_wg_punch_success_total {}", extra.wg_punch_success);
        let _ = writeln!(out, "# HELP te_wg_endpoint_updates_total Kernel WireGuard peer endpoint updates.\n# TYPE te_wg_endpoint_updates_total counter\nte_wg_endpoint_updates_total {}", extra.wg_endpoint_updates);
        let _ = writeln!(out, "# HELP te_wg_netlink_errors_total WireGuard generic netlink errors.\n# TYPE te_wg_netlink_errors_total counter\nte_wg_netlink_errors_total {}", extra.wg_netlink_errors);
        if !snap.wg_peers.is_empty() {
            let _ = writeln!(out, "# HELP te_wg_nat_type Classified NAT type (0=unknown, 1=static, 2=cone-eim, 3=symmetric).\n# TYPE te_wg_nat_type gauge");
            for wp in &snap.wg_peers {
                let _ = writeln!(
                    out,
                    "te_wg_nat_type{{peer=\"{}\",iface=\"{}\"}} {}",
                    prom_escape(&wp.peer_name),
                    prom_escape(&wp.iface),
                    wp.nat_type.as_metric_value()
                );
            }
        }
    }
    let _ = writeln!(out, "# HELP te_event_log_errors_total Local JSONL event log write errors.\n# TYPE te_event_log_errors_total counter\nte_event_log_errors_total {}", extra.event_log_errors);
    if !snap.flex_algos.is_empty() || extra.flex_dataplane_errors > 0 {
        let _ = writeln!(out, "# HELP te_flex_dataplane_errors_total Failed Flex-Algo netlink operations.\n# TYPE te_flex_dataplane_errors_total counter\nte_flex_dataplane_errors_total {}", extra.flex_dataplane_errors);
    }
    if !snap.flex_algos.is_empty() {
        let _ = writeln!(out, "# HELP te_flex_participants Number of participating nodes in Flex-Algo.\n# TYPE te_flex_participants gauge");
        let _ = writeln!(out, "# HELP te_flex_used_rtt_fallback 1 if Flex-Algo fell back to RTT/2 metric.\n# TYPE te_flex_used_rtt_fallback gauge");
        let _ = writeln!(out, "# HELP te_flex_tilfa_repairs Precomputed TI-LFA repair counts by status.\n# TYPE te_flex_tilfa_repairs gauge");
        let _ = writeln!(out, "# HELP te_flex_plr_hold_active 1 if PLR hold timer is active for Flex-Algo.\n# TYPE te_flex_plr_hold_active gauge");
        for fa in &snap.flex_algos {
            let a = fa.algo;
            let _ = writeln!(out, "te_flex_participants{{algo=\"{a}\"}} {}", fa.participants.len());
            let _ = writeln!(out, "te_flex_used_rtt_fallback{{algo=\"{a}\"}} {}", u8::from(fa.used_rtt_fallback));
            let _ = writeln!(out, "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"direct_lfa\"}} {}", fa.repairs_direct_lfa);
            let _ = writeln!(out, "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"protected\"}} {}", fa.repairs_protected);
            let _ = writeln!(out, "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"budget_exceeded\"}} {}", fa.repairs_budget_exceeded);
            let _ = writeln!(out, "te_flex_tilfa_repairs{{algo=\"{a}\",status=\"unreachable\"}} {}", fa.repairs_unreachable);
            let _ = writeln!(out, "te_flex_plr_hold_active{{algo=\"{a}\"}} {}", u8::from(fa.plr_hold_active));
        }
    }
    let _ = writeln!(out, "# HELP te_start_time_seconds Process start time in unix seconds.\n# TYPE te_start_time_seconds gauge\nte_start_time_seconds {}", extra.start_time_unix_s);
    let _ = writeln!(out, "# HELP te_heartbeat_unix_ms Main loop sec_tick heartbeat timestamp in unix ms.\n# TYPE te_heartbeat_unix_ms gauge\nte_heartbeat_unix_ms {}", extra.heartbeat_unix_ms);
    let _ = writeln!(
        out,
        "# HELP te_sec_tick_duration_us Per-phase duration of sec_tick in microseconds.\n# TYPE te_sec_tick_duration_us gauge\nte_sec_tick_duration_us{{phase=\"gauge\"}} {}\nte_sec_tick_duration_us{{phase=\"cspf\"}} {}\nte_sec_tick_duration_us{{phase=\"netlink\"}} {}\nte_sec_tick_duration_us{{phase=\"ebpf\"}} {}\nte_sec_tick_duration_us{{phase=\"render\"}} {}\nte_sec_tick_duration_us{{phase=\"total\"}} {}",
        extra.timings_us.gauge, extra.timings_us.cspf, extra.timings_us.netlink,
        extra.timings_us.ebpf, extra.timings_us.render, extra.timings_us.total,
    );
    let _ = writeln!(out, "# HELP te_sec_tick_max_60s_us Sliding 60s max sec_tick duration in microseconds.\n# TYPE te_sec_tick_max_60s_us gauge\nte_sec_tick_max_60s_us {}", extra.timings_us.max_total_60s);
    let _ = writeln!(out, "# HELP te_reactor_max_stall_us Sliding 60s max timer scheduling stall in microseconds.\n# TYPE te_reactor_max_stall_us gauge\nte_reactor_max_stall_us {}", extra.reactor_max_stall_us);
    let _ = writeln!(out, "# HELP te_lsa_encode_errors_total Failed EdgeLSA encode attempts.\n# TYPE te_lsa_encode_errors_total counter\nte_lsa_encode_errors_total {}", extra.lsa_encode_errors);
    let _ = writeln!(out, "# HELP te_sbfd_stall_skips_total S-BFD death checks skipped due to reactor stall.\n# TYPE te_sbfd_stall_skips_total counter\nte_sbfd_stall_skips_total {}", extra.sbfd_stall_skips);
    let _ = writeln!(out, "# HELP te_compute_offload_drops_total Offloaded compute requests skipped because worker queue was full.\n# TYPE te_compute_offload_drops_total counter\nte_compute_offload_drops_total {}", extra.compute_offload_drops);
    if !extra.shadow_risk_scores.is_empty() {
        let _ = writeln!(out, "# HELP te_edge_shadow_risk_score Shadow-mode edge risk score [0,1] (logging only; never enters SPF).\n# TYPE te_edge_shadow_risk_score gauge");
        for &((s, d), score) in &extra.shadow_risk_scores {
            let _ = writeln!(out, "te_edge_shadow_risk_score{{src=\"{s}\",dst=\"{d}\"}} {score:.4}");
        }
    }
    let _ = writeln!(out, "# HELP te_write_commits_total Total bounded-write AI agent parameter commits.\n# TYPE te_write_commits_total counter\nte_write_commits_total {}", extra.write_commits);
    if !extra.write_rejects.is_empty() {
        let _ = writeln!(out, "# HELP te_write_guardrail_rejects_total Rejected bounded-write requests by reason.\n# TYPE te_write_guardrail_rejects_total counter");
        for (reason, cnt) in &extra.write_rejects {
            let _ = writeln!(out, "te_write_guardrail_rejects_total{{reason=\"{}\"}} {cnt}", prom_escape(reason));
        }
    }
    if !extra.sbfd.is_empty() {
        let _ = writeln!(out, "# HELP te_sbfd_enabled 1 if S-BFD session is active.\n# TYPE te_sbfd_enabled gauge");
        for s in &extra.sbfd {
            let ep = prom_escape(&s.policy);
            let _ = writeln!(out, "te_sbfd_enabled{{policy=\"{ep}\"}} {}", u8::from(s.enabled));
            let _ = writeln!(out, "te_sbfd_primary_up{{policy=\"{ep}\"}} {}", u8::from(s.primary_up));
            let _ = writeln!(out, "te_sbfd_backup_up{{policy=\"{ep}\"}} {}", u8::from(s.backup_up));
            let _ = writeln!(out, "te_sbfd_primary_failed{{policy=\"{ep}\"}} {}", u8::from(s.primary_failed));
            let _ = writeln!(out, "te_sbfd_failover_total{{policy=\"{ep}\"}} {}", s.failover_total);
            let _ = writeln!(out, "te_sbfd_both_slots_dead_total{{policy=\"{ep}\"}} {}", s.both_slots_dead_total);
            let _ = writeln!(out, "te_sbfd_rtt_ms{{policy=\"{ep}\",slot=\"primary\"}} {:.3}", s.primary_rtt_ms);
            let _ = writeln!(out, "te_sbfd_rtt_ms{{policy=\"{ep}\",slot=\"backup\"}} {:.3}", s.backup_rtt_ms);
            let _ = writeln!(out, "te_sbfd_replay_drops_total{{policy=\"{ep}\"}} {}", s.replay_drops);
            let _ = writeln!(out, "te_sbfd_stale_drops_total{{policy=\"{ep}\"}} {}", s.stale_drops);
        }
    }
    if !paths.is_empty() {
        let _ = writeln!(out, "# HELP te_policy_path_cost_ms Active path cost in ms per policy.\n# TYPE te_policy_path_cost_ms gauge");
        for p in paths {
            let _ = writeln!(out, "te_policy_path_cost_ms{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {:.4}", telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.active_cost_ms);
        }
        let _ = writeln!(out, "# HELP te_policy_switch_total Total committed path switches per policy (incl. initial).\n# TYPE te_policy_switch_total counter");
        for p in paths {
            let _ = writeln!(out, "te_policy_switch_total{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}", telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.switches);
        }
        let _ = writeln!(out, "# HELP te_policy_runtime_switch_total Runtime path switches excluding initial install.\n# TYPE te_policy_runtime_switch_total counter");
        for p in paths {
            let _ = writeln!(out, "te_policy_runtime_switch_total{{headend=\"{}\",color=\"{}\",endpoint=\"{}\",policy=\"{}\"}} {}", telemetry.node_id, p.color, p.endpoint, prom_escape(&p.name), p.runtime_switches);
        }
        let _ = writeln!(out, "# HELP te_policy_dataplane_in_sync 1 if kernel route matches policy intent.\n# TYPE te_policy_dataplane_in_sync gauge");
        for p in paths {
            let _ = writeln!(out, "te_policy_dataplane_in_sync{{policy=\"{}\"}} {}", prom_escape(&p.name), u8::from(p.in_sync));
        }
        let _ = writeln!(out, "# HELP te_policy_degraded 1 if policy is running on relaxed constraint fallback.\n# TYPE te_policy_degraded gauge");
        for p in paths {
            let _ = writeln!(out, "te_policy_degraded{{policy=\"{}\"}} {}", prom_escape(&p.name), u8::from(p.degraded));
        }
        let _ = writeln!(out, "# HELP te_policy_using_backup 1 if Color 30 policy is currently on backup path.\n# TYPE te_policy_using_backup gauge");
        for p in paths {
            let _ = writeln!(out, "te_policy_using_backup{{policy=\"{}\"}} {}", prom_escape(&p.name), u8::from(p.using_backup));
        }
    }
    if let Some(ref eb) = snap.ebpf {
        let _ = writeln!(out, "# HELP te_ebpf_color_packets_total Packets classified by TC eBPF per Color.\n# TYPE te_ebpf_color_packets_total counter");
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"0\"}} {}", eb.color_stats.unclassified.packets);
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"10\"}} {}", eb.color_stats.color10.packets);
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"20\"}} {}", eb.color_stats.color20.packets);
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"30\"}} {}", eb.color_stats.color30.packets);
        let _ = writeln!(out, "te_ebpf_color_packets_total{{color=\"other\"}} {}", eb.color_stats.other.packets);
        let _ = writeln!(out, "# HELP te_ebpf_security_drops_total Tenant packets dropped by TC eBPF guardrails.\n# TYPE te_ebpf_security_drops_total counter\nte_ebpf_security_drops_total {}", eb.color_stats.security_drops.packets);
        let _ = writeln!(out, "# HELP te_ebpf_color_bytes_total Bytes classified by TC eBPF per Color.\n# TYPE te_ebpf_color_bytes_total counter");
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"0\"}} {}", eb.color_stats.unclassified.bytes);
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"10\"}} {}", eb.color_stats.color10.bytes);
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"20\"}} {}", eb.color_stats.color20.bytes);
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"30\"}} {}", eb.color_stats.color30.bytes);
        let _ = writeln!(out, "te_ebpf_color_bytes_total{{color=\"other\"}} {}", eb.color_stats.other.bytes);
        if !eb.oif_named.is_empty() {
            let _ = writeln!(out, "# HELP te_ebpf_oif_packets_total Egress packets per interface and bucket.\n# TYPE te_ebpf_oif_packets_total counter");
            for (iface, bucket, pkts, _) in &eb.oif_named {
                let _ = writeln!(out, "te_ebpf_oif_packets_total{{iface=\"{}\",bucket=\"{bucket}\"}} {pkts}", prom_escape(iface));
            }
            let _ = writeln!(out, "# HELP te_ebpf_oif_bytes_total Egress bytes per interface and bucket.\n# TYPE te_ebpf_oif_bytes_total counter");
            for (iface, bucket, _, bytes) in &eb.oif_named {
                let _ = writeln!(out, "te_ebpf_oif_bytes_total{{iface=\"{}\",bucket=\"{bucket}\"}} {bytes}", prom_escape(iface));
            }
        }
        if let Some(ref end_st) = eb.end_bpf {
            let _ = writeln!(out, "# HELP te_end_bpf_packets_total Experimental End.BPF SID packet counter.\n# TYPE te_end_bpf_packets_total counter");
            let _ = writeln!(out, "te_end_bpf_packets_total{{result=\"ok\"}} {}", end_st.ok.packets);
            let _ = writeln!(out, "te_end_bpf_packets_total{{result=\"err\"}} {}", end_st.err.packets);
        }
    }
    out
}

pub async fn serve_agent_http(
    listener: TcpListener,
    cache: Arc<RwLock<LazyApiCache>>,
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

            let owned_body: String;
            let lazy_arc: Arc<str>;
            let (status, ctype, body) = if let Some((st, code)) = framing_err {
                owned_body = format!("{{\"error\":\"{code}\"}}");
                (st, "application/json", owned_body.as_str())
            } else {
                match (method.as_str(), path.as_str()) {
                    ("GET" | "HEAD", "/metrics") => {
                        lazy_arc = c.write().unwrap().get_metrics();
                        ("200 OK", "text/plain; version=0.0.4; charset=utf-8", lazy_arc.as_ref())
                    }
                    ("GET" | "HEAD", "/v1/graph") | ("GET" | "HEAD", "/v1/graph.json") => {
                        lazy_arc = c.write().unwrap().get_graph();
                        ("200 OK", "application/json", lazy_arc.as_ref())
                    }
                    ("GET" | "HEAD", "/v1/geomap") | ("GET" | "HEAD", "/v1/geomap.json") => {
                        lazy_arc = c.write().unwrap().get_geomap();
                        ("200 OK", "application/json", lazy_arc.as_ref())
                    }
                    ("GET" | "HEAD", "/v1/paths") | ("GET" | "HEAD", "/v1/policies") => {
                        lazy_arc = c.write().unwrap().get_paths();
                        ("200 OK", "application/json", lazy_arc.as_ref())
                    }
                    ("GET" | "HEAD", "/v1/events") => {
                        lazy_arc = c.write().unwrap().get_events();
                        ("200 OK", "application/x-ndjson", lazy_arc.as_ref())
                    }
                    ("GET" | "HEAD", "/v1/flex") => {
                        lazy_arc = c.write().unwrap().get_flex();
                        ("200 OK", "application/json", lazy_arc.as_ref())
                    }
                    ("GET" | "HEAD", "/v1/wg") => {
                        lazy_arc = c.write().unwrap().get_wg();
                        ("200 OK", "application/json", lazy_arc.as_ref())
                    }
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
                attribution_valid: true,
                attribution_age_s: 0,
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
                gauge_inconsistency_ms: 0.0,
                gauge_inconsistent: false,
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

    #[test]
    fn lazy_api_cache_skips_unscraped_generations() {
        let mut cache = LazyApiCache::default();
        for _ in 0..15 {
            cache.publish(ApiSnapshot::default());
        }
        assert_eq!(cache.render_count, 0);
        let _ = cache.get_metrics();
        assert_eq!(cache.render_count, 1);
        let _ = cache.get_metrics();
        assert_eq!(cache.render_count, 1);
    }

    #[test]
    fn flex_endpoint_and_prometheus_metrics_render() {
        let mut cache = LazyApiCache::default();
        let mut snap = ApiSnapshot::default();
        snap.flex_algos.push(FlexAlgoStatusSnapshot {
            algo: 128,
            table_id: 1601,
            route_proto: 201,
            capability_ready: true,
            participating: true,
            participants: vec![1, 2, 3],
            used_rtt_fallback: false,
            min_cycle_weight: 5.0,
            repairs_direct_lfa: 2,
            repairs_protected: 1,
            repairs_budget_exceeded: 0,
            repairs_unreachable: 0,
            plr_hold_active: true,
            plr_failed_neighbors: vec![2],
        });
        snap.extra.flex_dataplane_errors = 3;
        cache.publish(snap);

        let flex_json = cache.get_flex();
        let parsed: serde_json::Value = serde_json::from_str(&flex_json).unwrap();
        assert_eq!(parsed[0]["algo"], 128);
        assert_eq!(parsed[0]["plr_hold_active"], true);

        let prom = cache.get_metrics();
        assert!(prom.contains("te_flex_participants{algo=\"128\"} 3"));
        assert!(prom.contains("te_flex_plr_hold_active{algo=\"128\"} 1"));
        assert!(prom.contains("te_flex_tilfa_repairs{algo=\"128\",status=\"protected\"} 1"));
        assert!(prom.contains("te_flex_dataplane_errors_total 3"));
    }

    #[test]
    fn wg_endpoint_and_prometheus_omit_ip_and_pubkey_labels() {
        let mut cache = LazyApiCache::default();
        let mut snap = ApiSnapshot::default();
        snap.wg_peers.push(WgPeerStatusSnapshot {
            peer_id: 2,
            peer_name: "sjc".to_string(),
            iface: "wg-sjc".to_string(),
            nat_type: crate::wg_nat::NatClassification::ConeEim,
            reflector_count: 2,
            endpoint: Some("<redacted>".to_string()),
            last_handshake_age_s: Some(12),
            rx_bytes: 1000,
            tx_bytes: 2000,
        });
        snap.extra.wg_punch_attempts = 1;
        snap.extra.wg_endpoint_updates = 1;
        cache.publish(snap);

        let j = cache.get_wg();
        let parsed: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(parsed[0]["nat_type"], "cone-eim");
        let prom = cache.get_metrics();
        assert!(prom.contains("te_wg_nat_type{peer=\"sjc\",iface=\"wg-sjc\"} 2"));
        assert!(prom.contains("te_wg_punch_attempts_total 1"));
        assert!(!prom.contains("pubkey"));
        assert!(!prom.contains("endpoint="));
    }
}
