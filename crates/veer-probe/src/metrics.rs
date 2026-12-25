use crate::clock::process_rss_bytes;
use crate::gauge::GaugeSolution;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use veer_common::NodeId;

#[derive(Debug, Clone, Default)]
pub struct Counters {
    pub auth_failures: u64,
    pub replay_drops: u64,
    pub stale_epoch_drops: u64,
    pub transport_id_mismatch: u64,
    pub reference_splice_total: u64,
    pub transport_switches_total: u64,
    pub cycle_inconsistencies: u64,
    pub cycle_inconsistencies_raw: u64,
    pub peer_epoch_resets: BTreeMap<NodeId, u64>,
    pub clock_event_resets: BTreeMap<NodeId, u64>,
    pub adj_configured_mtu: BTreeMap<(NodeId, String), u16>,
    pub adj_effective_mtu: BTreeMap<(NodeId, String), u16>,
    pub adj_mtu_verified: BTreeMap<(NodeId, String), bool>,
}

/// Per-transport measurement snapshot for multi-transport adjacencies (v0.4.0).
#[derive(Debug, Clone, Serialize)]
pub struct TransportMetricSnapshot {
    pub peer_id: u16,
    pub peer_name: String,
    pub transport_id: u8,
    pub transport_name: String,
    pub iface: String,
    pub underlay: String,
    pub is_reference: bool,
    pub active_outbound: bool,
    pub delta_ms_vs_ref: Option<f64>,
    pub jitter_ms: f64,
    pub loss_short: f64,
    pub loss_long: f64,
    pub indep_rtt_ms: Option<f64>,
    pub asymmetry_divergence_ms: Option<f64>,
    pub effective_mtu: u16,
    pub mtu_verified: bool,
    pub rx_mbps: f64,
    pub link_down: bool,
    pub iface_down: bool,
    pub peer_reported_active_tx: u8,
    pub mismatch_fallback: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetrySnapshot {
    pub node_id: u16,
    pub node_name: String,
    pub boot_epoch: u64,
    pub node_names: BTreeMap<NodeId, String>,
    pub solution: Option<Arc<GaugeSolution>>,
    pub counters: Counters,
    pub transports: Vec<TransportMetricSnapshot>,
}

#[cfg(test)]
#[derive(Debug, Serialize)]
struct GraphJson {
    node_id: u16,
    node_name: String,
    boot_epoch: u64,
    rss_bytes: u64,
    anchor_node: Option<u16>,
    negative_cycle: bool,
    gauge_inconsistency_ms: f64,
    gauge_inconsistent: bool,
    nodes: Vec<GraphNodeJson>,
    edges: Vec<GraphEdgeJson>,
    cycles: Vec<GraphCycleJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    transports: Vec<TransportMetricSnapshot>,
}

#[cfg(test)]
#[derive(Debug, Serialize)]
struct GraphNodeJson {
    id: u16,
    name: String,
    clock_potential_ms: f64,
}

#[cfg(test)]
#[derive(Debug, Serialize)]
struct GraphEdgeJson {
    src: u16,
    dst: u16,
    delay_ms: f64,
    baseline_delay_ms: f64,
    p95_delay_ms: f64,
    raw_offset_ms: f64,
    rtt_ms: Option<f64>,
    indep_rtt_ms: Option<f64>,
    jitter_ms: f64,
    loss_ratio: f64,
    loss_short_ratio: f64,
    capacity_mbps: f64,
    residual_mbps: f64,
    effective_mtu: u16,
    mtu_verified: bool,
    link_down: bool,
    attribution_valid: bool,
    attribution_age_s: u64,
}

#[cfg(test)]
#[derive(Debug, Serialize)]
struct GraphCycleJson {
    label: String,
    forward_sum_ms: f64,
    reverse_sum_ms: Option<f64>,
    indep_rtt_sum_ms: Option<f64>,
    closure_error_ms: Option<f64>,
}

enum BorrowedNodeName<'a> {
    Borrowed(&'a str),
    Fallback(u16),
}

impl Serialize for BorrowedNodeName<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Borrowed(s) => serializer.serialize_str(s),
            Self::Fallback(id) => serializer.collect_str(&format_args!("node-{id}")),
        }
    }
}

struct GraphNodeRef<'a> {
    id: u16,
    name: BorrowedNodeName<'a>,
    clock_potential_ms: f64,
}

impl Serialize for GraphNodeRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("GraphNodeJson", 3)?;
        s.serialize_field("id", &self.id)?;
        s.serialize_field("name", &self.name)?;
        s.serialize_field("clock_potential_ms", &self.clock_potential_ms)?;
        s.end()
    }
}

struct GraphNodesSeq<'a> {
    sol: Option<&'a GaugeSolution>,
    node_names: &'a BTreeMap<NodeId, String>,
}

impl Serialize for GraphNodesSeq<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let Some(sol) = self.sol else {
            return serializer.serialize_seq(Some(0))?.end();
        };
        let mut seq = serializer.serialize_seq(Some(sol.node_potentials_ms.len()))?;
        for (&id, &pot) in &sol.node_potentials_ms {
            let name = match self.node_names.get(&id) {
                Some(n) => BorrowedNodeName::Borrowed(n.as_str()),
                None => BorrowedNodeName::Fallback(id.get()),
            };
            seq.serialize_element(&GraphNodeRef {
                id: id.get(),
                name,
                clock_potential_ms: pot,
            })?;
        }
        seq.end()
    }
}

struct GraphEdgeRef<'a> {
    k: veer_common::EdgeKey,
    e: &'a crate::gauge::SolvedEdge,
}

impl Serialize for GraphEdgeRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("GraphEdgeJson", 18)?;
        s.serialize_field("src", &self.k.src.get())?;
        s.serialize_field("dst", &self.k.dst.get())?;
        s.serialize_field("delay_ms", &self.e.delay_ms)?;
        s.serialize_field("baseline_delay_ms", &self.e.baseline_delay_ms)?;
        s.serialize_field("p95_delay_ms", &self.e.p95_delay_ms)?;
        s.serialize_field("raw_offset_ms", &self.e.raw_offset_ms)?;
        s.serialize_field("rtt_ms", &self.e.rtt_ms)?;
        s.serialize_field("indep_rtt_ms", &self.e.indep_rtt_ms)?;
        s.serialize_field("jitter_ms", &self.e.jitter_ms)?;
        s.serialize_field("loss_ratio", &self.e.loss_long)?;
        s.serialize_field("loss_short_ratio", &self.e.loss_short)?;
        s.serialize_field("capacity_mbps", &self.e.capacity_mbps)?;
        s.serialize_field("residual_mbps", &self.e.residual_mbps)?;
        s.serialize_field("effective_mtu", &self.e.effective_mtu)?;
        s.serialize_field("mtu_verified", &self.e.mtu_verified)?;
        s.serialize_field("link_down", &self.e.link_down)?;
        s.serialize_field("attribution_valid", &self.e.attribution_valid)?;
        s.serialize_field("attribution_age_s", &self.e.attribution_age_s)?;
        s.end()
    }
}

struct GraphEdgesSeq<'a>(Option<&'a GaugeSolution>);

impl Serialize for GraphEdgesSeq<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let Some(sol) = self.0 else {
            return serializer.serialize_seq(Some(0))?.end();
        };
        let mut seq = serializer.serialize_seq(Some(sol.edges.len()))?;
        for (&k, e) in &sol.edges {
            seq.serialize_element(&GraphEdgeRef { k, e })?;
        }
        seq.end()
    }
}

struct GraphCycleRef<'a>(&'a crate::gauge::CycleReport);

impl Serialize for GraphCycleRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("GraphCycleJson", 5)?;
        s.serialize_field("label", self.0.label.as_str())?;
        s.serialize_field("forward_sum_ms", &self.0.forward_sum_ms)?;
        s.serialize_field("reverse_sum_ms", &self.0.reverse_sum_ms)?;
        s.serialize_field("indep_rtt_sum_ms", &self.0.indep_rtt_sum_ms)?;
        s.serialize_field("closure_error_ms", &self.0.closure_error_ms)?;
        s.end()
    }
}

struct GraphCyclesSeq<'a>(Option<&'a GaugeSolution>);

impl Serialize for GraphCyclesSeq<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let Some(sol) = self.0 else {
            return serializer.serialize_seq(Some(0))?.end();
        };
        let mut seq = serializer.serialize_seq(Some(sol.cycles.len()))?;
        for c in &sol.cycles {
            seq.serialize_element(&GraphCycleRef(c))?;
        }
        seq.end()
    }
}

struct GraphJsonRef<'a> {
    snap: &'a TelemetrySnapshot,
    rss_bytes: u64,
}

impl Serialize for GraphJsonRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let sol = self.snap.solution.as_deref();
        let fields = if self.snap.transports.is_empty() {
            11
        } else {
            12
        };
        let mut s = serializer.serialize_struct("GraphJson", fields)?;
        s.serialize_field("node_id", &self.snap.node_id)?;
        s.serialize_field("node_name", self.snap.node_name.as_str())?;
        s.serialize_field("boot_epoch", &self.snap.boot_epoch)?;
        s.serialize_field("rss_bytes", &self.rss_bytes)?;
        s.serialize_field("anchor_node", &sol.map(|x| x.anchor_node.get()))?;
        s.serialize_field(
            "negative_cycle",
            &sol.is_some_and(|x| x.negative_cycle_detected),
        )?;
        s.serialize_field(
            "gauge_inconsistency_ms",
            &sol.map_or(0.0, |x| x.gauge_inconsistency_ms),
        )?;
        s.serialize_field(
            "gauge_inconsistent",
            &sol.is_some_and(|x| x.gauge_inconsistent),
        )?;
        s.serialize_field(
            "nodes",
            &GraphNodesSeq {
                sol,
                node_names: &self.snap.node_names,
            },
        )?;
        s.serialize_field("edges", &GraphEdgesSeq(sol))?;
        s.serialize_field("cycles", &GraphCyclesSeq(sol))?;
        if !self.snap.transports.is_empty() {
            s.serialize_field("transports", self.snap.transports.as_slice())?;
        }
        s.end()
    }
}

pub fn render_prometheus(snap: &TelemetrySnapshot) -> String {
    render_prometheus_scoped(snap, false)
}

/// P2-6: When `local_edges_only = true`, exports only directed edges incident to `snap.node_id`
/// (reducing cluster-wide Prometheus series from O(N·E) to O(E)).
pub fn render_prometheus_scoped(snap: &TelemetrySnapshot, local_edges_only: bool) -> String {
    render_prometheus_scoped_with_capacity(snap, local_edges_only, 4096)
}

/// O3: Same as `render_prometheus_scoped`, pre-reserving `cap_hint` bytes to avoid repeated
/// `String` doubling reallocations during large `/metrics` renders.
pub fn render_prometheus_scoped_with_capacity(
    snap: &TelemetrySnapshot,
    local_edges_only: bool,
    cap_hint: usize,
) -> String {
    let mut out = String::with_capacity(cap_hint.max(4096));
    render_prometheus_scoped_to(snap, local_edges_only, &mut out);
    out
}

/// O3 Step 2 + Gate W3 P2-15: Streams Prometheus telemetry exposition through dynamic dispatch
/// (`&mut dyn std::fmt::Write`) so `String` and `ChunkRopeWriter` share a single monomorphized
/// code copy while guaranteeing byte-identical output.
pub fn render_prometheus_scoped_to(
    snap: &TelemetrySnapshot,
    local_edges_only: bool,
    out: &mut dyn std::fmt::Write,
) {
    render_prometheus_scoped_to_with_rss(snap, local_edges_only, process_rss_bytes(), out);
}

/// Same as [`render_prometheus_scoped_to`] with an explicit RSS reading (avoids `/proc/self/statm`
/// drift across back-to-back renders in byte-identity tests).
pub fn render_prometheus_scoped_to_with_rss(
    snap: &TelemetrySnapshot,
    local_edges_only: bool,
    rss: u64,
    out: &mut dyn std::fmt::Write,
) {
    let _ = writeln!(
        out,
        "# HELP te_process_rss_bytes Current resident set size in bytes.\n# TYPE te_process_rss_bytes gauge\nte_process_rss_bytes {rss}"
    );
    let _ = writeln!(
        out,
        "# HELP te_auth_failures_total Dropped packets failing per-node BLAKE3 auth.\n# TYPE te_auth_failures_total counter\nte_auth_failures_total {}",
        snap.counters.auth_failures
    );
    let _ = writeln!(
        out,
        "# HELP te_replay_drops_total Dropped replayed probe packets.\n# TYPE te_replay_drops_total counter\nte_replay_drops_total {}",
        snap.counters.replay_drops
    );
    let _ = writeln!(
        out,
        "# HELP te_stale_epoch_drops_total Dropped packets carrying an older boot_epoch.\n# TYPE te_stale_epoch_drops_total counter\nte_stale_epoch_drops_total {}",
        snap.counters.stale_epoch_drops
    );
    let _ = writeln!(
        out,
        "# HELP te_transport_id_mismatch_total Dropped probes whose wire transport ID mismatched the receiving socket.\n# TYPE te_transport_id_mismatch_total counter\nte_transport_id_mismatch_total {}",
        snap.counters.transport_id_mismatch
    );
    let _ = writeln!(
        out,
        "# HELP te_transport_reference_splice_total Gauge reference transport splices and unsplices during primary outages.\n# TYPE te_transport_reference_splice_total counter\nte_transport_reference_splice_total {}",
        snap.counters.reference_splice_total
    );
    let _ = writeln!(
        out,
        "# HELP te_transport_switches_total Committed per-peer outbound transport switches.\n# TYPE te_transport_switches_total counter\nte_transport_switches_total {}",
        snap.counters.transport_switches_total
    );
    let _ = writeln!(
        out,
        "# HELP te_cycle_inconsistency_total Ticks where a directed cycle sum was < -1.0 ms.\n# TYPE te_cycle_inconsistency_total counter\nte_cycle_inconsistency_total {}",
        snap.counters.cycle_inconsistencies
    );
    let _ = writeln!(
        out,
        "# HELP te_cycle_inconsistency_raw_total Ticks with a raw negative 2-cycle (< 0.0 ms) or any negative cycle < -1.0 ms.\n# TYPE te_cycle_inconsistency_raw_total counter\nte_cycle_inconsistency_raw_total {}",
        snap.counters.cycle_inconsistencies_raw
    );

    if !snap.counters.peer_epoch_resets.is_empty() {
        let _ = writeln!(
            out,
            "# HELP te_peer_epoch_resets_total Filter resets triggered by strictly higher peer boot_epoch.\n# TYPE te_peer_epoch_resets_total counter"
        );
        for (peer, count) in &snap.counters.peer_epoch_resets {
            let _ = writeln!(out, "te_peer_epoch_resets_total{{peer=\"{peer}\"}} {count}");
        }
    }
    if !snap.counters.clock_event_resets.is_empty() {
        let _ = writeln!(
            out,
            "# HELP te_clock_event_resets_total Filter resets triggered by local clock-step signatures.\n# TYPE te_clock_event_resets_total counter"
        );
        for (node, count) in &snap.counters.clock_event_resets {
            let _ = writeln!(
                out,
                "te_clock_event_resets_total{{node=\"{node}\"}} {count}"
            );
        }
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
        "# HELP te_adj_effective_mtu Last DF-verified underlay MTU per adjacency (1280 if unverified).\n# TYPE te_adj_effective_mtu gauge"
    );
    for ((peer, iface), mtu) in &snap.counters.adj_effective_mtu {
        let _ = writeln!(
            out,
            "te_adj_effective_mtu{{peer=\"{peer}\",iface=\"{iface}\"}} {mtu}"
        );
    }
    let _ = writeln!(
        out,
        "# HELP te_adj_mtu_verified 1 if effective_mtu has been confirmed by matching DF probe ACK.\n# TYPE te_adj_mtu_verified gauge"
    );
    for ((peer, iface), v) in &snap.counters.adj_mtu_verified {
        let _ = writeln!(
            out,
            "te_adj_mtu_verified{{peer=\"{peer}\",iface=\"{iface}\"}} {}",
            u8::from(*v)
        );
    }

    // Group each Prometheus metric family contiguously (exposition format compliant).
    if let Some(sol) = &snap.solution {
        let _ = writeln!(
            out,
            "# HELP te_node_clock_potential_ms Baseline-anchored clock potential relative to canonical anchor.\n# TYPE te_node_clock_potential_ms gauge"
        );
        for (node, pot) in &sol.node_potentials_ms {
            let _ = writeln!(
                out,
                "te_node_clock_potential_ms{{node=\"{node}\"}} {pot:.3}"
            );
        }

        let edge_keep = |k: &veer_common::EdgeKey| {
            !local_edges_only || k.src.get() == snap.node_id || k.dst.get() == snap.node_id
        };
        let _ = writeln!(out, "# HELP te_edge_delay_ms Gauge-fixed smoothed 1s-min one-way latency in ms.\n# TYPE te_edge_delay_ms gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_delay_ms{{src=\"{}\",dst=\"{}\"}} {:.4}",
                k.src, k.dst, e.delay_ms
            );
        }
        let _ = writeln!(out, "# HELP te_edge_baseline_delay_ms Gauge-fixed lower-envelope baseline latency in ms.\n# TYPE te_edge_baseline_delay_ms gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_baseline_delay_ms{{src=\"{}\",dst=\"{}\"}} {:.4}",
                k.src, k.dst, e.baseline_delay_ms
            );
        }
        let _ = writeln!(out, "# HELP te_edge_p95_delay_ms Gauge-fixed 1s p95 latency in ms.\n# TYPE te_edge_p95_delay_ms gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_p95_delay_ms{{src=\"{}\",dst=\"{}\"}} {:.4}",
                k.src, k.dst, e.p95_delay_ms
            );
        }
        let _ = writeln!(out, "# HELP te_edge_raw_offset_ms Un-gauged raw clock offset + latency in ms.\n# TYPE te_edge_raw_offset_ms gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_raw_offset_ms{{src=\"{}\",dst=\"{}\"}} {:.4}",
                k.src, k.dst, e.raw_offset_ms
            );
        }
        let _ = writeln!(out, "# HELP te_edge_rtt_ms Sum of opposite raw one-way offsets m(u->v)+m(v->u) in ms.\n# TYPE te_edge_rtt_ms gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            if let Some(rtt) = e.rtt_ms {
                let _ = writeln!(
                    out,
                    "te_edge_rtt_ms{{src=\"{}\",dst=\"{}\"}} {rtt:.4}",
                    k.src, k.dst
                );
            }
        }
        let _ = writeln!(out, "# HELP te_edge_indep_rtt_ms Independently measured 4-timestamp RTT in local monotonic domain.\n# TYPE te_edge_indep_rtt_ms gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            if let Some(rtt) = e.indep_rtt_ms {
                let _ = writeln!(
                    out,
                    "te_edge_indep_rtt_ms{{src=\"{}\",dst=\"{}\"}} {rtt:.4}",
                    k.src, k.dst
                );
            }
        }
        let _ = writeln!(out, "# HELP te_edge_loss_ratio Long-window (1000 pkt) one-way loss ratio.\n# TYPE te_edge_loss_ratio gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_loss_ratio{{src=\"{}\",dst=\"{}\"}} {:.6}",
                k.src, k.dst, e.loss_long
            );
        }
        let _ = writeln!(out, "# HELP te_edge_loss_short_ratio Short-window (100 pkt) one-way loss ratio.\n# TYPE te_edge_loss_short_ratio gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_loss_short_ratio{{src=\"{}\",dst=\"{}\"}} {:.6}",
                k.src, k.dst, e.loss_short
            );
        }
        let _ = writeln!(out, "# HELP te_edge_jitter_ms RFC 3550 one-way jitter in ms.\n# TYPE te_edge_jitter_ms gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_jitter_ms{{src=\"{}\",dst=\"{}\"}} {:.4}",
                k.src, k.dst, e.jitter_ms
            );
        }
        let _ = writeln!(out, "# HELP te_edge_capacity_mbps Static link capacity in Mbps.\n# TYPE te_edge_capacity_mbps gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_capacity_mbps{{src=\"{}\",dst=\"{}\"}} {:.2}",
                k.src, k.dst, e.capacity_mbps
            );
        }
        let _ = writeln!(out, "# HELP te_edge_residual_mbps Residual incoming link capacity from netlink IFLA_STATS64 rx_bytes.\n# TYPE te_edge_residual_mbps gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_residual_mbps{{src=\"{}\",dst=\"{}\"}} {:.2}",
                k.src, k.dst, e.residual_mbps
            );
        }
        let _ = writeln!(out, "# HELP te_cycle_sum_ms Directed cycle sum of measured one-way offsets in ms.\n# TYPE te_cycle_sum_ms gauge");
        for c in &sol.cycles {
            let _ = writeln!(
                out,
                "te_cycle_sum_ms{{cycle=\"{}\"}} {:.4}",
                c.label, c.forward_sum_ms
            );
        }
        let _ = writeln!(out, "# HELP te_cycle_rtt_closure_error_ms Independent |(fwd+rev)-sum(4ts_RTT)| error in ms.\n# TYPE te_cycle_rtt_closure_error_ms gauge");
        for c in &sol.cycles {
            if let Some(err) = c.closure_error_ms {
                let _ = writeln!(
                    out,
                    "te_cycle_rtt_closure_error_ms{{cycle=\"{}\"}} {err:.4}",
                    c.label
                );
            }
        }
        let _ = writeln!(
            out,
            "# HELP te_gauge_inconsistency_ms Max residual across quiet WLS gauge constraints in ms.\n# TYPE te_gauge_inconsistency_ms gauge\nte_gauge_inconsistency_ms {:.4}",
            sol.gauge_inconsistency_ms
        );
        let _ = writeln!(
            out,
            "# HELP te_gauge_inconsistent 1 if quiet WLS gauge residual exceeds 2.0 ms.\n# TYPE te_gauge_inconsistent gauge\nte_gauge_inconsistent {}",
            if sol.gauge_inconsistent { 1 } else { 0 }
        );
        let _ = writeln!(out, "# HELP te_edge_attribution_valid 1 if per-direction delay attribution is within validity horizon and consistent.\n# TYPE te_edge_attribution_valid gauge");
        for (k, e) in sol.edges.iter().filter(|(k, _)| edge_keep(k)) {
            let _ = writeln!(
                out,
                "te_edge_attribution_valid{{src=\"{}\",dst=\"{}\"}} {}",
                k.src,
                k.dst,
                if e.attribution_valid { 1 } else { 0 }
            );
        }
    }

    if !snap.transports.is_empty() {
        let _ = writeln!(
            out,
            "# HELP te_transport_delta_ms Clock-free one-way delay delta relative to reference transport in ms.\n# TYPE te_transport_delta_ms gauge"
        );
        for t in &snap.transports {
            if let Some(d) = t.delta_ms_vs_ref {
                let _ = writeln!(
                    out,
                    "te_transport_delta_ms{{peer=\"{}\",transport=\"{}\",iface=\"{}\",underlay=\"{}\"}} {d:.4}",
                    t.peer_id, t.transport_id, t.iface, t.underlay
                );
            }
        }
        let _ = writeln!(
            out,
            "# HELP te_transport_jitter_ms Per-transport RFC 3550 one-way jitter in ms.\n# TYPE te_transport_jitter_ms gauge"
        );
        for t in &snap.transports {
            let _ = writeln!(
                out,
                "te_transport_jitter_ms{{peer=\"{}\",transport=\"{}\",iface=\"{}\",underlay=\"{}\"}} {:.4}",
                t.peer_id, t.transport_id, t.iface, t.underlay, t.jitter_ms
            );
        }
        let _ = writeln!(
            out,
            "# HELP te_transport_loss_short_ratio Per-transport short-window one-way loss ratio.\n# TYPE te_transport_loss_short_ratio gauge"
        );
        for t in &snap.transports {
            let _ = writeln!(
                out,
                "te_transport_loss_short_ratio{{peer=\"{}\",transport=\"{}\",iface=\"{}\",underlay=\"{}\"}} {:.6}",
                t.peer_id, t.transport_id, t.iface, t.underlay, t.loss_short
            );
        }
        let _ = writeln!(
            out,
            "# HELP te_transport_asymmetry_divergence_ms Exact clock-free asymmetry divergence (target^ref - target^k) in ms.\n# TYPE te_transport_asymmetry_divergence_ms gauge"
        );
        for t in &snap.transports {
            if let Some(div) = t.asymmetry_divergence_ms {
                let _ = writeln!(
                    out,
                    "te_transport_asymmetry_divergence_ms{{peer=\"{}\",transport=\"{}\",iface=\"{}\",underlay=\"{}\"}} {div:.4}",
                    t.peer_id, t.transport_id, t.iface, t.underlay
                );
            }
        }
        let _ = writeln!(
            out,
            "# HELP te_transport_active 1 if this transport is the active outbound selection for the peer.\n# TYPE te_transport_active gauge"
        );
        for t in &snap.transports {
            let _ = writeln!(
                out,
                "te_transport_active{{peer=\"{}\",transport=\"{}\",iface=\"{}\",underlay=\"{}\"}} {}",
                t.peer_id,
                t.transport_id,
                t.iface,
                t.underlay,
                u8::from(t.active_outbound)
            );
        }
        let _ = writeln!(
            out,
            "# HELP te_transport_link_down 1 if this transport is down (silent or carrier down).\n# TYPE te_transport_link_down gauge"
        );
        for t in &snap.transports {
            let _ = writeln!(
                out,
                "te_transport_link_down{{peer=\"{}\",transport=\"{}\",iface=\"{}\",underlay=\"{}\"}} {}",
                t.peer_id,
                t.transport_id,
                t.iface,
                t.underlay,
                u8::from(t.link_down || t.iface_down)
            );
        }
    }
}

/// Streams `/v1/graph` JSON directly from `snap` into any `std::io::Write` sink without
/// allocating intermediate `Vec`s or a single contiguous buffer (`v0.7.0` peak `VmHWM` fix).
pub fn render_graph_json_to<W: std::io::Write>(
    snap: &TelemetrySnapshot,
    out: &mut W,
) -> std::io::Result<()> {
    let g = GraphJsonRef {
        snap,
        rss_bytes: process_rss_bytes(),
    };
    serde_json::to_writer(out, &g).map_err(std::io::Error::other)
}

pub fn render_graph_json(snap: &TelemetrySnapshot) -> String {
    let edge_cap = snap.solution.as_ref().map_or(0, |s| s.edges.len());
    let est_bytes = edge_cap.saturating_mul(384).saturating_add(4096);
    let mut buf = Vec::with_capacity(est_bytes);
    if render_graph_json_to(snap, &mut buf).is_ok() {
        String::from_utf8(buf).unwrap_or_else(|_| "{}".to_string())
    } else {
        "{}".to_string()
    }
}

pub async fn serve_http(
    listener: TcpListener,
    state: Arc<RwLock<TelemetrySnapshot>>,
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
            let read_res =
                tokio::time::timeout(Duration::from_millis(500), stream.read(&mut req)).await;
            let Ok(Ok(n)) = read_res else { return };
            if n == 0 {
                return;
            }
            let first_line = std::str::from_utf8(&req[..n])
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let raw_path = parts.next().unwrap_or("/");
            let path = raw_path.split('?').next().unwrap_or("/");
            if method != "GET" && method != "HEAD" {
                let _ = stream
                    .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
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
                _ => (
                    "404 Not Found",
                    "text/plain; charset=utf-8",
                    "not found\n".to_string(),
                ),
            };
            let hdr = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_millis(500), async {
                let _ = stream.write_all(hdr.as_bytes()).await;
                if method == "GET" {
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

    #[test]
    fn transport_metrics_omitted_when_empty_and_rendered_when_present() {
        let mut snap = TelemetrySnapshot {
            node_id: 1,
            node_name: "a".to_string(),
            boot_epoch: 1,
            ..Default::default()
        };
        let prom0 = render_prometheus(&snap);
        assert!(prom0.contains("te_transport_id_mismatch_total 0"));
        assert!(!prom0.contains("te_transport_delta_ms"));
        let g0 = render_graph_json(&snap);
        assert!(!g0.contains("\"transports\""));

        snap.counters.transport_id_mismatch = 2;
        snap.transports.push(TransportMetricSnapshot {
            peer_id: 2,
            peer_name: "b".to_string(),
            transport_id: 2,
            transport_name: "v6".to_string(),
            iface: "wg-b-6".to_string(),
            underlay: "ipv6".to_string(),
            is_reference: false,
            active_outbound: false,
            delta_ms_vs_ref: Some(-4.5),
            jitter_ms: 0.3,
            loss_short: 0.0,
            loss_long: 0.0,
            indep_rtt_ms: Some(36.0),
            asymmetry_divergence_ms: Some(2.5),
            effective_mtu: 1400,
            mtu_verified: true,
            rx_mbps: 12.5,
            link_down: false,
            iface_down: false,
            peer_reported_active_tx: 1,
            mismatch_fallback: false,
        });
        let prom1 = render_prometheus(&snap);
        assert!(prom1.contains("te_transport_id_mismatch_total 2"));
        assert!(prom1.contains("te_transport_delta_ms{peer=\"2\",transport=\"2\",iface=\"wg-b-6\",underlay=\"ipv6\"} -4.5000"));
        assert!(prom1.contains("te_transport_asymmetry_divergence_ms{peer=\"2\",transport=\"2\",iface=\"wg-b-6\",underlay=\"ipv6\"} 2.5000"));
        let g1 = render_graph_json(&snap);
        assert!(g1.contains("\"transports\""));
        assert!(g1.contains("\"wg-b-6\""));
    }

    #[test]
    fn streaming_graph_json_matches_owned_struct_byte_for_byte() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut node_potentials_ms = BTreeMap::new();
        node_potentials_ms.insert(n1, 0.0);
        node_potentials_ms.insert(n2, 1.25);
        let mut edges = BTreeMap::new();
        edges.insert(
            veer_common::EdgeKey::new(n1, n2),
            crate::gauge::SolvedEdge {
                delay_ms: 12.5,
                baseline_delay_ms: 10.0,
                p95_delay_ms: 15.0,
                raw_offset_ms: 13.75,
                rtt_ms: Some(25.0),
                indep_rtt_ms: Some(24.9),
                jitter_ms: 0.4,
                loss_long: 0.01,
                loss_short: 0.02,
                capacity_mbps: 1000.0,
                residual_mbps: 900.0,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: false,
                attribution_valid: true,
                attribution_age_s: 5,
            },
        );
        let sol = GaugeSolution {
            anchor_node: n1,
            node_potentials_ms,
            edges,
            cycles: vec![crate::gauge::CycleReport {
                label: "1-2-1".to_string(),
                nodes: vec![n1, n2],
                forward_sum_ms: 12.5,
                reverse_sum_ms: Some(12.5),
                indep_rtt_sum_ms: Some(24.9),
                closure_error_ms: Some(0.1),
            }],
            negative_cycle_detected: false,
            negative_cycle_raw_detected: false,
            negative_cycles: Vec::new(),
            scoped_negative_cycle_nodes: None,
            robust_downweighted_pairs: 0,
            gauge_inconsistency_ms: 0.15,
            gauge_inconsistent: false,
        };
        let mut node_names = BTreeMap::new();
        node_names.insert(n1, "alpha".to_string());
        // Leave n2 absent to cover BorrowedNodeName::Fallback.
        let snap = TelemetrySnapshot {
            node_id: 1,
            node_name: "alpha".to_string(),
            boot_epoch: 42,
            node_names,
            solution: Some(Arc::new(sol.clone())),
            counters: Counters::default(),
            transports: Vec::new(),
        };
        let rss = 123_456u64;
        let streamed = serde_json::to_string(&GraphJsonRef {
            snap: &snap,
            rss_bytes: rss,
        })
        .unwrap();
        let owned = serde_json::to_string(&GraphJson {
            node_id: snap.node_id,
            node_name: snap.node_name.clone(),
            boot_epoch: snap.boot_epoch,
            rss_bytes: rss,
            anchor_node: Some(sol.anchor_node.get()),
            negative_cycle: sol.negative_cycle_detected,
            gauge_inconsistency_ms: sol.gauge_inconsistency_ms,
            gauge_inconsistent: sol.gauge_inconsistent,
            nodes: vec![
                GraphNodeJson {
                    id: 1,
                    name: "alpha".to_string(),
                    clock_potential_ms: 0.0,
                },
                GraphNodeJson {
                    id: 2,
                    name: "node-2".to_string(),
                    clock_potential_ms: 1.25,
                },
            ],
            edges: vec![GraphEdgeJson {
                src: 1,
                dst: 2,
                delay_ms: 12.5,
                baseline_delay_ms: 10.0,
                p95_delay_ms: 15.0,
                raw_offset_ms: 13.75,
                rtt_ms: Some(25.0),
                indep_rtt_ms: Some(24.9),
                jitter_ms: 0.4,
                loss_ratio: 0.01,
                loss_short_ratio: 0.02,
                capacity_mbps: 1000.0,
                residual_mbps: 900.0,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: false,
                attribution_valid: true,
                attribution_age_s: 5,
            }],
            cycles: vec![GraphCycleJson {
                label: "1-2-1".to_string(),
                forward_sum_ms: 12.5,
                reverse_sum_ms: Some(12.5),
                indep_rtt_sum_ms: Some(24.9),
                closure_error_ms: Some(0.1),
            }],
            transports: Vec::new(),
        })
        .unwrap();
        assert_eq!(streamed, owned);
    }
}
