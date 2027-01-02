// SPDX-License-Identifier: MIT OR Apache-2.0
//! Config-driven flood database capacities and static pre-flight scale assessment.
//!
//! Shared by `veerd` (startup & `--check-config`), `te-probe`, and `veerctl` (`doctor` & `estimate`)
//! so capacity limits and warnings stay identical across every binary.

use crate::identity::{IdentityMode, WireEpochMode};
use crate::policy::{AgentConfig, ObjectiveKind};
use crate::wire_size::{
    edge_attr_origination_wire_bytes, edge_transport_origination_wire_bytes, flex_algo_wire_bytes,
    lsa_origination_wire_bytes, mtu_ack_wire_bytes, mtu_probe_wire_bytes, probe_wire_bytes,
    sbfd_wire_bytes, v3_edge_attr_origination_wire_bytes, v3_edge_transport_origination_wire_bytes,
    v3_flex_algo_wire_bytes, v3_metric_lsa_origination_wire_bytes, v3_mtu_ack_wire_bytes,
    v3_probe_wire_bytes, SRV6_USID_OVERHEAD, WG_OVERHEAD_IPV4, WG_OVERHEAD_IPV6,
};
use serde::Serialize;
use std::collections::BTreeSet;

/// Upper bound on `FloodDb` edge-key capacity (`EdgeTransport`, `EdgeAttr`, `WgObserve`).
pub const MAX_FLOOD_EDGE_KEYS: usize = 8192;
/// Default `LsaDb` origin limit when `probe.max_nodes` is unset (matches v0.4.1 `MAX_LSA_ORIGINS`).
pub const DEFAULT_MAX_LSA_ORIGINS: usize = 256;
/// Maximum S-BFD fwmark rule slots (`500..=798`, `runtime.rs:998,1014,1021`).
pub const MAX_SBFD_RULE_SLOTS: usize = 299;
/// Conservative fixed file-descriptor baseline for a `veerd` process (stdio, epoll, netlink, HTTP, timers).
pub const DEFAULT_FIXED_FDS: usize = 32;
/// Default packaged systemd `LimitNOFILE=256` (`packaging/systemd/veerd.service`).
pub const DEFAULT_SYSTEMD_NOFILE: usize = 256;

/// Startup notice for a `probe.max_nodes` above the `LsaDb` origin cap, which it cannot raise.
pub fn max_nodes_over_lsa_cap_warning(max_nodes: Option<u16>) -> Option<String> {
    let cap = DEFAULT_MAX_LSA_ORIGINS;
    let n = max_nodes.filter(|&n| usize::from(n) > cap)?;
    Some(format!(
        "probe.max_nodes = {n} does not raise LSA capacity: veerd keeps link state for at most {cap} remote origins. \
         Values above {cap} will be rejected in a later minor release; set it to {cap} or less, or remove it."
    ))
}

/// Derived bounded capacities for all six control-plane flood databases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FloodCapacities {
    pub lsa_origins: usize,
    pub edge_keys: usize,
    pub flex_adverts: usize,
    pub wg_observe: usize,
    pub wg_punch: usize,
}

impl FloodCapacities {
    /// Derives flood DB limits from optional `probe.max_nodes`.
    /// When `max_nodes` is `None`, `n_eff = 256` and every cap is `>= v0.4.1` defaults.
    pub fn derive(max_nodes: Option<u16>) -> Self {
        let n_eff = max_nodes
            .map(usize::from)
            .unwrap_or(DEFAULT_MAX_LSA_ORIGINS);
        let directed = n_eff.saturating_mul(n_eff.saturating_sub(1));
        Self {
            lsa_origins: n_eff.clamp(2, DEFAULT_MAX_LSA_ORIGINS),
            edge_keys: directed.clamp(64, MAX_FLOOD_EDGE_KEYS),
            flex_adverts: n_eff.saturating_mul(16).clamp(64, 4096),
            wg_observe: directed.clamp(64, 8192),
            wg_punch: (directed / 2).clamp(64, 2048),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScaleSeverity {
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScaleFinding {
    pub id: &'static str,
    pub severity: ScaleSeverity,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScaleSummary {
    pub estimated_nodes: usize,
    pub assumed_full_mesh: bool,
    pub capacities: FloodCapacities,
    pub estimated_prometheus_series: usize,
    pub estimated_state_bytes: usize,
    pub estimated_fds: usize,
    pub fd_limit: usize,
    pub sbfd_rule_tables: usize,
    pub estimated_monthly_tx_gb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScaleReport {
    pub summary: ScaleSummary,
    pub findings: Vec<ScaleFinding>,
}

/// Counts distinct S-BFD probe routing tables referenced by `DisjointPair` policies
/// that have `fast_probe_dst` configured (each requires one fwmark rule in `500..=798`).
pub fn count_sbfd_rule_tables(cfg: &AgentConfig) -> usize {
    let mut tables = BTreeSet::new();
    for p in &cfg.policies {
        if p.objective == ObjectiveKind::DisjointPair && p.fast_probe_dst.is_some() {
            if let Some(pt) = p.primary_probe_table {
                tables.insert(pt);
            }
            if let Some(bt) = p.backup_probe_table {
                tables.insert(bt);
            }
        }
    }
    tables.len()
}

/// Estimates steady-state Prometheus time-series count for a node in an `n_est`-node mesh.
/// Pinned against actual `render_prometheus_scoped` + `render_metrics_only` output by
/// `prometheus_series_count_matches_estimate`.
#[allow(clippy::too_many_arguments)]
pub fn estimate_prometheus_series(
    n_est: usize,
    degree: usize,
    total_transports: usize,
    multi_adj_transports: usize,
    policies: usize,
    sbfd_policies: usize,
    flex_algos: usize,
    local_edges_only: bool,
) -> usize {
    estimate_prometheus_series_with_cycles(
        n_est,
        degree,
        total_transports,
        multi_adj_transports,
        policies,
        sbfd_policies,
        flex_algos,
        16,
        local_edges_only,
    )
}

/// Exact Prometheus series formula parameterized by active cycle count (`<= 16`).
#[allow(clippy::too_many_arguments)]
pub fn estimate_prometheus_series_with_cycles(
    n_est: usize,
    degree: usize,
    total_transports: usize,
    multi_adj_transports: usize,
    policies: usize,
    sbfd_policies: usize,
    flex_algos: usize,
    cycles: usize,
    local_edges_only: bool,
) -> usize {
    // Includes the always-rendered `te_ebpf_sid_filter_degraded` state gauge.
    const S_FIXED: usize = 39;
    const S_NEW_V05: usize = 139;
    /// O5 (`v0.6.0`): `te_identity_verify_total` (5) + `te_identity_verify_us_total` (1) + `te_wire_epoch` (2).
    const S_NEW_V06_IDENTITY: usize = 8;
    /// W5 (`v0.7.0` Wave 1 PR 2 + PR 3b):
    /// PR 2 (7): `te_identity_verify_total{result="ingress_damped"}` (1),
    /// `te_identity_registry_generation` (1), `te_identity_registry_reloads_total` (3),
    /// `te_probe_adaptive_pin_flaps_total` (1), `te_structure_csnp_requests_total` (1).
    /// PR 3b (5): `te_sbfd_reflector_multi_replies_total` (1),
    /// `te_sbfd_reply_first_leg_total{legacy|primary|backup}` (3),
    /// `te_sbfd_late_arm_failovers_total` (1).
    const S_NEW_V07_W1: usize = 12;
    /// W2 PR 5 (`v0.7.0` Track A `veer-pqk/1`, 10 constant-cardinality series):
    /// `te_wg_pq_psk_state{pq|degraded_zero}` (2),
    /// `te_wg_pq_rotations_total{ok|nack|timeout|bad_auth|external_writer}` (5),
    /// `te_wg_pq_ladder_steps_total{prev|zero}` (2),
    /// `te_wg_pq_kem_us_total` (1).
    const S_NEW_V07_W2_PR5: usize = 10;
    /// W2 PR 6 (`v0.7.0` 0-byte PQ pair-MAC, 3 constant-cardinality series):
    /// `te_identity_pair_mac_total{key="pq_cur|pq_prev|classic"}` (3).
    const S_NEW_V07_W2_PR6: usize = 3;
    /// W3 PR 7 (`v0.7.0` H18 256-slot OIF stats, 1 constant-cardinality series):
    /// `te_ebpf_oif_slots_assigned` (1).
    const S_NEW_V07_W3_PR7: usize = 1;
    /// W3 PR 8 (`v0.7.0` H12/H13/H14/H20 gauge & CSPF hardening, 4 constant-cardinality series):
    /// `te_gauge_robust_downweighted_pairs` (1), `te_cspf_self_load_compensated_edges` (1),
    /// `te_gauge_scoped_freeze_policies` (1), `te_cspf_confirm_set_installs_total` (1).
    const S_NEW_V07_W3_PR8: usize = 4;
    /// W3 PR 8b (`v0.7.0` H15 relay memo + H16 reflector recvmmsg/sendmmsg, 3 constant-cardinality series):
    /// `te_relay_memo_total{result="hit|miss"}` (2), `te_sbfd_reflector_batches_total` (1).
    const S_NEW_V07_W3_PR8B: usize = 3;
    /// W4 PR 10 (`v0.7.0` Track B Route C L2 E-Line, 7 constant-cardinality series; 40/40 budget total):
    /// `te_l2_pw_state{state="up|degraded|down"}` (3),
    /// `te_l2_pw_installs_total{result="ok|verify_fail|reverted"}` (3),
    /// `te_l2_pw_dropped_max_frame_total` (1).
    const S_NEW_V07_W4_PR10: usize = 7;
    /// Round 3 switch timing histograms: two families with 12 buckets, `+Inf`, sum and count.
    const S_NEW_V09_R3_SWITCH_TIMING: usize = 30;
    const K_EDGE: usize = 12;
    const K_POL: usize = 6;
    const K_SBFD: usize = 11;
    let e_exp = if local_edges_only {
        degree.saturating_mul(2)
    } else {
        n_est.saturating_mul(n_est.saturating_sub(1))
    };
    let flex_series = if flex_algos > 0 {
        1 + 8usize.saturating_mul(flex_algos)
    } else {
        0
    };
    S_FIXED
        + n_est
        + K_EDGE.saturating_mul(e_exp)
        + 3usize.saturating_mul(total_transports)
        + 6usize.saturating_mul(multi_adj_transports)
        + 2usize.saturating_mul(cycles)
        + K_POL.saturating_mul(policies)
        + K_SBFD.saturating_mul(sbfd_policies)
        + flex_series
        + S_NEW_V05
        + S_NEW_V06_IDENTITY
        + S_NEW_V07_W1
        + S_NEW_V07_W2_PR5
        + S_NEW_V07_W2_PR6
        + S_NEW_V07_W3_PR7
        + S_NEW_V07_W3_PR8
        + S_NEW_V07_W3_PR8B
        + S_NEW_V07_W4_PR10
        + S_NEW_V09_R3_SWITCH_TIMING
}

/// Breakdown of steady-state and peak control-plane heap footprint (bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StateBytes {
    pub steady: usize,
    pub render_peak: usize,
    pub tick_peak: usize,
}

/// Estimates control-plane heap footprint including 24-hour aged telemetry structures
/// (`BaselineWindow` 1,440 buckets per transport, `PairClockState` 24-hour RTT buckets per pair,
/// per-transport RX buffers, and transient `/metrics` render copies).
pub fn estimate_state_bytes_aged(
    n_est: usize,
    degree: usize,
    total_transports: usize,
    multi_adj_count: usize,
    has_flex: bool,
    local_edges_only: bool,
    aged: bool,
) -> StateBytes {
    let n_o = n_est.saturating_sub(1);
    let e_total = n_est.saturating_mul(n_est.saturating_sub(1));
    let pairs = e_total / 2;
    let k_tx = if multi_adj_count > 0 {
        n_o.saturating_mul(multi_adj_count)
    } else {
        0
    };
    let k_attr = if has_flex {
        n_o.saturating_mul(degree)
    } else {
        0
    };
    let e_prom = if local_edges_only {
        degree.saturating_mul(2)
    } else {
        e_total
    };
    let flood_and_graph = n_o
        .saturating_mul(degree)
        .saturating_mul(112)
        .saturating_add(k_tx.saturating_mul(270))
        .saturating_add(k_attr.saturating_mul(140))
        .saturating_add(e_total.saturating_mul(400));
    // Post-O4 per-transport 24h BaselineWindow (16 B MinBucket * exact 1,440 cap = 22.5 KiB + stats ~1.5 KiB).
    let incoming_per_tx = if aged { 24 * 1024 } else { 4 * 1024 };
    let incoming_bytes = total_transports.saturating_mul(incoming_per_tx);
    // Post-O4 inline PairClockState ([i64; 24] ring + metadata, zero heap allocs ~256 B/pair) + NodeClockModel.
    let gauge_bytes = if aged {
        pairs
            .saturating_mul(256)
            .saturating_add(n_est.saturating_mul(1024))
    } else {
        pairs
            .saturating_mul(256)
            .saturating_add(n_est.saturating_mul(256))
    };
    // Post-O4 MTU-sized per-transport RX buffer (~1,500 B default for WG 1420).
    let rx_buf_bytes = total_transports.saturating_mul(1_500);
    let steady = flood_and_graph
        .saturating_add(incoming_bytes)
        .saturating_add(gauge_bytes)
        .saturating_add(rx_buf_bytes);
    // Post-O3 pre-sized `Arc<String>` `/metrics` render (drops stale slot before render, ~1.15x single copy).
    let prom_render = e_prom.saturating_mul(660);
    let render_peak = steady.saturating_add(prom_render.saturating_add(prom_render / 4));
    let tick_peak = steady.saturating_add(e_total.saturating_mul(400));
    StateBytes {
        steady,
        render_peak,
        tick_peak,
    }
}

/// Estimates steady-state control-plane heap footprint (bytes) including transient `/metrics` render.
pub fn estimate_state_bytes(
    n_est: usize,
    degree: usize,
    multi_adj_count: usize,
    has_flex: bool,
    local_edges_only: bool,
) -> usize {
    estimate_state_bytes_aged(
        n_est,
        degree,
        degree.saturating_add(multi_adj_count),
        multi_adj_count,
        has_flex,
        local_edges_only,
        true,
    )
    .render_peak
}

/// Quick baseline per-node monthly TX estimate (decimal GB, 30-day month) using current config parameters.
pub fn estimate_monthly_tx_gb_baseline(cfg: &AgentConfig, n_est: usize) -> f64 {
    let d = cfg.probe.adjacencies.len();
    if d == 0 {
        return 0.0;
    }
    let mut total_tx_count = 0usize;
    let mut multi_adj = 0usize;
    let mut sum_multi_t = 0usize;
    let mut ipv6_tx = 0usize;
    let mut mtu_sum = 0usize;
    for adj in &cfg.probe.adjacencies {
        let r = adj.resolved_transports();
        total_tx_count += r.len();
        if adj.has_extra_transports() {
            multi_adj += 1;
            sum_multi_t += r.len();
        }
        for tx in &r {
            if tx.underlay == crate::config::UnderlayFamily::Ipv6 {
                ipv6_tx += 1;
            }
            mtu_sum += tx.configured_mtu as usize;
        }
    }
    let avg_u = if total_tx_count > 0 && ipv6_tx * 2 > total_tx_count {
        WG_OVERHEAD_IPV6
    } else {
        WG_OVERHEAD_IPV4
    };
    let is_v3 =
        cfg.identity.mode != IdentityMode::Off && cfg.identity.wire_epoch != WireEpochMode::V2;
    let avg_mtu = mtu_sum.checked_div(total_tx_count).unwrap_or(1420);
    let pps = 1000.0 / (cfg.probe.probe_interval_ms.max(1) as f64);
    let probe_w = if is_v3 {
        v3_probe_wire_bytes(avg_u)
    } else {
        probe_wire_bytes(avg_u)
    };
    let b_probe = (total_tx_count as f64) * pps * (probe_w as f64) * 8.0;
    let mtu_interval = cfg.probe.mtu_interval_s.max(10) as f64;
    let mtu_ack_w = if is_v3 {
        v3_mtu_ack_wire_bytes(avg_u)
    } else {
        mtu_ack_wire_bytes(avg_u)
    };
    let b_mtu =
        (total_tx_count as f64) * ((mtu_probe_wire_bytes(avg_mtu, avg_u) + mtu_ack_w) as f64) * 8.0
            / mtu_interval;

    let refresh_s = cfg
        .lsa_full_refresh_s
        .min((cfg.probe.lsa_ttl_s / 2).max(1))
        .max(1) as f64;
    let r_lsa = 1.0 / refresh_s;
    // In veer/v3 the steady-state link metrics travel in `MetricLsa`, which `veerd` re-sends every
    // `metric_refresh_s`; `EdgeTransport` stays on the LSA refresh.
    let r_metric = if is_v3 {
        1.0 / (cfg.metric_refresh_s.max(1) as f64)
    } else {
        r_lsa
    };
    let c_copies = match cfg.relay_mode {
        crate::policy::RelayMode::Blind => {
            (n_est
                .saturating_mul(d)
                .saturating_sub(n_est.saturating_sub(1))) as f64
        }
        crate::policy::RelayMode::Demand => {
            let rho = (cfg.relay_rho as usize).min(d.saturating_sub(1));
            (d.saturating_add(d.saturating_mul(rho))) as f64
        }
    };
    let lsa_w = if is_v3 {
        v3_metric_lsa_origination_wire_bytes(d, avg_u)
    } else {
        lsa_origination_wire_bytes(d, avg_u)
    };
    let b_lsa = c_copies * (lsa_w as f64) * r_metric * 8.0;

    let b_tx = if let Some(avg_raw) = sum_multi_t.checked_div(multi_adj) {
        let avg_t = avg_raw.clamp(2, 4);
        let tx_w = if is_v3 {
            v3_edge_transport_origination_wire_bytes(multi_adj, avg_t, avg_u)
        } else {
            edge_transport_origination_wire_bytes(multi_adj, avg_t, avg_u)
        };
        c_copies * (tx_w as f64) * r_lsa * 8.0
    } else {
        0.0
    };
    let b_flex = if !cfg.flex_algos.is_empty() {
        let k = cfg.flex_algos.len() as f64;
        let avg_srlg = cfg
            .probe
            .adjacencies
            .iter()
            .map(|a| a.srlg_ids.len())
            .sum::<usize>()
            / d;
        let attr_w = if is_v3 {
            v3_edge_attr_origination_wire_bytes(d, avg_srlg, avg_u)
        } else {
            edge_attr_origination_wire_bytes(d, avg_srlg, avg_u)
        };
        let fa_w = if is_v3 {
            v3_flex_algo_wire_bytes(avg_u)
        } else {
            flex_algo_wire_bytes(avg_u)
        };
        c_copies * (attr_w as f64) * 8.0 / 30.0 + k * c_copies * (fa_w as f64) * 8.0 / 15.0
    } else {
        0.0
    };
    let sbfd_p = cfg
        .policies
        .iter()
        .filter(|p| p.objective == ObjectiveKind::DisjointPair && p.fast_probe_dst.is_some())
        .count() as f64;
    // `sbfd_p` counts this node's own sessions, so the result is already per node: in a mesh where
    // every node runs as many, the hops a node serves for others equal the hops others serve for it.
    let b_sbfd = if sbfd_p > 0.0 {
        // Gate W1 P2-17: separate S-BFD probe factor (1.0 primary + 0.2 backup = 1.2) and
        // multi-path reflector reply factor (1.0 primary + 0.2 * 3 backup copies = 1.6).
        let f_pps = 1000.0 / (cfg.fast_probe_interval_ms.max(1) as f64);
        let w = sbfd_wire_bytes(SRV6_USID_OVERHEAD, avg_u) as f64;
        sbfd_p * f_pps * (1.2 + 1.6) * w * 8.0
    } else {
        0.0
    };

    let total_bps = b_probe + b_mtu + b_lsa + b_tx + b_flex + b_sbfd;
    total_bps / 8.0 * 86_400.0 * 30.0 / 1e9
}

/// Estimates mesh hop diameter for `N_est > 256` (`W5 #9`, `L16`):
/// `D_est = ceil(ln N / ln max(d - 1, 2)) + 1`.
pub fn estimated_mesh_diameter(n_est: usize, degree: usize) -> u8 {
    if n_est <= 1 {
        return 0;
    }
    let eff_d = degree.saturating_sub(1).max(2) as f64;
    let d_est = ((n_est as f64).ln() / eff_d.ln()).ceil().max(1.0) as u64 + 1;
    d_est.min(u8::MAX as u64) as u8
}

/// Runs pure static scale-headroom assessment using the default packaged `LimitNOFILE=256`.
pub fn assess(cfg: &AgentConfig) -> ScaleReport {
    assess_with_fd_limit(cfg, DEFAULT_SYSTEMD_NOFILE)
}

/// Runs pure static scale-headroom assessment against an explicit file-descriptor limit.
pub fn assess_with_fd_limit(cfg: &AgentConfig, fd_limit: usize) -> ScaleReport {
    let caps = FloodCapacities::derive(cfg.probe.max_nodes);
    let d = cfg.probe.adjacencies.len();
    let (n_est, assumed_full_mesh) = match cfg.probe.max_nodes {
        Some(mn) => (mn as usize, false),
        None => (d.saturating_add(1).max(2), true),
    };
    let n_remote = n_est.saturating_sub(1);
    let total_transports: usize = cfg
        .probe
        .adjacencies
        .iter()
        .map(|a| a.resolved_transports().len())
        .sum();
    let multi_adj_count = cfg
        .probe
        .adjacencies
        .iter()
        .filter(|a| a.has_extra_transports())
        .count();
    let multi_adj_transports: usize = cfg
        .probe
        .adjacencies
        .iter()
        .filter(|a| a.has_extra_transports())
        .map(|a| a.resolved_transports().len())
        .sum();
    let sbfd_policies = cfg
        .policies
        .iter()
        .filter(|p| p.objective == ObjectiveKind::DisjointPair && p.fast_probe_dst.is_some())
        .count();
    let sbfd_rule_tables = count_sbfd_rule_tables(cfg);
    let estimated_fds = total_transports.saturating_add(DEFAULT_FIXED_FDS);
    let estimated_prometheus_series = estimate_prometheus_series(
        n_est,
        d,
        total_transports,
        multi_adj_transports,
        cfg.policies.len(),
        sbfd_policies,
        cfg.flex_algos.len(),
        cfg.prometheus_local_edges_only,
    );
    let estimated_state_bytes = estimate_state_bytes_aged(
        n_est,
        d,
        total_transports,
        multi_adj_count,
        !cfg.flex_algos.is_empty(),
        cfg.prometheus_local_edges_only,
        true,
    )
    .render_peak;
    let estimated_monthly_tx_gb = estimate_monthly_tx_gb_baseline(cfg, n_est);

    let mut findings = Vec::new();

    // L3: LsaDb origin headroom (FAIL past the origin cap; WARN at >= 80% of it). The cap is the
    // same in every identity mode: `probe.max_nodes` above it adds no LSA capacity.
    let lsa_pct = (n_remote * 100) / DEFAULT_MAX_LSA_ORIGINS;
    if n_remote > DEFAULT_MAX_LSA_ORIGINS {
        findings.push(ScaleFinding {
            id: "L3",
            severity: ScaleSeverity::Fail,
            detail: format!(
                "LsaDb origin headroom exceeded: {n_remote} remote origins > cap {DEFAULT_MAX_LSA_ORIGINS}"
            ),
            remediation: Some(format!(
                "Set probe.max_nodes to {DEFAULT_MAX_LSA_ORIGINS} or less; veerd keeps link state for at most {DEFAULT_MAX_LSA_ORIGINS} remote origins"
            )),
        });
    } else if lsa_pct >= 80 {
        findings.push(ScaleFinding {
            id: "L3",
            severity: ScaleSeverity::Warn,
            detail: format!(
                "LsaDb origin utilization at {lsa_pct}% of ceiling ({n_remote}/{DEFAULT_MAX_LSA_ORIGINS})"
            ),
            remediation: Some(format!("Keep cluster size below {DEFAULT_MAX_LSA_ORIGINS} origins")),
        });
    }

    // L4: EdgeTransport key headroom (FAIL if exceeding derived cap; WARN at >= 80% of 8192 hard ceiling)
    if multi_adj_count > 0 {
        let est_keys = n_remote.saturating_mul(multi_adj_count);
        let hard_pct = (est_keys * 100) / MAX_FLOOD_EDGE_KEYS;
        if est_keys > caps.edge_keys {
            findings.push(ScaleFinding {
                id: "L4",
                severity: ScaleSeverity::Fail,
                detail: format!(
                    "EdgeTransportDb capacity exceeded: estimated {est_keys} keys > cap {}",
                    caps.edge_keys
                ),
                remediation: Some(
                    "Reduce multi-transport mesh degree or raise probe.max_nodes (max 8192 keys)"
                        .to_string(),
                ),
            });
        } else if hard_pct >= 80 {
            findings.push(ScaleFinding {
                id: "L4",
                severity: ScaleSeverity::Warn,
                detail: format!(
                    "EdgeTransportDb utilization at {hard_pct}% of hard ceiling ({est_keys}/{MAX_FLOOD_EDGE_KEYS})"
                ),
                remediation: Some(
                    "Reduce multi-transport full-mesh degree to stay below 8192 keys".to_string(),
                ),
            });
        }
    }

    // L5: EdgeAttr key headroom when flex_algos configured
    if !cfg.flex_algos.is_empty() && d > 0 {
        let est_attr_keys = n_remote.saturating_mul(d);
        let hard_pct = (est_attr_keys * 100) / MAX_FLOOD_EDGE_KEYS;
        if est_attr_keys > caps.edge_keys {
            findings.push(ScaleFinding {
                id: "L5",
                severity: ScaleSeverity::Fail,
                detail: format!(
                    "EdgeAttr capacity exceeded: estimated {est_attr_keys} keys > cap {}",
                    caps.edge_keys
                ),
                remediation: Some(
                    "Reduce Flex-Algo mesh density or raise probe.max_nodes (max 8192 keys)"
                        .to_string(),
                ),
            });
        } else if hard_pct >= 80 {
            findings.push(ScaleFinding {
                id: "L5",
                severity: ScaleSeverity::Warn,
                detail: format!(
                    "EdgeAttr utilization at {hard_pct}% of hard ceiling ({est_attr_keys}/{MAX_FLOOD_EDGE_KEYS})"
                ),
                remediation: Some(
                    "Bound Flex-Algo mesh degree to stay below 8192 keys".to_string(),
                ),
            });
        }
    }

    // L6: Prometheus cardinality warning when local-edges-only is off
    if !cfg.prometheus_local_edges_only && estimated_prometheus_series > 10_000 {
        findings.push(ScaleFinding {
            id: "L6",
            severity: ScaleSeverity::Warn,
            detail: format!(
                "estimated {estimated_prometheus_series} Prometheus series (> 10,000) with prometheus_local_edges_only = false"
            ),
            remediation: Some(
                "Set prometheus_local_edges_only = true to bound /metrics cardinality to O(degree)"
                    .to_string(),
            ),
        });
    }

    // L7: S-BFD rule priority budget (500..=798 -> 299 slots)
    if sbfd_rule_tables > MAX_SBFD_RULE_SLOTS {
        findings.push(ScaleFinding {
            id: "L7",
            severity: ScaleSeverity::Fail,
            detail: format!(
                "S-BFD fwmark table count {sbfd_rule_tables} exceeds rule priority budget {MAX_SBFD_RULE_SLOTS} (500..=798)"
            ),
            remediation: Some(
                "Reduce distinct DisjointPair fast-probe tables below 299 so rules are not silently skipped"
                    .to_string(),
            ),
        });
    } else if sbfd_rule_tables >= 240 {
        findings.push(ScaleFinding {
            id: "L7",
            severity: ScaleSeverity::Warn,
            detail: format!(
                "S-BFD fwmark table count {sbfd_rule_tables}/{MAX_SBFD_RULE_SLOTS} (>= 80%)"
            ),
            remediation: Some("Keep distinct fast-probe tables below 299".to_string()),
        });
    }

    // L8: File descriptor budget vs LimitNOFILE
    if let Some(fd_pct) = estimated_fds.saturating_mul(100).checked_div(fd_limit) {
        if estimated_fds > fd_limit {
            findings.push(ScaleFinding {
                id: "L8",
                severity: ScaleSeverity::Fail,
                detail: format!(
                    "estimated {estimated_fds} open FDs ({total_transports} transport sockets + {DEFAULT_FIXED_FDS} base) exceeds LimitNOFILE={fd_limit}"
                ),
                remediation: Some(
                    "Raise LimitNOFILE in a systemd drop-in for veerd.service".to_string(),
                ),
            });
        } else if fd_pct >= 80 {
            findings.push(ScaleFinding {
                id: "L8",
                severity: ScaleSeverity::Warn,
                detail: format!("estimated FD usage at {fd_pct}% ({estimated_fds}/{fd_limit})"),
                remediation: Some(
                    "Consider raising LimitNOFILE in a systemd drop-in for veerd.service"
                        .to_string(),
                ),
            });
        }
    }

    // L10: Blind relay on dense adjacency (>= 16)
    if cfg.relay_mode == crate::policy::RelayMode::Blind && d >= 16 {
        findings.push(ScaleFinding {
            id: "L10",
            severity: ScaleSeverity::Warn,
            detail: format!(
                "relay_mode = \"blind\" with {d} adjacencies produces O(d^2) relay amplification"
            ),
            remediation: Some(
                "Use default relay_mode = \"demand\" with relay_rho = 2 to bound relay amplification to O((1+rho)*d)"
                    .to_string(),
            ),
        });
    }

    // L11: Legacy origination damping disabled (lsa_min_interval_ms == 0)
    if cfg.effective_lsa_min_interval_ms() == 0 {
        findings.push(ScaleFinding {
            id: "L11",
            severity: ScaleSeverity::Warn,
            detail: "lsa_min_interval_ms = 0 disables delta origination damping (up to 1 Hz LSA storms under loss)".to_string(),
            remediation: Some("Use default lsa_min_interval_ms = 2000 to bound delta origination rate".to_string()),
        });
    }

    // L12: State memory estimate > 12 MiB (40% of MemoryMax=30M)
    const STATE_WARN_BYTES: usize = 12 * 1024 * 1024;
    if estimated_state_bytes > STATE_WARN_BYTES {
        findings.push(ScaleFinding {
            id: "L12",
            severity: ScaleSeverity::Warn,
            detail: format!(
                "estimated control-plane state + /metrics render footprint {:.2} MiB > 12.00 MiB (40% of MemoryMax=30M)",
                estimated_state_bytes as f64 / (1024.0 * 1024.0)
            ),
            remediation: Some(
                "Enable prometheus_local_edges_only = true and set probe.max_nodes to actual mesh size"
                    .to_string(),
            ),
        });
    }

    // L13: Informational monthly TX baseline
    findings.push(ScaleFinding {
        id: "L13",
        severity: ScaleSeverity::Info,
        detail: format!(
            "estimated control-plane TX ~{estimated_monthly_tx_gb:.1} GB/month (N_est={n_est}{}, degree={d}, transports={total_transports})",
            if assumed_full_mesh { ", assumed full mesh" } else { "" }
        ),
        remediation: None,
    });

    // L14 (Regime A / A1 + Wave 5 PR 11): Flex-Algo participant bound (<= 0x0FFF by default,
    // relaxed to <= 0xCFFF only when all Flex-Algos opt into `ua_alloc = "local-index"`), plus
    // NodeId zones 0..=3 reserved for core/PoP/ABR above 256 nodes.
    if !cfg.flex_algos.is_empty() {
        let all_local_index = cfg
            .flex_algos
            .iter()
            .all(|f| f.ua_alloc == Some(crate::flex_algo::UaAlloc::LocalIndex));
        let max_flex_id = if all_local_index {
            crate::sid_space::NODE_ID_MAX
        } else {
            crate::sid_space::FLEX_PEER_ID_MAX
        };
        let bad_id = cfg.probe.node_id.get() > max_flex_id
            || cfg
                .probe
                .adjacencies
                .iter()
                .any(|a| a.peer_id.get() > max_flex_id)
            || n_est > (max_flex_id as usize);
        if bad_id {
            findings.push(ScaleFinding {
                id: "L14",
                severity: ScaleSeverity::Fail,
                detail: format!(
                    "Flex-Algo participant IDs and mesh size (N_est={n_est}) must stay <= 0x{max_flex_id:04x} ({max_flex_id})"
                ),
                remediation: Some(if all_local_index {
                    "Assign Flex-Algo participant NodeIds within 1..=53247 (0xCFFF)".to_string()
                } else {
                    "Assign Flex-Algo participant NodeIds within 1..=4095, or opt into ua_alloc = \"local-index\"".to_string()
                }),
            });
        }
    }
    if n_est > DEFAULT_MAX_LSA_ORIGINS {
        let uses_reserved_zone = cfg.probe.node_id.get() <= 3
            || cfg.probe.adjacencies.iter().any(|a| a.peer_id.get() <= 3);
        if uses_reserved_zone {
            findings.push(ScaleFinding {
                id: "L14",
                severity: ScaleSeverity::Warn,
                detail: "NodeId values 0..=3 are reserved for core/PoP/ABR zones in Regime A (> 256 nodes) meshes".to_string(),
                remediation: Some("Assign leaf/regular nodes NodeId >= 4 when scaling past 256 nodes".to_string()),
            });
        }
    }

    // L15 (Regime A / A1): max_nodes > 256 requires veer/v3 identity with wire_epoch = "auto".
    if cfg
        .probe
        .max_nodes
        .is_some_and(|n| n > DEFAULT_MAX_LSA_ORIGINS as u16)
        && (cfg.identity.mode == crate::identity::IdentityMode::Off
            || cfg.identity.wire_epoch == crate::identity::WireEpochMode::V2)
    {
        findings.push(ScaleFinding {
            id: "L15",
            severity: ScaleSeverity::Fail,
            detail: format!(
                "probe.max_nodes = {} (> 256) requires [identity] mode != \"off\" and wire_epoch = \"auto\" (veer/v3)",
                cfg.probe.max_nodes.unwrap_or(0)
            ),
            remediation: Some("Enable [identity] mode = \"observe\" or \"enforce\" with wire_epoch = \"auto\"".to_string()),
        });
    }

    // L16 (W5 #9): For N > 256, estimate hop diameter D_est = ceil(ln N / ln max(d - 1, 2)) + 1
    // and warn if lsa_flood_ttl < D_est (doctor escalates to FAIL when live BFS diameter > lsa_flood_ttl).
    if n_est > DEFAULT_MAX_LSA_ORIGINS {
        let d_est = estimated_mesh_diameter(n_est, d);
        if cfg.lsa_flood_ttl < d_est {
            findings.push(ScaleFinding {
                id: "L16",
                severity: ScaleSeverity::Warn,
                detail: format!(
                    "lsa_flood_ttl = {} < estimated mesh diameter D_est = {} (N_est={}, degree={})",
                    cfg.lsa_flood_ttl, d_est, n_est, d
                ),
                remediation: Some(format!(
                    "Raise lsa_flood_ttl >= {d_est} (up to 16) so flooded LSAs reach all nodes"
                )),
            });
        }
    }

    ScaleReport {
        summary: ScaleSummary {
            estimated_nodes: n_est,
            assumed_full_mesh,
            capacities: caps,
            estimated_prometheus_series,
            estimated_state_bytes,
            estimated_fds,
            fd_limit,
            sbfd_rule_tables,
            estimated_monthly_tx_gb,
        },
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{
        EdgeAttrEntry, EdgeLsaEntry, EdgeTransportEntry, EndpointObservePacket, PunchCoordPacket,
    };
    use std::mem::size_of;

    #[test]
    fn flood_capacities_default_never_below_v041() {
        let def = FloodCapacities::derive(None);
        assert!(def.lsa_origins >= 256);
        assert!(def.edge_keys >= 4096);
        assert!(def.edge_keys >= 1024);
        assert!(def.flex_adverts >= 2048);
        assert!(def.wg_observe >= 4096);
        assert!(def.wg_punch >= 2048);

        let n34 = FloodCapacities::derive(Some(34));
        assert_eq!(n34.lsa_origins, 34);
        assert_eq!(n34.edge_keys, 34 * 33); // 1122 > 33*33 = 1089
        assert!(n34.edge_keys >= 1089);
    }

    #[test]
    fn flood_capacity_worst_case_fits_budget() {
        let caps = FloodCapacities::derive(None);
        // Pin worst-case BTreeMap state using actual Rust `size_of` plus 2x BTree node/heap overhead.
        let btree_factor = 2usize;
        let lsa_worst = caps.lsa_origins * 16 * (size_of::<EdgeLsaEntry>() * btree_factor);
        let tx_worst = caps.edge_keys
            * (size_of::<EdgeTransportEntry>() + 4 * size_of::<crate::EdgeTransportMetric>())
            * btree_factor;
        let attr_worst = caps.edge_keys * (size_of::<EdgeAttrEntry>() + 32) * btree_factor;
        let flex_worst =
            caps.flex_adverts * (size_of::<crate::FlexAlgoAdvert>() + 32) * btree_factor;
        let obs_worst = caps.wg_observe * (size_of::<EndpointObservePacket>() + 32) * btree_factor;
        let punch_worst = caps.wg_punch * (size_of::<PunchCoordPacket>() + 32) * btree_factor;
        let total = lsa_worst + tx_worst + attr_worst + flex_worst + obs_worst + punch_worst;
        assert!(
            total <= 16 * 1024 * 1024,
            "default worst-case flood DB memory {total} B exceeds 16 MiB budget"
        );
    }

    #[test]
    fn v041_configs_still_validate() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for rel in ["config/veerd.example.toml", "config/te-agent.example.toml"] {
            let raw = std::fs::read_to_string(root.join(rel)).expect(rel);
            let sanitized = raw.replace("<NODE_MGMT_IP>", "127.0.0.1").replace(
                "<64_HEX_CHAR_PSK>",
                "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            );
            let cfg = AgentConfig::from_toml_str(&sanitized)
                .unwrap_or_else(|e| panic!("{rel} failed validation: {e}"));
            let rep = assess(&cfg);
            assert!(
                !rep.findings
                    .iter()
                    .any(|f| f.severity == ScaleSeverity::Fail),
                "{rel} produced unexpected Fail findings: {:?}",
                rep.findings
            );
        }
        let raw_probe = std::fs::read_to_string(root.join("config/te-probe.example.toml")).unwrap();
        let sanitized_probe = raw_probe.replace("<NODE_MGMT_IP>", "127.0.0.1").replace(
            "<64_HEX_CHAR_PSK>",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        );
        let pcfg: crate::ProbeConfig = basic_toml::from_str(&sanitized_probe).unwrap();
        pcfg.validate().unwrap();

        // Explicit v0.4.1 compatibility fixtures: lsa_full_refresh_s = 1 and lsa_ttl_s = 3
        // without mentioning lsa_min_interval_ms must validate and clamp default to 1000 ms.
        let v041_refresh1 = r#"
lsa_full_refresh_s = 1
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.0.0.1"
remote_addr = "10.0.0.2"
configured_mtu = 1420
capacity_mbps = 100.0
"#;
        let cfg1 = AgentConfig::from_toml_str(v041_refresh1)
            .expect("v0.4.1 config with lsa_full_refresh_s = 1 must still validate");
        assert_eq!(cfg1.effective_lsa_min_interval_ms(), 1000);

        let v041_ttl3 = r#"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
lsa_ttl_s = 3
[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-n2"
local_addr = "10.0.0.1"
remote_addr = "10.0.0.2"
configured_mtu = 1420
capacity_mbps = 100.0
"#;
        let cfg2 = AgentConfig::from_toml_str(v041_ttl3)
            .expect("v0.4.1 config with lsa_ttl_s = 3 must still validate");
        assert_eq!(cfg2.effective_lsa_min_interval_ms(), 1000);

        // Explicit out-of-range user value must still be rejected.
        let bad_explicit = format!("lsa_min_interval_ms = 2000\n{v041_refresh1}");
        assert!(AgentConfig::from_toml_str(&bad_explicit).is_err());
    }

    #[test]
    fn toml_differential_corpus_basic_toml_matches_toml08() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        // 1. All shipped example configs must parse identically under basic-toml and toml 0.8.
        for rel in ["config/veerd.example.toml", "config/te-agent.example.toml"] {
            let raw = std::fs::read_to_string(root.join(rel)).expect(rel);
            let sanitized = raw.replace("<NODE_MGMT_IP>", "127.0.0.1").replace(
                "<64_HEX_CHAR_PSK>",
                "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            );
            let a: AgentConfig = basic_toml::from_str(&sanitized).expect(rel);
            let b: AgentConfig = toml08::from_str(&sanitized).expect(rel);
            assert_eq!(format!("{a:?}"), format!("{b:?}"), "AST mismatch on {rel}");
        }
        let raw_probe = std::fs::read_to_string(root.join("config/te-probe.example.toml")).unwrap();
        let sp = raw_probe.replace("<NODE_MGMT_IP>", "127.0.0.1").replace(
            "<64_HEX_CHAR_PSK>",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        );
        let pa: crate::ProbeConfig = basic_toml::from_str(&sp).unwrap();
        let pb: crate::ProbeConfig = toml08::from_str(&sp).unwrap();
        assert_eq!(format!("{pa:?}"), format!("{pb:?}"));

        // 2. Complex positive corpus: multi-transport, inline node_coords, unit enums, flex_algos.
        let complex = r#"
default_backend = "srv6-usid"
execution_mode = "simulate"
relay_mode = "demand"
relay_rho = 3
lsa_min_interval_ms = 1500
node_coords = { "1" = [43.46, -80.52], "2" = [37.33, -121.89] }

[probe]
node_id = 1
node_name = "wat"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
max_nodes = 32
flood_evict_after_s = 1800

[[probe.adjacencies]]
peer_id = 2
peer_name = "sjc"
iface = "wg-sjc-4"
local_addr = "10.0.1.1"
remote_addr = "10.0.1.2"
configured_mtu = 1420
capacity_mbps = 500.0
transport_mode = "per-direction"

[[probe.adjacencies.transports]]
id = 2
name = "v6"
iface = "wg-sjc-6"
local_addr = "10.0.2.1"
remote_addr = "10.0.2.2"
configured_mtu = 1400
underlay = "ipv6"
bias_ms = 1.5
"#;
        let ca: AgentConfig = basic_toml::from_str(complex).expect("basic_toml complex");
        let cb: AgentConfig = toml08::from_str(complex).expect("toml08 complex");
        assert_eq!(format!("{ca:?}"), format!("{cb:?}"));
        ca.validate().unwrap();

        // 3. Negative corpus: deny_unknown_fields, u16 overflow, invalid enum, malformed syntax.
        let negatives = [
            format!("{complex}\nunknown_top_key = 123\n"),
            complex.replace("node_id = 1", "node_id = 70000"),
            complex.replace("relay_mode = \"demand\"", "relay_mode = \"turbo\""),
            "default_backend = [unclosed".to_string(),
        ];
        for (idx, bad) in negatives.iter().enumerate() {
            let ra = basic_toml::from_str::<AgentConfig>(bad);
            let rb = toml08::from_str::<AgentConfig>(bad);
            assert!(
                ra.is_err() && rb.is_err(),
                "negative case {idx} parity failed: a={ra:?} b={rb:?}"
            );
        }
    }

    /// W5 #9: `L16` warns when `N > 256` and `lsa_flood_ttl < ceil(ln N / ln max(d - 1, 2)) + 1`.
    #[test]
    fn l16_ttl_vs_diameter() {
        // N=512, d=4 -> eff_d=3, ln(512)/ln(3) = 5.68 -> ceil=6 + 1 = 7.
        assert_eq!(estimated_mesh_diameter(512, 4), 7);
        // N=1000, d=10 -> eff_d=9, ln(1000)/ln(9) = 3.14 -> ceil=4 + 1 = 5.
        assert_eq!(estimated_mesh_diameter(1000, 10), 5);

        let raw = r#"
lsa_flood_ttl = 4
[identity]
mode = "enforce"
node_key_path = "/etc/veer/node.key"
registry_path = "/etc/veer/registry.toml"
mesh_admin_pk = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
wire_epoch = "auto"

[probe]
node_id = 10
node_name = "n10"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
max_nodes = 1000

[[probe.adjacencies]]
peer_id = 11
peer_name = "n11"
iface = "wg-11"
local_addr = "10.98.10.1"
remote_addr = "10.98.10.2"
configured_mtu = 1420
capacity_mbps = 1000.0
"#;
        let cfg = AgentConfig::from_toml_str(raw).unwrap();
        let rep = assess(&cfg);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.id == "L16" && f.severity == ScaleSeverity::Warn),
            "expected L16 warn for N=1000 d=1 ttl=4: {:?}",
            rep.findings
        );

        let ok_raw = raw.replace("lsa_flood_ttl = 4", "lsa_flood_ttl = 12");
        let ok_cfg = AgentConfig::from_toml_str(&ok_raw).unwrap();
        let ok_rep = assess(&ok_cfg);
        assert!(
            ok_rep.findings.iter().all(|f| f.id != "L16"),
            "unexpected L16 finding when ttl=12: {:?}",
            ok_rep.findings
        );
    }

    /// `LsaDb` holds 256 remote origins under every identity mode: 257 nodes fit, 258 do not.
    #[test]
    fn l3_fails_past_the_lsa_origin_cap_even_with_v3_identity() {
        let raw = r#"
[identity]
mode = "enforce"
node_key_path = "/etc/veer/node.key"
registry_path = "/etc/veer/registry.toml"
mesh_admin_pk = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
wire_epoch = "auto"

[probe]
node_id = 10
node_name = "n10"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
max_nodes = 256
adjacencies = []
"#;
        for (max_nodes, want) in [
            (256u16, ScaleSeverity::Warn),
            (257, ScaleSeverity::Warn),
            (258, ScaleSeverity::Fail),
            (300, ScaleSeverity::Fail),
            (1024, ScaleSeverity::Fail),
        ] {
            let toml = raw.replace("max_nodes = 256", &format!("max_nodes = {max_nodes}"));
            let rep = assess(&AgentConfig::from_toml_str(&toml).unwrap());
            let l3: Vec<_> = rep.findings.iter().filter(|f| f.id == "L3").collect();
            assert_eq!(l3.len(), 1, "max_nodes={max_nodes}: {:?}", rep.findings);
            assert_eq!(l3[0].severity, want, "max_nodes={max_nodes}: {:?}", l3[0]);
            let rem = l3[0].remediation.as_deref().unwrap_or("");
            assert!(rem.contains("256") && !rem.contains("1024"), "{rem}");
        }
    }

    fn budget_cfg(
        extra_top: &str,
        identity: bool,
        extra_adj: &str,
        extra_tail: &str,
    ) -> AgentConfig {
        let id = if identity {
            "[identity]\nmode = \"enforce\"\nnode_key_path = \"/etc/veer/node.key\"\n\
             registry_path = \"/etc/veer/registry.toml\"\n\
             mesh_admin_pk = \"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"\n\
             wire_epoch = \"auto\"\n"
        } else {
            ""
        };
        let raw = format!(
            r#"
{extra_top}
{id}
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:9186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[[probe.adjacencies]]
peer_id = 2
peer_name = "n2"
iface = "wg-2"
local_addr = "10.98.12.1"
remote_addr = "10.98.12.2"
remote_port = 52010
configured_mtu = 1420
capacity_mbps = 300.0
{extra_adj}
{extra_tail}
"#
        );
        AgentConfig::from_toml_str(&raw).unwrap()
    }

    /// Every configured fast-probed pair is a session this node originates, so its bytes do not
    /// shrink as the mesh grows.
    #[test]
    fn monthly_baseline_sbfd_bytes_are_independent_of_mesh_size() {
        let policy = r#"
[[policies]]
name = "c30"
endpoint = 2
color = 30
objective = "disjoint-pair"
dst_prefix = "10.99.4.30/32"
table_id = 1030
fast_probe_dst = "10.99.4.30"
fast_probe_src = "10.99.1.1"
primary_probe_table = 1031
backup_probe_table = 1032
"#;
        let without = budget_cfg("", false, "", "");
        let with = budget_cfg("", false, "", policy);
        let sbfd_gb = |n: usize| {
            estimate_monthly_tx_gb_baseline(&with, n) - estimate_monthly_tx_gb_baseline(&without, n)
        };
        let w = sbfd_wire_bytes(SRV6_USID_OVERHEAD, WG_OVERHEAD_IPV4) as f64;
        let f_pps = 1000.0 / (with.fast_probe_interval_ms as f64);
        let want = f_pps * (1.2 + 1.6) * w * 8.0 / 8.0 * 86_400.0 * 30.0 / 1e9;
        for n in [4usize, 10, 50] {
            assert!((sbfd_gb(n) - want).abs() < 1e-6, "n={n}: {}", sbfd_gb(n));
        }
    }

    /// `veerd` re-sends `MetricLsa` every `metric_refresh_s`; `EdgeTransport` still follows the
    /// LSA refresh.
    #[test]
    fn monthly_baseline_v3_metric_lsa_uses_metric_refresh() {
        let cfg = |metric: u64| budget_cfg(&format!("metric_refresh_s = {metric}"), true, "", "");
        let n = 10usize;
        // One adjacency in demand mode sends one copy of each origination.
        let w = v3_metric_lsa_origination_wire_bytes(1, WG_OVERHEAD_IPV4) as f64;
        let gb = |bps: f64| bps / 8.0 * 86_400.0 * 30.0 / 1e9;
        let got = estimate_monthly_tx_gb_baseline(&cfg(30), n)
            - estimate_monthly_tx_gb_baseline(&cfg(300), n);
        let want = gb(w * 8.0 * (1.0 / 30.0 - 1.0 / 300.0));
        assert!((got - want).abs() < 1e-9, "{got} != {want}");

        let transports = r#"
[[probe.adjacencies.transports]]
id = 2
name = "b"
iface = "wg-2b"
local_addr = "10.98.22.1"
remote_addr = "10.98.22.2"
remote_port = 52011
configured_mtu = 1420
"#;
        let multi = |lsa_s: u64| {
            budget_cfg(
                &format!("lsa_full_refresh_s = {lsa_s}"),
                true,
                transports,
                "",
            )
        };
        let got = estimate_monthly_tx_gb_baseline(&multi(1), n)
            - estimate_monthly_tx_gb_baseline(&multi(4), n);
        let w = v3_edge_transport_origination_wire_bytes(1, 2, WG_OVERHEAD_IPV4) as f64;
        let want = gb(w * 8.0 * (1.0 - 0.25));
        assert!((got - want).abs() < 1e-9, "{got} != {want}");
    }

    #[test]
    fn max_nodes_above_the_lsa_origin_cap_warns_at_startup() {
        assert_eq!(max_nodes_over_lsa_cap_warning(None), None);
        assert_eq!(max_nodes_over_lsa_cap_warning(Some(256)), None);
        let w = max_nodes_over_lsa_cap_warning(Some(257)).expect("warning");
        assert!(
            w.contains("= 257") && w.contains("256 remote origins"),
            "{w}"
        );
    }
}
