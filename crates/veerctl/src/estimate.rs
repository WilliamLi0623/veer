// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-`tokio` control-plane bandwidth, monthly quota, Prometheus cardinality, memory,
//! and hard-limit headroom estimator (`veerctl estimate`).

use serde::Serialize;
use std::path::PathBuf;
use veer_common::identity::{IdentityMode, WireEpochMode};
use veer_common::origination::{OriginationLimiter, OriginationTrigger};
use veer_common::policy::{AgentConfig, DataplaneKind, ObjectiveKind, RelayMode};
use veer_common::scale::{
    count_sbfd_rule_tables, estimate_prometheus_series, estimate_state_bytes_aged,
    estimated_mesh_diameter, FloodCapacities, ScaleFinding, ScaleSeverity, DEFAULT_FIXED_FDS,
    DEFAULT_MAX_LSA_ORIGINS, DEFAULT_SYSTEMD_NOFILE, MAX_FLOOD_EDGE_KEYS, MAX_SBFD_RULE_SLOTS,
};
use veer_common::wire::{
    ENDPOINT_OBSERVE_PACKET_LEN, FLEX_ALGO_PACKET_LEN, MAX_LSA_ENTRIES, PROBE_PACKET_LEN,
    PUNCH_COORD_PACKET_LEN,
};
use veer_common::wire_size::{
    edge_attr_fragment_count, edge_attr_origination_inner_bytes, edge_attr_origination_wire_bytes,
    edge_transport_origination_inner_bytes, edge_transport_origination_wire_bytes,
    edge_transport_packet_count, flex_algo_wire_bytes, inner_l3_bytes, lsa_fragment_count,
    lsa_origination_inner_bytes, lsa_origination_wire_bytes, mtu_ack_wire_bytes,
    mtu_probe_wire_bytes, probe_wire_bytes, sbfd_inner_bytes, sbfd_wire_bytes,
    v3_edge_attr_origination_inner_bytes, v3_edge_attr_origination_wire_bytes,
    v3_edge_transport_origination_inner_bytes, v3_edge_transport_origination_wire_bytes,
    v3_flex_algo_wire_bytes, v3_metric_lsa_fragment_count, v3_metric_lsa_origination_inner_bytes,
    v3_metric_lsa_origination_wire_bytes, v3_mtu_ack_wire_bytes, v3_probe_wire_bytes,
    MTU_ACK_PAYLOAD_LEN, V3_FLOOD_WRAP_DELTA_BYTES, V3_MTU_ACK_PAYLOAD_LEN, V3_PROBE_PACKET_LEN,
    WG_OVERHEAD_IPV4, WG_OVERHEAD_IPV6,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WireEpochArg {
    V2,
    V3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UnderlayArg {
    Ipv4,
    Ipv6,
}

impl UnderlayArg {
    pub const fn wg_overhead(self) -> usize {
        match self {
            Self::Ipv4 => WG_OVERHEAD_IPV4,
            Self::Ipv6 => WG_OVERHEAD_IPV6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OriginationModel {
    V05,
    Legacy,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub enum DualSendArg {
    Worst,
    None,
    Frac(f64),
}

impl DualSendArg {
    pub fn frac(self) -> f64 {
        match self {
            Self::Worst => 1.0,
            Self::None => 0.0,
            Self::Frac(f) => f.clamp(0.0, 1.0),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EstimateOptions {
    pub config: Option<PathBuf>,
    pub nodes: Option<usize>,
    pub degree: Option<usize>,
    pub transports: Option<usize>,
    pub multi_transport_frac: Option<f64>,
    pub underlay: UnderlayArg,
    pub underlay_explicit: bool,
    pub relay_mode: Option<RelayMode>,
    pub rho: Option<u8>,
    pub origination: OriginationModel,
    pub lsa_min_interval_ms: Option<u64>,
    pub lsa_refresh_s: Option<u64>,
    pub probe_interval_ms: Option<u64>,
    pub mtu_interval_s: Option<u64>,
    pub mtu_bytes: usize,
    pub loss_rate: f64,
    pub unhealthy_frac: f64,
    pub flex_algos: Option<usize>,
    pub srlg_per_edge: Option<usize>,
    pub sbfd_policies: Option<usize>,
    pub sbfd_interval_ms: Option<u64>,
    pub avg_hops: f64,
    pub reply_hops: f64,
    pub dual_send: DualSendArg,
    pub local_edges_only: Option<bool>,
    pub month_days: f64,
    pub monthly_quota_gb: Option<f64>,
    /// H17: Fraction of transports operating in steady quiet state (`0.0..=1.0`, default `0.0`).
    pub adaptive_quiet_frac: f64,
    /// W5 #9: Wire epoch framing model (`v2` default unless config enables v3 auto; `--wire-epoch v2|v3`).
    pub wire_epoch: Option<WireEpochArg>,
    pub json: bool,
}

impl Default for EstimateOptions {
    fn default() -> Self {
        Self {
            config: None,
            nodes: None,
            degree: None,
            transports: None,
            multi_transport_frac: None,
            underlay: UnderlayArg::Ipv4,
            underlay_explicit: false,
            relay_mode: None,
            rho: None,
            origination: OriginationModel::V05,
            lsa_min_interval_ms: None,
            lsa_refresh_s: None,
            probe_interval_ms: None,
            mtu_interval_s: None,
            mtu_bytes: 1420,
            loss_rate: 0.0,
            unhealthy_frac: 0.0,
            flex_algos: None,
            srlg_per_edge: None,
            sbfd_policies: None,
            sbfd_interval_ms: None,
            avg_hops: 1.5,
            reply_hops: 1.5,
            dual_send: DualSendArg::None,
            local_edges_only: None,
            month_days: 30.0,
            monthly_quota_gb: None,
            adaptive_quiet_frac: 0.0,
            wire_epoch: None,
            json: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EstimateInputs {
    pub nodes: usize,
    pub degree: usize,
    pub transports_per_adj: f64,
    pub multi_transport_adjs: usize,
    pub transports_on_multi_adj: usize,
    pub underlay: UnderlayArg,
    pub relay_mode: RelayMode,
    pub rho: u8,
    pub origination: OriginationModel,
    pub lsa_min_interval_ms: u64,
    pub lsa_refresh_s: u64,
    pub probe_interval_ms: u64,
    pub mtu_interval_s: u64,
    pub loss_rate: f64,
    pub unhealthy_frac: f64,
    pub flex_algos: usize,
    pub srlg_per_edge: usize,
    pub sbfd_policies: usize,
    pub avg_hops: f64,
    pub reply_hops: f64,
    pub dual_send_factor: f64,
    pub local_edges_only: bool,
    pub month_days: f64,
    pub monthly_quota_gb: Option<f64>,
    pub wire_epoch: WireEpochArg,
    pub backend: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct PerKindEstimate {
    pub kind: &'static str,
    pub pps: f64,
    pub inner_bps: f64,
    pub wire_bps: f64,
    pub monthly_gb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EstimateTotals {
    pub inner_bps: f64,
    pub wire_bps: f64,
    pub monthly_tx_gb: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_pct: Option<f64>,
    pub blind_wire_bps: f64,
    pub blind_monthly_tx_gb: f64,
    pub lsa_orig_hz: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EstimateReport {
    pub inputs: EstimateInputs,
    pub assumptions: Vec<String>,
    pub per_kind: Vec<PerKindEstimate>,
    pub totals: EstimateTotals,
    pub prometheus_series: usize,
    pub state_bytes: usize,
    pub headroom: Vec<ScaleFinding>,
}

impl EstimateReport {
    pub fn exit_code(&self) -> i32 {
        if self
            .headroom
            .iter()
            .any(|f| f.severity == ScaleSeverity::Fail)
        {
            1
        } else if self
            .headroom
            .iter()
            .any(|f| f.severity == ScaleSeverity::Warn)
        {
            2
        } else {
            0
        }
    }
}

pub fn parse_estimate_args(args: &[String]) -> Result<EstimateOptions, String> {
    let mut o = EstimateOptions::default();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: usize, name: &str| -> Result<&str, String> {
            args.get(idx + 1)
                .map(String::as_str)
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag {
            "-c" | "--config" => {
                o.config = Some(PathBuf::from(next(i, flag)?));
                i += 2;
            }
            "--nodes" => {
                o.nodes = Some(next(i, flag)?.parse().map_err(|_| "invalid --nodes")?);
                i += 2;
            }
            "--degree" => {
                o.degree = Some(next(i, flag)?.parse().map_err(|_| "invalid --degree")?);
                i += 2;
            }
            "--transports" => {
                o.transports = Some(next(i, flag)?.parse().map_err(|_| "invalid --transports")?);
                i += 2;
            }
            "--multi-transport-frac" => {
                let v: f64 = next(i, flag)?
                    .parse()
                    .map_err(|_| "invalid --multi-transport-frac")?;
                if !(0.0..=1.0).contains(&v) {
                    return Err("--multi-transport-frac must be in [0, 1]".to_string());
                }
                o.multi_transport_frac = Some(v);
                i += 2;
            }
            "--underlay" => {
                o.underlay = match next(i, flag)? {
                    "ipv4" | "v4" => UnderlayArg::Ipv4,
                    "ipv6" | "v6" => UnderlayArg::Ipv6,
                    other => return Err(format!("invalid --underlay '{other}' (use ipv4|ipv6)")),
                };
                o.underlay_explicit = true;
                i += 2;
            }
            "--relay-mode" => {
                o.relay_mode = Some(match next(i, flag)? {
                    "demand" => RelayMode::Demand,
                    "blind" => RelayMode::Blind,
                    other => {
                        return Err(format!("invalid --relay-mode '{other}' (use demand|blind)"))
                    }
                });
                i += 2;
            }
            "--rho" => {
                let r: u8 = next(i, flag)?.parse().map_err(|_| "invalid --rho")?;
                if r > 8 {
                    return Err("--rho must be in 0..=8".to_string());
                }
                o.rho = Some(r);
                i += 2;
            }
            "--origination" => {
                o.origination = match next(i, flag)? {
                    "v05" => OriginationModel::V05,
                    "legacy" => OriginationModel::Legacy,
                    other => {
                        return Err(format!("invalid --origination '{other}' (use v05|legacy)"))
                    }
                };
                i += 2;
            }
            "--lsa-min-interval-ms" => {
                o.lsa_min_interval_ms = Some(
                    next(i, flag)?
                        .parse()
                        .map_err(|_| "invalid --lsa-min-interval-ms")?,
                );
                i += 2;
            }
            "--lsa-refresh-s" => {
                o.lsa_refresh_s = Some(
                    next(i, flag)?
                        .parse()
                        .map_err(|_| "invalid --lsa-refresh-s")?,
                );
                i += 2;
            }
            "--probe-interval-ms" => {
                o.probe_interval_ms = Some(
                    next(i, flag)?
                        .parse()
                        .map_err(|_| "invalid --probe-interval-ms")?,
                );
                i += 2;
            }
            "--mtu-interval-s" => {
                o.mtu_interval_s = Some(
                    next(i, flag)?
                        .parse()
                        .map_err(|_| "invalid --mtu-interval-s")?,
                );
                i += 2;
            }
            "--loss-rate" => {
                let p: f64 = next(i, flag)?.parse().map_err(|_| "invalid --loss-rate")?;
                if !(0.0..=1.0).contains(&p) {
                    return Err("--loss-rate must be in [0, 1]".to_string());
                }
                o.loss_rate = p;
                i += 2;
            }
            "--unhealthy-frac" => {
                let u: f64 = next(i, flag)?
                    .parse()
                    .map_err(|_| "invalid --unhealthy-frac")?;
                if !(0.0..=1.0).contains(&u) {
                    return Err("--unhealthy-frac must be in [0, 1]".to_string());
                }
                o.unhealthy_frac = u;
                i += 2;
            }
            "--flex-algos" => {
                o.flex_algos = Some(next(i, flag)?.parse().map_err(|_| "invalid --flex-algos")?);
                i += 2;
            }
            "--srlg-per-edge" => {
                o.srlg_per_edge = Some(
                    next(i, flag)?
                        .parse()
                        .map_err(|_| "invalid --srlg-per-edge")?,
                );
                i += 2;
            }
            "--sbfd-policies" => {
                o.sbfd_policies = Some(
                    next(i, flag)?
                        .parse()
                        .map_err(|_| "invalid --sbfd-policies")?,
                );
                i += 2;
            }
            "--avg-hops" => {
                o.avg_hops = next(i, flag)?.parse().map_err(|_| "invalid --avg-hops")?;
                i += 2;
            }
            "--reply-hops" => {
                o.reply_hops = next(i, flag)?.parse().map_err(|_| "invalid --reply-hops")?;
                i += 2;
            }
            "--dual-send" => {
                o.dual_send = match next(i, flag)? {
                    "worst" => DualSendArg::Worst,
                    "none" => DualSendArg::None,
                    v => {
                        let f: f64 = v
                            .parse()
                            .map_err(|_| "invalid --dual-send (use worst|none|<0..1>)")?;
                        if !(0.0..=1.0).contains(&f) {
                            return Err("--dual-send fraction must be in [0, 1]".to_string());
                        }
                        DualSendArg::Frac(f)
                    }
                };
                i += 2;
            }
            "--local-edges-only" => {
                o.local_edges_only = Some(true);
                i += 1;
            }
            "--month-days" => {
                o.month_days = next(i, flag)?.parse().map_err(|_| "invalid --month-days")?;
                i += 2;
            }
            "--monthly-quota-gb" => {
                let q: f64 = next(i, flag)?
                    .parse()
                    .map_err(|_| "invalid --monthly-quota-gb")?;
                if q <= 0.0 || !q.is_finite() {
                    return Err("--monthly-quota-gb must be > 0".to_string());
                }
                o.monthly_quota_gb = Some(q);
                i += 2;
            }
            "--adaptive-quiet-frac" => {
                let q: f64 = next(i, flag)?
                    .parse()
                    .map_err(|_| "invalid --adaptive-quiet-frac (use 0.0..=1.0)")?;
                if !(0.0..=1.0).contains(&q) || !q.is_finite() {
                    return Err("--adaptive-quiet-frac must be in [0.0, 1.0]".to_string());
                }
                o.adaptive_quiet_frac = q;
                i += 2;
            }
            "--wire-epoch" => {
                o.wire_epoch = Some(match next(i, flag)? {
                    "v2" => WireEpochArg::V2,
                    "v3" => WireEpochArg::V3,
                    other => {
                        return Err(format!("invalid --wire-epoch '{other}' (use v2|v3)"));
                    }
                });
                i += 2;
            }
            "--json" => {
                o.json = true;
                i += 1;
            }
            "-h" | "--help" => {
                print_estimate_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown estimate flag '{other}'")),
        }
    }
    Ok(o)
}

fn print_estimate_help() {
    println!("veerctl estimate: analytic control-plane bandwidth, quota, cardinality, and headroom estimator");
    println!("Usage:");
    println!("  veerctl estimate [--config <veerd.toml>] [--nodes N] [--degree D]");
    println!(
        "                   [--transports T] [--multi-transport-frac F] [--underlay ipv4|ipv6]"
    );
    println!("                   [--relay-mode demand|blind] [--rho R] [--origination v05|legacy]");
    println!("                   [--lsa-min-interval-ms 2000] [--lsa-refresh-s 4] [--probe-interval-ms 100]");
    println!("                   [--mtu-interval-s 60] [--loss-rate p] [--unhealthy-frac u]");
    println!("                   [--flex-algos K] [--srlg-per-edge s] [--sbfd-policies P]");
    println!("                   [--avg-hops H] [--reply-hops Hr] [--dual-send worst|none|<frac>]");
    println!("                   [--local-edges-only] [--adaptive-quiet-frac 0..1] [--wire-epoch v2|v3] [--month-days 30] [--monthly-quota-gb Q] [--json]");
    println!("  --sbfd-policies P: S-BFD sessions this node originates, not a mesh-wide total.");
    println!("  --adaptive-quiet-frac q: share of quiet links; a link carrying data is not quiet.");
}

/// Exact Skellam tail `q(p) = P(|K1 - K2| >= 3)` for independent `K1, K2 ~ Poisson(100 * p)`.
pub fn skellam_trigger_prob_3step(loss_rate: f64) -> f64 {
    if loss_rate <= 0.0 || !loss_rate.is_finite() {
        return 0.0;
    }
    let mu = (veer_common::limits::SHORT_LOSS_WINDOW_PKTS as f64) * loss_rate;
    if mu > 120.0 {
        return 1.0;
    }
    let k_max = ((mu + 8.0 * mu.sqrt() + 20.0).ceil() as usize).min(512);
    let mut pmf = vec![0.0f64; k_max + 3];
    // Compute Poisson PMF stably around mode if mu is large, or directly from k=0 for mu <= 120.
    // exp(-120) ~ 7.6e-53 fits comfortably inside f64 normal range (>= 2.2e-308).
    pmf[0] = (-mu).exp();
    for k in 1..=k_max {
        pmf[k] = pmf[k - 1] * mu / (k as f64);
    }
    let mut within_2 = 0.0f64;
    for k in 0..=k_max {
        let pk = pmf[k];
        within_2 += pk * (pk + 2.0 * pmf[k + 1] + 2.0 * pmf[k + 2]);
    }
    (1.0 - within_2).clamp(0.0, 1.0)
}

use veer_common::splitmix64;

/// Simulates `veer_common::OriginationLimiter` for 3600 1 s ticks using a deterministic PRNG,
/// returning steady-state origination rate in Hz.
pub fn simulate_v05_origination_hz(
    degree: usize,
    loss_rate: f64,
    lsa_min_interval_ms: u64,
    lsa_refresh_s: u64,
) -> f64 {
    let refresh_s = lsa_refresh_s.max(1);
    let refresh_ms = refresh_s.saturating_mul(1000);
    if degree == 0 {
        return 0.0;
    }
    if loss_rate <= 0.0 {
        return 1.0 / (refresh_s as f64);
    }
    let q = skellam_trigger_prob_3step(loss_rate);
    let p_node = 1.0 - (1.0 - q).powi(degree.min(i32::MAX as usize) as i32);
    let mut lim = OriginationLimiter::new(lsa_min_interval_ms, refresh_ms);
    let mut rng = 0x5076_0500_cafe_babeu64 ^ ((degree as u64) << 16);
    let mut last_send_s = 0u64;
    let mut sends = 0u64;
    let total_ticks = 3600u64;
    for sec in 1..=total_ticks {
        let need_refresh = sec.saturating_sub(last_send_s) >= refresh_s;
        rng = splitmix64(rng);
        let u = (rng >> 11) as f64 * (1.0 / ((1u64 << 53) as f64));
        let delta = u < p_node;
        if need_refresh || delta {
            let trig = if need_refresh {
                OriginationTrigger::Refresh
            } else {
                OriginationTrigger::Delta
            };
            if lim.poll(sec * 1000, trig).should_send() {
                sends += 1;
                last_send_s = sec;
            }
        }
    }
    sends as f64 / total_ticks as f64
}

fn copy_count(mode: RelayMode, n: usize, d: usize, rho: usize, unhealthy_frac: f64) -> (f64, bool) {
    if n <= 1 || d == 0 {
        return (0.0, false);
    }
    match mode {
        RelayMode::Blind => {
            let c = n.saturating_mul(d).saturating_sub(n.saturating_sub(1));
            (c as f64, false)
        }
        RelayMode::Demand => {
            let df = d as f64;
            if d + 1 >= n {
                // Full mesh: d + d * ((1 - u) * min(rho, d - 1) + u * (d - 1))
                let dm1 = (d.saturating_sub(1)) as f64;
                let r_eff = (rho as f64).min(dm1);
                let c = df + df * ((1.0 - unhealthy_frac) * r_eff + unhealthy_frac * dm1);
                (c, false)
            } else {
                // D-regular sparse approximation (Section 3.4.3).
                let dm1 = (d.saturating_sub(1)) as f64;
                let cand_est = if n > 2 {
                    df * dm1 / ((n - 2) as f64)
                } else {
                    0.0
                };
                let r_eff = (rho as f64).min(cand_est);
                let non_adj = (n.saturating_sub(1).saturating_sub(d)) as f64;
                let c = df
                    + df * ((1.0 - unhealthy_frac) * r_eff + unhealthy_frac * dm1)
                    + non_adj * dm1;
                (c, true)
            }
        }
    }
}

pub fn compute_estimate(opts: &EstimateOptions) -> Result<EstimateReport, String> {
    let loaded_cfg: Option<AgentConfig> = match &opts.config {
        Some(p) => Some(AgentConfig::from_file(p)?),
        None => None,
    };

    let mut assumptions = Vec::new();
    let cfg_ref = loaded_cfg.as_ref();

    let (nodes, degree) = if let Some(cfg) = cfg_ref {
        let d = opts.degree.unwrap_or(cfg.probe.adjacencies.len());
        let n = match opts.nodes {
            Some(n) => n,
            None => match cfg.probe.max_nodes {
                Some(mn) => mn as usize,
                None => {
                    assumptions.push(format!(
                        "N={} inferred as adjacencies + 1 (assumed full mesh; pass --nodes or set probe.max_nodes)",
                        d + 1
                    ));
                    d.saturating_add(1).max(2)
                }
            },
        };
        (n, d)
    } else {
        let n = opts.nodes.unwrap_or(10);
        let d = opts.degree.unwrap_or_else(|| n.saturating_sub(1));
        if opts.degree.is_none() {
            assumptions.push(format!("assumed full mesh degree d = N - 1 = {d}"));
        }
        (n, d)
    };

    if nodes < 2 {
        return Err("nodes must be >= 2".to_string());
    }
    if degree >= nodes {
        return Err(format!("degree ({degree}) must be < nodes ({nodes})"));
    }

    let (total_tx_count, multi_adj_count, multi_adj_tx_sum, transports_per_adj, t_multi, avg_mtu) =
        if let Some(cfg) = cfg_ref {
            if opts.transports.is_none() && opts.multi_transport_frac.is_none() {
                let mut total = 0usize;
                let mut m_adj = 0usize;
                let mut m_sum = 0usize;
                let mut mtu_sum = 0usize;
                for adj in &cfg.probe.adjacencies {
                    let r = adj.resolved_transports();
                    total += r.len();
                    if adj.has_extra_transports() {
                        m_adj += 1;
                        m_sum += r.len();
                    }
                    for tx in &r {
                        mtu_sum += tx.configured_mtu as usize;
                    }
                }
                let t_avg = if degree > 0 {
                    total as f64 / degree as f64
                } else {
                    1.0
                };
                let t_m = m_sum.checked_div(m_adj).unwrap_or(2).clamp(2, 4);
                let mtu = mtu_sum.checked_div(total).unwrap_or(opts.mtu_bytes);
                (total, m_adj, m_sum, t_avg, t_m, mtu)
            } else {
                let t = opts.transports.unwrap_or(1).clamp(1, 4);
                let frac = opts
                    .multi_transport_frac
                    .unwrap_or(if t > 1 { 1.0 } else { 0.0 });
                let m = if t > 1 {
                    ((degree as f64) * frac).round() as usize
                } else {
                    0
                };
                let total = m * t + degree.saturating_sub(m);
                let t_avg = if degree > 0 {
                    total as f64 / degree as f64
                } else {
                    1.0
                };
                (total, m, m * t, t_avg, t.max(2), opts.mtu_bytes)
            }
        } else {
            let t = opts.transports.unwrap_or(1).clamp(1, 4);
            let frac = opts
                .multi_transport_frac
                .unwrap_or(if t > 1 { 1.0 } else { 0.0 });
            let m = if t > 1 {
                ((degree as f64) * frac).round() as usize
            } else {
                0
            };
            let total = m * t + degree.saturating_sub(m);
            let t_avg = if degree > 0 {
                total as f64 / degree as f64
            } else {
                1.0
            };
            (total, m, m * t, t_avg, t.max(2), opts.mtu_bytes)
        };

    let underlay = if opts.underlay_explicit {
        opts.underlay
    } else if let Some(cfg) = cfg_ref {
        let mut v6 = 0usize;
        let mut unknown = 0usize;
        let mut tot = 0usize;
        for adj in &cfg.probe.adjacencies {
            for tx in adj.resolved_transports() {
                tot += 1;
                match tx.underlay {
                    veer_common::UnderlayFamily::Ipv6 => v6 += 1,
                    veer_common::UnderlayFamily::Unknown => unknown += 1,
                    veer_common::UnderlayFamily::Ipv4 => {}
                }
            }
        }
        if unknown > 0 {
            assumptions.push(format!(
                "{unknown}/{tot} transport(s) have underlay = \"unknown\"; defaulting to ipv4 (60 B WG overhead)"
            ));
        }
        if tot > 0 && v6 * 2 > tot {
            UnderlayArg::Ipv6
        } else {
            UnderlayArg::Ipv4
        }
    } else {
        opts.underlay
    };
    let u_ov = underlay.wg_overhead();

    let relay_mode = opts
        .relay_mode
        .or_else(|| cfg_ref.map(|c| c.relay_mode))
        .unwrap_or(RelayMode::Demand);
    let rho = opts
        .rho
        .or_else(|| cfg_ref.map(|c| c.relay_rho))
        .unwrap_or(2);
    let lsa_min_interval_ms = opts
        .lsa_min_interval_ms
        .or_else(|| cfg_ref.map(|c| c.effective_lsa_min_interval_ms()))
        .unwrap_or(2000);
    let wire_epoch = opts
        .wire_epoch
        .or_else(|| {
            cfg_ref.map(|c| {
                if c.identity.mode != IdentityMode::Off
                    && c.identity.wire_epoch == WireEpochMode::Auto
                {
                    WireEpochArg::V3
                } else {
                    WireEpochArg::V2
                }
            })
        })
        .unwrap_or(WireEpochArg::V2);
    let is_v3 = wire_epoch == WireEpochArg::V3;
    let lsa_refresh_s = opts
        .lsa_refresh_s
        .or_else(|| {
            cfg_ref.map(|c| {
                if is_v3 {
                    c.metric_refresh_s
                } else {
                    c.lsa_full_refresh_s.min((c.probe.lsa_ttl_s / 2).max(1))
                }
            })
        })
        .unwrap_or(if is_v3 { 30 } else { 4 })
        .max(1);
    // In veer/v3 `lsa_refresh_s` is the `MetricLsa` cadence; `veerd` still re-sends
    // `EdgeTransport` on the LSA refresh.
    let tx_refresh_s = if is_v3 {
        cfg_ref
            .map(|c| c.lsa_full_refresh_s.min((c.probe.lsa_ttl_s / 2).max(1)))
            .unwrap_or(4)
            .max(1)
    } else {
        lsa_refresh_s
    };
    let probe_interval_ms = opts
        .probe_interval_ms
        .or_else(|| cfg_ref.map(|c| c.probe.probe_interval_ms))
        .unwrap_or(100)
        .max(1);
    let mtu_interval_s = opts
        .mtu_interval_s
        .or_else(|| cfg_ref.map(|c| c.probe.mtu_interval_s.max(10)))
        .unwrap_or(60)
        .max(1);
    let flex_algos = opts
        .flex_algos
        .or_else(|| cfg_ref.map(|c| c.flex_algos.len()))
        .unwrap_or(0);
    let srlg_per_edge = opts
        .srlg_per_edge
        .or_else(|| {
            cfg_ref.and_then(|c| {
                let s: usize = c.probe.adjacencies.iter().map(|a| a.srlg_ids.len()).sum();
                s.checked_div(c.probe.adjacencies.len())
            })
        })
        .unwrap_or(0);
    let sbfd_policies = opts
        .sbfd_policies
        .or_else(|| {
            cfg_ref.map(|c| {
                c.policies
                    .iter()
                    .filter(|p| {
                        p.objective == ObjectiveKind::DisjointPair && p.fast_probe_dst.is_some()
                    })
                    .count()
            })
        })
        .unwrap_or(0);
    let sbfd_interval_ms = opts
        .sbfd_interval_ms
        .or_else(|| cfg_ref.map(|c| c.fast_probe_interval_ms))
        .unwrap_or(20)
        .max(1);
    let local_edges_only = opts
        .local_edges_only
        .or_else(|| cfg_ref.map(|c| c.prometheus_local_edges_only))
        .unwrap_or(false);
    let backend_kind = cfg_ref
        .map(|c| c.default_backend)
        .unwrap_or(DataplaneKind::Srv6Usid);
    let backend = veer_dataplane::create_backend(backend_kind);
    let srv6_overhead = backend.real_overhead(opts.avg_hops.ceil().max(1.0) as usize) as usize;

    let kappa = if degree > 0 && multi_adj_count > 0 {
        1.0 + opts.dual_send.frac() * (multi_adj_count as f64 / degree as f64)
    } else {
        1.0
    };

    let (c_mode, used_sparse_approx) =
        copy_count(relay_mode, nodes, degree, rho as usize, opts.unhealthy_frac);
    let (c_blind, _) = copy_count(RelayMode::Blind, nodes, degree, rho as usize, 0.0);
    let (c_flex, _) = copy_count(
        relay_mode,
        nodes,
        degree,
        (rho as usize).saturating_add(1).min(8),
        opts.unhealthy_frac,
    );
    let (c_flex_blind, _) = copy_count(RelayMode::Blind, nodes, degree, 0, 0.0);
    if used_sparse_approx {
        assumptions.push(
            "sparse graph (d < N - 1): using D-regular candidate approximation for demand relay"
                .to_string(),
        );
    }

    let r_lsa = match opts.origination {
        OriginationModel::V05 => {
            simulate_v05_origination_hz(degree, opts.loss_rate, lsa_min_interval_ms, lsa_refresh_s)
        }
        OriginationModel::Legacy => {
            let pps = 1000.0 / (probe_interval_ms as f64);
            (1.0 / (lsa_refresh_s as f64) + 2.0 * (degree as f64) * pps * opts.loss_rate).min(1.0)
        }
    };
    let r_tx = if multi_adj_count > 0 {
        match opts.origination {
            OriginationModel::V05 => simulate_v05_origination_hz(
                multi_adj_count,
                opts.loss_rate,
                lsa_min_interval_ms,
                tx_refresh_s,
            ),
            OriginationModel::Legacy => {
                let pps = 1000.0 / (probe_interval_ms as f64);
                (1.0 / (tx_refresh_s as f64)
                    + 2.0 * (multi_adj_count as f64) * pps * opts.loss_rate)
                    .min(1.0)
            }
        }
    } else {
        0.0
    };
    let r_attr = 1.0 / 30.0;

    let month_factor = 86_400.0 * opts.month_days / (8.0 * 1e9);

    let mut per_kind = Vec::new();

    // 1. Probe (H17 + W5 #9: v2 = 72 B, v3 = 104 B UDP payload)
    let mut max_adap_ms = probe_interval_ms;
    for cand in 1u32..=3 {
        let step_ms = probe_interval_ms.saturating_mul(1u64 << cand);
        if step_ms <= 1000 {
            max_adap_ms = step_ms;
        }
    }
    let q_adap = opts.adaptive_quiet_frac.clamp(0.0, 1.0);
    let adap_factor = (1.0 - q_adap) + q_adap * (probe_interval_ms as f64 / max_adap_ms as f64);
    let probe_pps = (total_tx_count as f64) * (1000.0 / (probe_interval_ms as f64)) * adap_factor;
    let probe_inner_len = if is_v3 {
        inner_l3_bytes(V3_PROBE_PACKET_LEN)
    } else {
        inner_l3_bytes(PROBE_PACKET_LEN)
    };
    let probe_wire_len = if is_v3 {
        v3_probe_wire_bytes(u_ov)
    } else {
        probe_wire_bytes(u_ov)
    };
    let probe_inner_bps = probe_pps * (probe_inner_len as f64) * 8.0;
    let probe_wire_bps = probe_pps * (probe_wire_len as f64) * 8.0;
    per_kind.push(PerKindEstimate {
        kind: "probe",
        pps: probe_pps,
        inner_bps: probe_inner_bps,
        wire_bps: probe_wire_bps,
        monthly_gb: probe_wire_bps * month_factor,
    });

    // 2. MTU (1 probe + 1 ack per transport per mtu_interval_s)
    let mtu_ack_inner = if is_v3 {
        inner_l3_bytes(V3_MTU_ACK_PAYLOAD_LEN)
    } else {
        inner_l3_bytes(MTU_ACK_PAYLOAD_LEN)
    };
    let mtu_ack_wire = if is_v3 {
        v3_mtu_ack_wire_bytes(u_ov)
    } else {
        mtu_ack_wire_bytes(u_ov)
    };
    let mtu_pps = (total_tx_count as f64) * 2.0 / (mtu_interval_s as f64);
    let mtu_inner_bps = (total_tx_count as f64) * ((avg_mtu + mtu_ack_inner) as f64) * 8.0
        / (mtu_interval_s as f64);
    let mtu_wire_bps = (total_tx_count as f64)
        * ((mtu_probe_wire_bytes(avg_mtu, u_ov) + mtu_ack_wire) as f64)
        * 8.0
        / (mtu_interval_s as f64);
    per_kind.push(PerKindEstimate {
        kind: "mtu_probe",
        pps: mtu_pps,
        inner_bps: mtu_inner_bps,
        wire_bps: mtu_wire_bps,
        monthly_gb: mtu_wire_bps * month_factor,
    });

    // 3. EdgeLSA (v2) / MetricLsa (v3 Regime A: 59 B entries + 98 B v3/sig framing)
    let lsa_frags = if is_v3 {
        v3_metric_lsa_fragment_count(degree) as f64
    } else {
        lsa_fragment_count(degree) as f64
    };
    let lsa_orig_inner = if is_v3 {
        v3_metric_lsa_origination_inner_bytes(degree)
    } else {
        lsa_origination_inner_bytes(degree)
    };
    let lsa_orig_wire = if is_v3 {
        v3_metric_lsa_origination_wire_bytes(degree, u_ov)
    } else {
        lsa_origination_wire_bytes(degree, u_ov)
    };
    let lsa_pps = kappa * c_mode * lsa_frags * r_lsa;
    let lsa_inner_bps = kappa * c_mode * (lsa_orig_inner as f64) * r_lsa * 8.0;
    let lsa_wire_bps = kappa * c_mode * (lsa_orig_wire as f64) * r_lsa * 8.0;
    let lsa_blind_wire_bps = kappa * c_blind * (lsa_orig_wire as f64) * r_lsa * 8.0;
    per_kind.push(PerKindEstimate {
        kind: "edge_lsa",
        pps: lsa_pps,
        inner_bps: lsa_inner_bps,
        wire_bps: lsa_wire_bps,
        monthly_gb: lsa_wire_bps * month_factor,
    });

    // 4. EdgeTransport (MsgType 9; +80 B per flooded frame in veer/v3)
    let mut tx_blind_wire_bps = 0.0;
    if multi_adj_count > 0 {
        let tx_pkts = edge_transport_packet_count(multi_adj_count, t_multi) as f64;
        let tx_orig_inner = if is_v3 {
            v3_edge_transport_origination_inner_bytes(multi_adj_count, t_multi)
        } else {
            edge_transport_origination_inner_bytes(multi_adj_count, t_multi)
        };
        let tx_orig_wire = if is_v3 {
            v3_edge_transport_origination_wire_bytes(multi_adj_count, t_multi, u_ov)
        } else {
            edge_transport_origination_wire_bytes(multi_adj_count, t_multi, u_ov)
        };
        let tx_pps = kappa * c_mode * tx_pkts * r_tx;
        let tx_inner_bps = kappa * c_mode * (tx_orig_inner as f64) * r_tx * 8.0;
        let tx_wire_bps = kappa * c_mode * (tx_orig_wire as f64) * r_tx * 8.0;
        tx_blind_wire_bps = kappa * c_blind * (tx_orig_wire as f64) * r_tx * 8.0;
        per_kind.push(PerKindEstimate {
            kind: "edge_transport",
            pps: tx_pps,
            inner_bps: tx_inner_bps,
            wire_bps: tx_wire_bps,
            monthly_gb: tx_wire_bps * month_factor,
        });
    }

    // 5. FlexAlgo + EdgeAttr (+80 B per flooded frame in veer/v3)
    let mut flex_blind_wire_bps = 0.0;
    if flex_algos > 0 {
        let attr_frags = edge_attr_fragment_count(degree) as f64;
        let attr_orig_inner = if is_v3 {
            v3_edge_attr_origination_inner_bytes(degree, srlg_per_edge)
        } else {
            edge_attr_origination_inner_bytes(degree, srlg_per_edge)
        };
        let attr_orig_wire = if is_v3 {
            v3_edge_attr_origination_wire_bytes(degree, srlg_per_edge, u_ov)
        } else {
            edge_attr_origination_wire_bytes(degree, srlg_per_edge, u_ov)
        };
        let attr_pps = c_flex * attr_frags * r_attr;
        let attr_inner_bps = c_flex * (attr_orig_inner as f64) * r_attr * 8.0;
        let attr_wire_bps = c_flex * (attr_orig_wire as f64) * r_attr * 8.0;
        per_kind.push(PerKindEstimate {
            kind: "edge_attr",
            pps: attr_pps,
            inner_bps: attr_inner_bps,
            wire_bps: attr_wire_bps,
            monthly_gb: attr_wire_bps * month_factor,
        });

        let fa_pps = (flex_algos as f64) * c_flex / 15.0;
        let fa_inner_len = if is_v3 {
            inner_l3_bytes(FLEX_ALGO_PACKET_LEN + V3_FLOOD_WRAP_DELTA_BYTES)
        } else {
            inner_l3_bytes(FLEX_ALGO_PACKET_LEN)
        };
        let fa_wire_len = if is_v3 {
            v3_flex_algo_wire_bytes(u_ov)
        } else {
            flex_algo_wire_bytes(u_ov)
        };
        let fa_inner_bps = fa_pps * (fa_inner_len as f64) * 8.0;
        let fa_wire_bps = fa_pps * (fa_wire_len as f64) * 8.0;
        per_kind.push(PerKindEstimate {
            kind: "flex_algo",
            pps: fa_pps,
            inner_bps: fa_inner_bps,
            wire_bps: fa_wire_bps,
            monthly_gb: fa_wire_bps * month_factor,
        });

        flex_blind_wire_bps = c_flex_blind * (attr_orig_wire as f64) * r_attr * 8.0
            + (flex_algos as f64) * c_flex_blind * (fa_wire_len as f64) * 8.0 / 15.0;
    }

    // 6. S-BFD (Gate W1 P2-17: 1.2 probe factor + 1.6 multi-path reflector reply factor).
    let mut sbfd_wire_bps = 0.0;
    if sbfd_policies > 0 {
        let f_pps = 1000.0 / (sbfd_interval_ms as f64);
        // `sbfd_policies` is this node's own sessions, so no division by the mesh size: the hops
        // a node serves for others equal the hops others serve for it.
        let pps = (sbfd_policies as f64) * f_pps * (1.2 * opts.avg_hops + 1.6 * opts.reply_hops);
        let inner_bps = pps * (sbfd_inner_bytes(srv6_overhead) as f64) * 8.0;
        sbfd_wire_bps = pps * (sbfd_wire_bytes(srv6_overhead, u_ov) as f64) * 8.0;
        per_kind.push(PerKindEstimate {
            kind: "sbfd",
            pps,
            inner_bps,
            wire_bps: sbfd_wire_bps,
            monthly_gb: sbfd_wire_bps * month_factor,
        });
    }

    let _ = (ENDPOINT_OBSERVE_PACKET_LEN, PUNCH_COORD_PACKET_LEN);

    let inner_bps: f64 = per_kind.iter().map(|k| k.inner_bps).sum();
    let wire_bps: f64 = per_kind.iter().map(|k| k.wire_bps).sum();
    let monthly_tx_gb = wire_bps * month_factor;
    let blind_wire_bps = probe_wire_bps
        + mtu_wire_bps
        + lsa_blind_wire_bps
        + tx_blind_wire_bps
        + flex_blind_wire_bps
        + sbfd_wire_bps;
    let blind_monthly_tx_gb = blind_wire_bps * month_factor;
    let quota_pct = opts.monthly_quota_gb.map(|q| monthly_tx_gb * 100.0 / q);

    let policies_count = cfg_ref.map(|c| c.policies.len()).unwrap_or(sbfd_policies);
    let prometheus_series = estimate_prometheus_series(
        nodes,
        degree,
        total_tx_count,
        multi_adj_tx_sum,
        policies_count,
        sbfd_policies,
        flex_algos,
        local_edges_only,
    );
    let state_bytes = estimate_state_bytes_aged(
        nodes,
        degree,
        total_tx_count,
        multi_adj_count,
        flex_algos > 0,
        local_edges_only,
        true,
    )
    .render_peak;

    // Headroom checks (L3..L12 + NodeKeyCache + fragment limit + optional monthly quota).
    let caps = FloodCapacities::derive(cfg_ref.and_then(|c| c.probe.max_nodes));
    let mut headroom = Vec::new();
    let n_remote = nodes.saturating_sub(1);

    if n_remote > caps.lsa_origins {
        headroom.push(ScaleFinding {
            id: "L3",
            severity: ScaleSeverity::Fail,
            detail: format!("LsaDb origins {n_remote} exceeds cap {}", caps.lsa_origins),
            remediation: Some("Reduce nodes or keep N <= 256".to_string()),
        });
    } else if (n_remote * 100) / DEFAULT_MAX_LSA_ORIGINS >= 80 {
        headroom.push(ScaleFinding {
            id: "L3",
            severity: ScaleSeverity::Warn,
            detail: format!("LsaDb origins {n_remote}/{DEFAULT_MAX_LSA_ORIGINS} (>= 80%)"),
            remediation: Some("Keep cluster size below 256 origins".to_string()),
        });
    }

    if multi_adj_count > 0 {
        let est_tx_keys = n_remote.saturating_mul(multi_adj_count);
        if est_tx_keys > caps.edge_keys {
            headroom.push(ScaleFinding {
                id: "L4",
                severity: ScaleSeverity::Fail,
                detail: format!(
                    "EdgeTransportDb keys {est_tx_keys} exceeds cap {}",
                    caps.edge_keys
                ),
                remediation: Some("Reduce multi-transport degree or stay <= 8192 keys".to_string()),
            });
        } else if (est_tx_keys * 100) / MAX_FLOOD_EDGE_KEYS >= 80 {
            headroom.push(ScaleFinding {
                id: "L4",
                severity: ScaleSeverity::Warn,
                detail: format!(
                    "EdgeTransportDb keys {est_tx_keys}/{MAX_FLOOD_EDGE_KEYS} (>= 80%)"
                ),
                remediation: Some("Bound multi-transport mesh degree".to_string()),
            });
        }
    }

    if flex_algos > 0 && degree > 0 {
        let est_attr = n_remote.saturating_mul(degree);
        if est_attr > caps.edge_keys {
            headroom.push(ScaleFinding {
                id: "L5",
                severity: ScaleSeverity::Fail,
                detail: format!("EdgeAttr keys {est_attr} exceeds cap {}", caps.edge_keys),
                remediation: Some("Reduce Flex-Algo mesh density".to_string()),
            });
        } else if (est_attr * 100) / MAX_FLOOD_EDGE_KEYS >= 80 {
            headroom.push(ScaleFinding {
                id: "L5",
                severity: ScaleSeverity::Warn,
                detail: format!("EdgeAttr keys {est_attr}/{MAX_FLOOD_EDGE_KEYS} (>= 80%)"),
                remediation: Some("Bound Flex-Algo mesh degree".to_string()),
            });
        }
    }

    if !local_edges_only && prometheus_series > 10_000 {
        headroom.push(ScaleFinding {
            id: "L6",
            severity: ScaleSeverity::Warn,
            detail: format!(
                "estimated {prometheus_series} Prometheus series (> 10,000) with prometheus_local_edges_only = false"
            ),
            remediation: Some("Set prometheus_local_edges_only = true".to_string()),
        });
    }

    let sbfd_tables = cfg_ref
        .map(count_sbfd_rule_tables)
        .unwrap_or_else(|| sbfd_policies.saturating_mul(2));
    if sbfd_tables > MAX_SBFD_RULE_SLOTS {
        headroom.push(ScaleFinding {
            id: "L7",
            severity: ScaleSeverity::Fail,
            detail: format!("S-BFD probe tables {sbfd_tables} > {MAX_SBFD_RULE_SLOTS}"),
            remediation: Some("Keep distinct fast-probe tables <= 299".to_string()),
        });
    } else if sbfd_tables >= 240 {
        headroom.push(ScaleFinding {
            id: "L7",
            severity: ScaleSeverity::Warn,
            detail: format!("S-BFD probe tables {sbfd_tables}/{MAX_SBFD_RULE_SLOTS} (>= 80%)"),
            remediation: Some("Keep distinct fast-probe tables < 299".to_string()),
        });
    }

    let est_fds = total_tx_count.saturating_add(DEFAULT_FIXED_FDS);
    if est_fds > DEFAULT_SYSTEMD_NOFILE {
        headroom.push(ScaleFinding {
            id: "L8",
            severity: ScaleSeverity::Fail,
            detail: format!(
                "estimated {est_fds} FDs exceeds packaged LimitNOFILE={DEFAULT_SYSTEMD_NOFILE}"
            ),
            remediation: Some("Raise LimitNOFILE in a veerd.service systemd drop-in".to_string()),
        });
    } else if (est_fds * 100) / DEFAULT_SYSTEMD_NOFILE >= 80 {
        headroom.push(ScaleFinding {
            id: "L8",
            severity: ScaleSeverity::Warn,
            detail: format!("estimated {est_fds}/{DEFAULT_SYSTEMD_NOFILE} FDs (>= 80%)"),
            remediation: Some("Consider raising LimitNOFILE in veerd.service".to_string()),
        });
    }

    if degree.div_ceil(MAX_LSA_ENTRIES) > 16 {
        headroom.push(ScaleFinding {
            id: "L_FRAG",
            severity: ScaleSeverity::Fail,
            detail: format!("degree {degree} needs > 16 LSA fragments (max 256 adjacencies)"),
            remediation: Some("Keep degree <= 256".to_string()),
        });
    }

    if relay_mode == RelayMode::Blind && degree >= 16 {
        headroom.push(ScaleFinding {
            id: "L10",
            severity: ScaleSeverity::Warn,
            detail: format!(
                "relay_mode = \"blind\" at degree {degree} produces O(d^2) relay amplification"
            ),
            remediation: Some("Use relay_mode = \"demand\" with relay_rho = 2".to_string()),
        });
    }

    if lsa_min_interval_ms == 0 {
        headroom.push(ScaleFinding {
            id: "L11",
            severity: ScaleSeverity::Warn,
            detail: "lsa_min_interval_ms = 0 disables origination damping".to_string(),
            remediation: Some("Set lsa_min_interval_ms = 2000".to_string()),
        });
    }

    if state_bytes > 12 * 1024 * 1024 {
        headroom.push(ScaleFinding {
            id: "L12",
            severity: ScaleSeverity::Warn,
            detail: format!(
                "estimated control-plane state + /metrics render {:.2} MiB > 12 MiB",
                state_bytes as f64 / (1024.0 * 1024.0)
            ),
            remediation: Some("Enable prometheus_local_edges_only = true".to_string()),
        });
    }

    if nodes > DEFAULT_MAX_LSA_ORIGINS {
        let ttl = cfg_ref.map_or(4, |c| c.lsa_flood_ttl);
        let d_est = estimated_mesh_diameter(nodes, degree);
        if ttl < d_est {
            headroom.push(ScaleFinding {
                id: "L16",
                severity: ScaleSeverity::Warn,
                detail: format!(
                    "lsa_flood_ttl = {ttl} < estimated mesh diameter D_est = {d_est} (N={nodes}, degree={degree})"
                ),
                remediation: Some(format!("Raise lsa_flood_ttl >= {d_est}")),
            });
        }
    }

    if let (Some(q), Some(pct)) = (opts.monthly_quota_gb, quota_pct) {
        if pct > 100.0 {
            headroom.push(ScaleFinding {
                id: "QUOTA",
                severity: ScaleSeverity::Fail,
                detail: format!(
                    "estimated monthly TX {monthly_tx_gb:.1} GB exceeds --monthly-quota-gb {q:.1} GB ({pct:.1}%)"
                ),
                remediation: Some(
                    "Use relay_mode = \"demand\", increase lsa_min_interval_ms, or reduce mesh degree"
                        .to_string(),
                ),
            });
        } else if pct >= 80.0 {
            headroom.push(ScaleFinding {
                id: "QUOTA",
                severity: ScaleSeverity::Warn,
                detail: format!(
                    "estimated monthly TX {monthly_tx_gb:.1} GB is {pct:.1}% of --monthly-quota-gb {q:.1} GB"
                ),
                remediation: Some("Monitor control-plane quota headroom".to_string()),
            });
        }
    }

    Ok(EstimateReport {
        inputs: EstimateInputs {
            nodes,
            degree,
            transports_per_adj,
            multi_transport_adjs: multi_adj_count,
            transports_on_multi_adj: t_multi,
            underlay,
            relay_mode,
            rho,
            origination: opts.origination,
            lsa_min_interval_ms,
            lsa_refresh_s,
            probe_interval_ms,
            mtu_interval_s,
            loss_rate: opts.loss_rate,
            unhealthy_frac: opts.unhealthy_frac,
            flex_algos,
            srlg_per_edge,
            sbfd_policies,
            avg_hops: opts.avg_hops,
            reply_hops: opts.reply_hops,
            dual_send_factor: kappa,
            local_edges_only,
            month_days: opts.month_days,
            monthly_quota_gb: opts.monthly_quota_gb,
            wire_epoch,
            backend: backend_kind.as_str(),
        },
        assumptions,
        per_kind,
        totals: EstimateTotals {
            inner_bps,
            wire_bps,
            monthly_tx_gb,
            quota_pct,
            blind_wire_bps,
            blind_monthly_tx_gb,
            lsa_orig_hz: r_lsa,
        },
        prometheus_series,
        state_bytes,
        headroom,
    })
}

pub fn run_estimate(opts: &EstimateOptions) -> Result<i32, String> {
    let rep = compute_estimate(opts)?;
    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rep).map_err(|e| format!("json render: {e}"))?
        );
    } else {
        println!(
            "veerctl estimate: N={} d={} T_avg={:.2} underlay={:?} relay={} (rho={}) orig={:?} loss={:.2}%",
            rep.inputs.nodes,
            rep.inputs.degree,
            rep.inputs.transports_per_adj,
            rep.inputs.underlay,
            rep.inputs.relay_mode.as_str(),
            rep.inputs.rho,
            rep.inputs.origination,
            rep.inputs.loss_rate * 100.0
        );
        for a in &rep.assumptions {
            println!("  note: {a}");
        }
        println!();
        println!(
            "{:<16} {:>10} {:>12} {:>12} {:>12}",
            "Kind", "PPS", "Inner kbps", "Wire kbps", "Month GB"
        );
        for k in &rep.per_kind {
            println!(
                "{:<16} {:>10.1} {:>12.1} {:>12.1} {:>12.2}",
                k.kind,
                k.pps,
                k.inner_bps / 1e3,
                k.wire_bps / 1e3,
                k.monthly_gb
            );
        }
        println!(
            "{:<16} {:>10} {:>12.1} {:>12.1} {:>12.2}",
            "TOTAL",
            "-",
            rep.totals.inner_bps / 1e3,
            rep.totals.wire_bps / 1e3,
            rep.totals.monthly_tx_gb
        );
        if rep.inputs.relay_mode == RelayMode::Demand {
            let ratio = if rep.totals.wire_bps > 0.0 {
                rep.totals.blind_wire_bps / rep.totals.wire_bps
            } else {
                1.0
            };
            println!(
                "  vs blind relay: {:.1} kbps ({:.1} GB/mo) => {:.2}x total reduction (LSA orig {:.3} Hz)",
                rep.totals.blind_wire_bps / 1e3,
                rep.totals.blind_monthly_tx_gb,
                ratio,
                rep.totals.lsa_orig_hz
            );
        }
        println!(
            "  Prometheus series: {} (local_edges_only={}) | est state+render: {:.2} MiB",
            rep.prometheus_series,
            rep.inputs.local_edges_only,
            rep.state_bytes as f64 / (1024.0 * 1024.0)
        );
        if !rep.headroom.is_empty() {
            println!();
            println!("Headroom findings:");
            for f in &rep.headroom {
                let tag = match f.severity {
                    ScaleSeverity::Fail => "FAIL",
                    ScaleSeverity::Warn => "WARN",
                    ScaleSeverity::Info => "INFO",
                };
                println!("  [{tag}] [{}] {}", f.id, f.detail);
                if let Some(ref r) = f.remediation {
                    println!("         remediation: {r}");
                }
            }
        }
    }
    Ok(rep.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_reference_table_matches_plan_section_344() {
        // Section 3.4.4 reference table: IPv4 underlay, T=1, p=0, refresh=4s, no Flex/S-BFD.
        let expected = [
            (10usize, 123.8f64, 108.2f64, 36.1f64),
            (20, 261.4, 1022.4, 161.4),
            (32, 426.6, 4105.4, 397.3),
            (50, 674.2, 16749.4, 1025.5),
        ];
        for (n, exp_probe, exp_blind_lsa, exp_demand_lsa) in expected {
            let opts_d = EstimateOptions {
                nodes: Some(n),
                relay_mode: Some(RelayMode::Demand),
                rho: Some(2),
                ..Default::default()
            };
            let rep_d = compute_estimate(&opts_d).unwrap();
            let probe = rep_d.per_kind.iter().find(|k| k.kind == "probe").unwrap();
            let lsa_d = rep_d
                .per_kind
                .iter()
                .find(|k| k.kind == "edge_lsa")
                .unwrap();
            assert!(
                (probe.wire_bps / 1e3 - exp_probe).abs() < 0.1,
                "N={n}: probe {:.2} != {exp_probe}",
                probe.wire_bps / 1e3
            );
            assert!(
                (lsa_d.wire_bps / 1e3 - exp_demand_lsa).abs() < 0.1,
                "N={n}: demand LSA {:.2} != {exp_demand_lsa}",
                lsa_d.wire_bps / 1e3
            );

            let mut opts_b = opts_d.clone();
            opts_b.relay_mode = Some(RelayMode::Blind);
            let rep_b = compute_estimate(&opts_b).unwrap();
            let lsa_b = rep_b
                .per_kind
                .iter()
                .find(|k| k.kind == "edge_lsa")
                .unwrap();
            assert!(
                (lsa_b.wire_bps / 1e3 - exp_blind_lsa).abs() < 0.1,
                "N={n}: blind LSA {:.2} != {exp_blind_lsa}",
                lsa_b.wire_bps / 1e3
            );
        }
    }

    #[test]
    fn limiter_sim_bounds_rate_under_loss() {
        let hz0 = simulate_v05_origination_hz(49, 0.0, 2000, 4);
        assert!((hz0 - 0.25).abs() < 1e-9);
        // Under 5% loss with 49 peers, v0.5 limiter bounds origination rate <= 0.5 Hz.
        let hz_loss = simulate_v05_origination_hz(49, 0.05, 2000, 4);
        assert!((0.25..=0.51).contains(&hz_loss), "hz_loss={hz_loss}");
        // Under 0.1% loss with 49 peers, 3-step Skellam tail keeps rate close to 0.25 Hz.
        let hz_low = simulate_v05_origination_hz(49, 0.001, 2000, 4);
        assert!(hz_low < 0.30, "hz_low={hz_low}");
    }

    #[test]
    fn sbfd_tx_is_per_node_not_divided_by_mesh_size() {
        let sbfd_pps = |nodes: usize| {
            compute_estimate(&EstimateOptions {
                nodes: Some(nodes),
                sbfd_policies: Some(1),
                sbfd_interval_ms: Some(20),
                avg_hops: 1.0,
                reply_hops: 1.0,
                ..Default::default()
            })
            .unwrap()
            .per_kind
            .iter()
            .find(|k| k.kind == "sbfd")
            .unwrap()
            .pps
        };
        // 50 probes/s, 1.2 probe and 1.6 reply factors.
        for nodes in [4, 10, 50] {
            assert!((sbfd_pps(nodes) - 140.0).abs() < 1e-9, "nodes={nodes}");
        }
    }

    #[test]
    fn v3_edge_transport_keeps_the_lsa_refresh() {
        let hz = |wire_epoch| {
            let rep = compute_estimate(&EstimateOptions {
                nodes: Some(10),
                transports: Some(2),
                multi_transport_frac: Some(1.0),
                loss_rate: 0.0,
                wire_epoch: Some(wire_epoch),
                ..Default::default()
            })
            .unwrap();
            let rate = |kind: &str| rep.per_kind.iter().find(|k| k.kind == kind).unwrap().pps;
            (rate("edge_lsa"), rate("edge_transport"))
        };
        let (lsa_v2, tx_v2) = hz(WireEpochArg::V2);
        let (lsa_v3, tx_v3) = hz(WireEpochArg::V3);
        // MetricLsa drops from the 4 s to the 30 s cadence; EdgeTransport does not move.
        assert!((lsa_v3 / lsa_v2 - 4.0 / 30.0).abs() < 1e-9);
        assert!((tx_v3 - tx_v2).abs() < 1e-9, "{tx_v3} != {tx_v2}");
    }

    #[test]
    fn config_vs_parametric_parity_on_example_toml() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let raw = std::fs::read_to_string(root.join("config/veerd.example.toml")).unwrap();
        let sanitized = raw.replace("<NODE_MGMT_IP>", "127.0.0.1").replace(
            "<64_HEX_CHAR_PSK>",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        );
        let tmp = std::env::temp_dir().join("veer_estimate_parity_test.toml");
        std::fs::write(&tmp, sanitized).unwrap();
        let cfg_opts = EstimateOptions {
            config: Some(tmp.clone()),
            ..Default::default()
        };
        let cfg_rep = compute_estimate(&cfg_opts).unwrap();
        let _ = std::fs::remove_file(&tmp);

        let param_opts = EstimateOptions {
            nodes: Some(cfg_rep.inputs.nodes),
            degree: Some(cfg_rep.inputs.degree),
            transports: Some(1),
            relay_mode: Some(cfg_rep.inputs.relay_mode),
            rho: Some(cfg_rep.inputs.rho),
            lsa_min_interval_ms: Some(cfg_rep.inputs.lsa_min_interval_ms),
            lsa_refresh_s: Some(cfg_rep.inputs.lsa_refresh_s),
            probe_interval_ms: Some(cfg_rep.inputs.probe_interval_ms),
            mtu_interval_s: Some(cfg_rep.inputs.mtu_interval_s),
            sbfd_policies: Some(cfg_rep.inputs.sbfd_policies),
            ..Default::default()
        };
        let param_rep = compute_estimate(&param_opts).unwrap();
        assert!((cfg_rep.totals.wire_bps - param_rep.totals.wire_bps).abs() < 1e-6);
        assert!((cfg_rep.totals.inner_bps - param_rep.totals.inner_bps).abs() < 1e-6);
    }

    #[test]
    fn adaptive_quiet_frac_models_h17_probe_reduction() {
        let base = compute_estimate(&EstimateOptions {
            nodes: Some(32),
            relay_mode: Some(RelayMode::Demand),
            loss_rate: 0.0,
            adaptive_quiet_frac: 0.0,
            ..Default::default()
        })
        .unwrap();
        let adap_v2 = compute_estimate(&EstimateOptions {
            nodes: Some(32),
            relay_mode: Some(RelayMode::Demand),
            loss_rate: 0.0,
            adaptive_quiet_frac: 1.0,
            ..Default::default()
        })
        .unwrap();
        let base_probe = base
            .per_kind
            .iter()
            .find(|k| k.kind == "probe")
            .unwrap()
            .inner_bps;
        let adap_probe = adap_v2
            .per_kind
            .iter()
            .find(|k| k.kind == "probe")
            .unwrap()
            .inner_bps;
        // Exact -87.5% probe TX reduction at steady k=3 (800 ms vs 100 ms base).
        assert!((adap_probe / base_probe - 0.125).abs() < 1e-9);
        // Combined veer/v3 Regime A (metric_refresh_s = 30) + H17 adaptive quiet cadence:
        let adap_v3 = compute_estimate(&EstimateOptions {
            nodes: Some(32),
            relay_mode: Some(RelayMode::Demand),
            loss_rate: 0.0,
            lsa_refresh_s: Some(30),
            adaptive_quiet_frac: 1.0,
            ..Default::default()
        })
        .unwrap();
        assert!(
            adap_v3.totals.inner_bps / 1000.0 <= 378.0,
            "S-N32-demand-L0-adaptive model {:.1} kbps > 378 kbps",
            adap_v3.totals.inner_bps / 1000.0
        );
    }

    /// W5 #9: `veerctl estimate --wire-epoch v3` models 104 B probes, +80 B flooded frames,
    /// and 59 B `MetricLsa` entries accurately vs `v2`.
    #[test]
    fn estimate_v3_probe_104b_flood_plus80b() {
        let base_opts = EstimateOptions {
            nodes: Some(20),
            degree: Some(10),
            transports: Some(2),
            multi_transport_frac: Some(1.0),
            flex_algos: Some(1),
            lsa_refresh_s: Some(4),
            loss_rate: 0.0,
            wire_epoch: Some(WireEpochArg::V2),
            ..Default::default()
        };
        let v2 = compute_estimate(&base_opts).unwrap();
        let v3 = compute_estimate(&EstimateOptions {
            wire_epoch: Some(WireEpochArg::V3),
            ..base_opts
        })
        .unwrap();

        let p_v2 = v2.per_kind.iter().find(|k| k.kind == "probe").unwrap();
        let p_v3 = v3.per_kind.iter().find(|k| k.kind == "probe").unwrap();
        assert!((p_v2.pps - p_v3.pps).abs() < 1e-9);
        // Probe inner L3 bytes: v2 = 72 + 28 = 100 B, v3 = 104 + 28 = 132 B.
        let bytes_per_pkt_v2 = p_v2.inner_bps / (8.0 * p_v2.pps);
        let bytes_per_pkt_v3 = p_v3.inner_bps / (8.0 * p_v3.pps);
        assert!((bytes_per_pkt_v2 - 100.0).abs() < 1e-9);
        assert!((bytes_per_pkt_v3 - 132.0).abs() < 1e-9);

        // Flooded frames (edge_transport, edge_attr, flex_algo): exactly +80 B per frame.
        for kind in ["edge_transport", "edge_attr", "flex_algo"] {
            let kv2 = v2.per_kind.iter().find(|k| k.kind == kind).unwrap();
            let kv3 = v3.per_kind.iter().find(|k| k.kind == kind).unwrap();
            let b2 = kv2.inner_bps / (8.0 * kv2.pps);
            let b3 = kv3.inner_bps / (8.0 * kv3.pps);
            assert!(
                ((b3 - b2) - 80.0).abs() < 1e-6,
                "{kind} v3 inner bytes delta {:.2} != +80 B",
                b3 - b2
            );
        }

        // MetricLsa (degree=10 -> 1 fragment): 98 + 10 * 59 + 28 = 716 B inner L3 vs v2 EdgeLsa 24 + 10*60 + 16 + 28 = 668 B.
        let l2 = v2.per_kind.iter().find(|k| k.kind == "edge_lsa").unwrap();
        let l3 = v3.per_kind.iter().find(|k| k.kind == "edge_lsa").unwrap();
        let lb2 = l2.inner_bps / (8.0 * l2.pps);
        let lb3 = l3.inner_bps / (8.0 * l3.pps);
        assert!((lb2 - 668.0).abs() < 1e-6);
        assert!((lb3 - 716.0).abs() < 1e-6);

        // CLI flag parsing works for --wire-epoch v3.
        let parsed = parse_estimate_args(&[
            "--nodes".into(),
            "10".into(),
            "--wire-epoch".into(),
            "v3".into(),
        ])
        .unwrap();
        assert_eq!(parsed.wire_epoch, Some(WireEpochArg::V3));
    }
}
