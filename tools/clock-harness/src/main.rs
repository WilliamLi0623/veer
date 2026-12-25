// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic synthetic clock evaluation harness for `veer`'s measurement core.
//! Exercises `IncomingEdgeStats`, `solve_gauge_warm_at`, and `solve_color10_with_fallback`
//! across 13 scenarios (step, slow ramp, permanent asymmetry, crystal frequency shift,
//! recovery, 2-node attribution expiry, 4-node full mesh, 6-node sub-ms intra-region noise,
//! adaptive probe cadence, 4-node one-way sub-threshold sawtooth + burst congestion, and
//! the base cadence held on links that carry data)
//! and compares against RTT/2.

use std::collections::BTreeMap;
use veer_common::{EdgeKey, NodeId};
use veer_cspf::{
    solve_color10_with_fallback, AntiFlapConfig, AntiFlapState, GraphEdge, Proposal, TopologyGraph,
};
use veer_probe::cadence::{compute_probe_silent_thr_ns, hold_on_new_epoch, step_ladder, CarryMap};
use veer_probe::gauge::{solve_gauge_warm_at, DirectedObservation, GaugeWarmState};
use veer_probe::stats::IncomingEdgeStats;

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn uniform(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    fn exp_ms(&mut self, mean_ms: f64) -> f64 {
        let u = self.uniform().max(1e-12);
        -mean_ms * u.ln()
    }
}

struct ScenarioDef {
    name: &'static str,
    nodes: usize,
    duration_s: u64,
    step_at_s: u64,
    kind: ScenarioKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScenarioKind {
    Control,
    StepBA80,
    SlowRampBA80,
    StaticAsym10_50,
    FreqShiftB5ppm,
    StepBA40Recover,
}

struct ScenarioResult {
    name: &'static str,
    route_secs: u64,
    veer_wrong: u64,
    rtt2_wrong: u64,
    max_read_err_ms: f64,
    min_clean_edge_ms: f64,
    max_path_diff_err_ms: f64,
    attr_expired_after_1h: Option<bool>,
}

fn true_delay_ms(kind: ScenarioKind, u: u16, v: u16, t_s: u64, step_at_s: u64) -> f64 {
    let base = match (u, v) {
        (1, 2) | (2, 1) => 20.0,
        (1, 3) | (3, 1) => 15.0,
        (2, 3) | (3, 2) => 15.0,
        (1, 4) | (4, 1) => 25.0,
        (2, 4) | (4, 2) => 25.0,
        (3, 4) | (4, 3) => 22.0,
        _ => 20.0,
    };
    match kind {
        ScenarioKind::Control | ScenarioKind::FreqShiftB5ppm => base,
        ScenarioKind::StepBA80 => {
            if u == 2 && v == 1 && t_s >= step_at_s {
                base + 80.0
            } else {
                base
            }
        }
        ScenarioKind::SlowRampBA80 => {
            if u == 2 && v == 1 && t_s >= step_at_s {
                let prog = ((t_s - step_at_s) as f64 / 7200.0).min(1.0);
                base + 80.0 * prog
            } else {
                base
            }
        }
        ScenarioKind::StaticAsym10_50 => match (u, v) {
            (1, 2) => 10.0,
            (2, 1) => 50.0,
            _ => base,
        },
        ScenarioKind::StepBA40Recover => {
            if u == 2 && v == 1 && t_s >= step_at_s && t_s < step_at_s + 10_800 {
                base + 40.0
            } else {
                base
            }
        }
    }
}

fn node_clock_ns(kind: ScenarioKind, node: u16, true_t_s: f64, step_at_s: u64) -> i64 {
    let base_offset_s = match node {
        1 => 10.0,
        2 => 10.75,
        3 => 9.10,
        4 => 11.40,
        _ => 10.0,
    };
    let drift_ppm = match node {
        1 => 12.0,
        2 => -8.0,
        3 => 30.0,
        4 => -21.0,
        _ => 0.0,
    };
    let extra_s =
        if kind == ScenarioKind::FreqShiftB5ppm && node == 2 && true_t_s >= step_at_s as f64 {
            (true_t_s - step_at_s as f64) * 5e-6
        } else {
            0.0
        };
    ((true_t_s + base_offset_s + true_t_s * drift_ppm * 1e-6 + extra_s) * 1e9).round() as i64
}

fn true_best_delay(delays: &BTreeMap<(u16, u16), f64>, src: u16, dst: u16, n: usize) -> f64 {
    let mut best = *delays.get(&(src, dst)).unwrap_or(&f64::INFINITY);
    for mid in 1..=n as u16 {
        if mid != src && mid != dst {
            if let (Some(&d1), Some(&d2)) = (delays.get(&(src, mid)), delays.get(&(mid, dst))) {
                if d1 + d2 < best {
                    best = d1 + d2;
                }
            }
        }
    }
    best
}

fn path_true_delay(delays: &BTreeMap<(u16, u16), f64>, hops: &[NodeId]) -> f64 {
    let mut s = 0.0;
    for w in hops.windows(2) {
        s += delays[&(w[0].get(), w[1].get())];
    }
    s
}

fn run_scenario(def: &ScenarioDef, seed: u64) -> ScenarioResult {
    let mut rng = Rng(seed);
    let mut stats: BTreeMap<EdgeKey, IncomingEdgeStats> = BTreeMap::new();
    let mut edges_list = Vec::new();
    for u in 1..=def.nodes as u16 {
        for v in 1..=def.nodes as u16 {
            if u != v {
                let k = EdgeKey::new(NodeId::new(u).unwrap(), NodeId::new(v).unwrap());
                stats.insert(k, IncomingEdgeStats::new(0.2, 200));
                edges_list.push((u, v, k));
            }
        }
    }
    let mut warm = GaugeWarmState::default();
    let mut seqs: BTreeMap<EdgeKey, u64> = BTreeMap::new();
    let mut route_secs = 0u64;
    let mut veer_wrong = 0u64;
    let mut rtt2_wrong = 0u64;
    let mut max_read_err_ms = 0.0f64;
    let mut min_clean_edge_ms = f64::INFINITY;
    let mut max_path_diff_err_ms = 0.0f64;
    let mut saw_attr_expired = false;

    let probes_per_sec = 5u64;
    for t_s in 0..def.duration_s {
        let mut true_map = BTreeMap::new();
        for &(u, v, k) in &edges_list {
            let td = true_delay_ms(def.kind, u, v, t_s, def.step_at_s);
            true_map.insert((u, v), td);
            let st = stats.get_mut(&k).unwrap();
            for p in 0..probes_per_sec {
                let t_tx_s = t_s as f64 + (p as f64) * 0.2;
                let spike = if rng.uniform() < 0.02 {
                    10.0 + rng.uniform() * 10.0
                } else {
                    0.0
                };
                let noise_ms = rng.exp_ms(0.5) + spike;
                let t_rx_s = t_tx_s + (td + noise_ms) / 1000.0;
                let tx_ns = node_clock_ns(def.kind, u, t_tx_s, def.step_at_s);
                let rx_ns = node_clock_ns(def.kind, v, t_rx_s, def.step_at_s);
                let s = seqs.entry(k).or_insert(0);
                *s += 1;
                st.record_probe(1, *s, tx_ns, rx_ns, 1, 0, 0, 0);
            }
            let tick_ns = node_clock_ns(def.kind, v, (t_s + 1) as f64, def.step_at_s);
            st.tick_1s(tick_ns);
        }

        // Warm-up first 15 s before scoring.
        let anchor_now_ns = node_clock_ns(def.kind, 1, (t_s + 1) as f64, def.step_at_s);
        let mut obs = BTreeMap::new();
        for &(_u, v, k) in &edges_list {
            let v_now_ns = node_clock_ns(def.kind, v, (t_s + 1) as f64, def.step_at_s);
            if let Some(sn) = stats[&k].snapshot(v_now_ns) {
                obs.insert(
                    k,
                    DirectedObservation {
                        raw_offset_ns: sn.raw_offset_ns,
                        baseline_offset_ns: sn.baseline_offset_ns,
                        p95_offset_ns: sn.p95_offset_ns,
                        jitter_ms: sn.jitter_ms,
                        loss_short: sn.loss_short,
                        loss_long: sn.loss_long,
                        capacity_mbps: 1000.0,
                        residual_mbps: 900.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: sn.link_down,
                    },
                );
            }
        }
        let Some(sol) = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm, anchor_now_ns)
        else {
            continue;
        };

        if t_s < 60 {
            continue;
        }
        let in_step_transient = match def.kind {
            ScenarioKind::StepBA80 => t_s >= def.step_at_s && t_s < def.step_at_s + 15,
            ScenarioKind::StepBA40Recover => {
                (t_s >= def.step_at_s && t_s < def.step_at_s + 15)
                    || (t_s >= def.step_at_s + 10_800 && t_s < def.step_at_s + 10_815)
            }
            _ => false,
        };

        let mut g_veer = TopologyGraph::new();
        let mut g_rtt2 = TopologyGraph::new();
        for (&k, e) in &sol.edges {
            let td = true_map[&(k.src.get(), k.dst.get())];
            if def.kind != ScenarioKind::StaticAsym10_50 && !in_step_transient {
                let err = (e.delay_ms - td).abs();
                if err > max_read_err_ms {
                    max_read_err_ms = err;
                }
            }
            if def.kind == ScenarioKind::StepBA80
                && def.nodes >= 3
                && k.src.get() == 3
                && k.dst.get() == 1
                && e.delay_ms < min_clean_edge_ms
            {
                min_clean_edge_ms = e.delay_ms;
            }
            if def.nodes == 2
                && def.kind == ScenarioKind::StepBA80
                && t_s > def.step_at_s + 3700
                && !e.attribution_valid
            {
                saw_attr_expired = true;
            }
            g_veer.insert_edge(
                k.src,
                k.dst,
                GraphEdge {
                    delay_ms: e.delay_ms,
                    jitter_ms: e.jitter_ms,
                    loss_ratio: e.loss_long,
                    rtt_ms: e.rtt_ms.unwrap_or(0.0),
                    capacity_mbps: e.capacity_mbps,
                    residual_mbps: e.residual_mbps,
                    effective_mtu: e.effective_mtu,
                    mtu_verified: e.mtu_verified,
                    link_down: e.link_down,
                },
            );
            g_rtt2.insert_edge(
                k.src,
                k.dst,
                GraphEdge {
                    delay_ms: e.rtt_ms.unwrap_or(0.0) / 2.0,
                    jitter_ms: e.jitter_ms,
                    loss_ratio: e.loss_long,
                    rtt_ms: e.rtt_ms.unwrap_or(0.0),
                    capacity_mbps: e.capacity_mbps,
                    residual_mbps: e.residual_mbps,
                    effective_mtu: e.effective_mtu,
                    mtu_verified: e.mtu_verified,
                    link_down: e.link_down,
                },
            );
        }

        if def.nodes >= 3 && !in_step_transient {
            // Check path-difference gauge invariance between B->A direct vs B->C->A.
            let k_ba = EdgeKey::new(NodeId::new(2).unwrap(), NodeId::new(1).unwrap());
            let k_bc = EdgeKey::new(NodeId::new(2).unwrap(), NodeId::new(3).unwrap());
            let k_ca = EdgeKey::new(NodeId::new(3).unwrap(), NodeId::new(1).unwrap());
            if let (Some(e_ba), Some(e_bc), Some(e_ca)) = (
                sol.edges.get(&k_ba),
                sol.edges.get(&k_bc),
                sol.edges.get(&k_ca),
            ) {
                let est_diff = e_ba.delay_ms - (e_bc.delay_ms + e_ca.delay_ms);
                let tru_diff = true_map[&(2, 1)] - (true_map[&(2, 3)] + true_map[&(3, 1)]);
                let err = (est_diff - tru_diff).abs();
                if err > max_path_diff_err_ms {
                    max_path_diff_err_ms = err;
                }
            }
        }

        if def.nodes >= 3 {
            let n1 = NodeId::new(1).unwrap();
            let n2 = NodeId::new(2).unwrap();
            for (src, dst) in [(n1, n2), (n2, n1)] {
                let opt = true_best_delay(&true_map, src.get(), dst.get(), def.nodes);
                route_secs += 1;
                if let Some((p, _)) = solve_color10_with_fallback(&g_veer, src, dst, 5, 0.5, false)
                {
                    if path_true_delay(&true_map, &p.hops) > opt + 0.5 {
                        veer_wrong += 1;
                    }
                } else {
                    veer_wrong += 1;
                }
                if let Some((p, _)) = solve_color10_with_fallback(&g_rtt2, src, dst, 5, 0.5, false)
                {
                    if path_true_delay(&true_map, &p.hops) > opt + 0.5 {
                        rtt2_wrong += 1;
                    }
                } else {
                    rtt2_wrong += 1;
                }
            }
        }
    }

    let attr_expired_after_1h = if def.nodes == 2 && def.kind == ScenarioKind::StepBA80 {
        Some(saw_attr_expired)
    } else {
        None
    };

    ScenarioResult {
        name: def.name,
        route_secs,
        veer_wrong,
        rtt2_wrong,
        max_read_err_ms,
        min_clean_edge_ms,
        max_path_diff_err_ms,
        attr_expired_after_1h,
    }
}

fn main() {
    let enforce = std::env::args().any(|a| a == "--assert");
    let scenarios = [
        ScenarioDef {
            name: "S0_control",
            nodes: 3,
            duration_s: 14_400,
            step_at_s: 14_400,
            kind: ScenarioKind::Control,
        },
        ScenarioDef {
            name: "S1_step80_30m",
            nodes: 3,
            duration_s: 14_400,
            step_at_s: 1_800,
            kind: ScenarioKind::StepBA80,
        },
        ScenarioDef {
            name: "S1_2n_step80",
            nodes: 2,
            duration_s: 14_400,
            step_at_s: 1_800,
            kind: ScenarioKind::StepBA80,
        },
        ScenarioDef {
            name: "S1L_step80_2h30m",
            nodes: 3,
            duration_s: 14_400,
            step_at_s: 9_000,
            kind: ScenarioKind::StepBA80,
        },
        ScenarioDef {
            name: "S3_ramp80_2h",
            nodes: 3,
            duration_s: 14_400,
            step_at_s: 1_800,
            kind: ScenarioKind::SlowRampBA80,
        },
        ScenarioDef {
            name: "S4_static_10_50",
            nodes: 3,
            duration_s: 7_200,
            step_at_s: 0,
            kind: ScenarioKind::StaticAsym10_50,
        },
        ScenarioDef {
            name: "S5_freq_5ppm",
            nodes: 3,
            duration_s: 14_400,
            step_at_s: 1_800,
            kind: ScenarioKind::FreqShiftB5ppm,
        },
        ScenarioDef {
            name: "S6_4node_step80",
            nodes: 4,
            duration_s: 14_400,
            step_at_s: 1_800,
            kind: ScenarioKind::StepBA80,
        },
        ScenarioDef {
            name: "S7_step40_recov",
            nodes: 3,
            duration_s: 18_000,
            step_at_s: 1_800,
            kind: ScenarioKind::StepBA40Recover,
        },
    ];

    println!("| Scenario | Route-sec | veer wrong | RTT/2 wrong | Max read err (ms) | Max path-diff err (ms) | Notes |");
    println!("| :--- | ---: | ---: | ---: | ---: | ---: | :--- |");
    let mut tot_rs = 0u64;
    let mut tot_vw = 0u64;
    let mut tot_rw = 0u64;
    let mut failures = Vec::new();

    for (idx, sc) in scenarios.iter().enumerate() {
        let r = run_scenario(sc, 0x5eed_c10c_0000_0001u64 + idx as u64);
        tot_rs += r.route_secs;
        tot_vw += r.veer_wrong;
        tot_rw += r.rtt2_wrong;
        let note = match r.attr_expired_after_1h {
            Some(true) => "attr_valid=false after 1h".to_string(),
            Some(false) => "MISSING attr expiry!".to_string(),
            None if sc.kind == ScenarioKind::StaticAsym10_50 => {
                "unidentifiable abs OWD".to_string()
            }
            None if r.min_clean_edge_ms.is_finite() => {
                format!("min C->A={:.1} ms", r.min_clean_edge_ms)
            }
            None => "ok".to_string(),
        };
        let err_str = if sc.kind == ScenarioKind::StaticAsym10_50 {
            "n/a".to_string()
        } else {
            format!("{:.2}", r.max_read_err_ms)
        };
        println!(
            "| {} | {} | {} | {} | {} | {:.2} | {} |",
            r.name, r.route_secs, r.veer_wrong, r.rtt2_wrong, err_str, r.max_path_diff_err_ms, note
        );

        if enforce {
            match sc.name {
                "S0_control" if r.max_read_err_ms > 1.0 => {
                    failures.push(format!(
                        "{} max_read_err_ms={:.2} > 1.0",
                        r.name, r.max_read_err_ms
                    ));
                }
                "S1_step80_30m" | "S1L_step80_2h30m" | "S6_4node_step80" | "S7_step40_recov"
                    if r.max_read_err_ms > 3.0 =>
                {
                    failures.push(format!(
                        "{} max_read_err_ms={:.2} > 3.0",
                        r.name, r.max_read_err_ms
                    ));
                }
                "S1_2n_step80" => {
                    if r.max_read_err_ms > 3.0 {
                        failures.push(format!(
                            "{} max_read_err_ms={:.2} > 3.0",
                            r.name, r.max_read_err_ms
                        ));
                    }
                    if r.attr_expired_after_1h != Some(true) {
                        failures.push(format!(
                            "{} did not expire attribution_valid after 1h",
                            r.name
                        ));
                    }
                }
                "S3_ramp80_2h" if r.max_read_err_ms > 4.0 => {
                    failures.push(format!(
                        "{} max_read_err_ms={:.2} > 4.0",
                        r.name, r.max_read_err_ms
                    ));
                }
                "S5_freq_5ppm" if r.max_read_err_ms > 2.5 => {
                    failures.push(format!(
                        "{} max_read_err_ms={:.2} > 2.5",
                        r.name, r.max_read_err_ms
                    ));
                }
                _ => {}
            }
            if r.min_clean_edge_ms.is_finite() && r.min_clean_edge_ms < 10.0 {
                failures.push(format!(
                    "{} C->A dipped to {:.2} ms (< 10.0)",
                    r.name, r.min_clean_edge_ms
                ));
            }
        }
    }

    let veer_pct = (tot_vw as f64 / tot_rs.max(1) as f64) * 100.0;
    let rtt2_pct = (tot_rw as f64 / tot_rs.max(1) as f64) * 100.0;
    println!(
        "| **Total** | **{}** | **{} ({:.4}%)** | **{} ({:.1}%)** | - | - | - |",
        tot_rs, tot_vw, veer_pct, tot_rw, rtt2_pct
    );

    if enforce {
        if veer_pct >= 0.05 {
            failures.push(format!("veer routing error rate {veer_pct:.4}% >= 0.05%"));
        }
        if rtt2_pct <= 20.0 {
            failures.push(format!(
                "sanity check: RTT/2 error rate {rtt2_pct:.1}% <= 20%"
            ));
        }
        if !failures.is_empty() {
            for f in &failures {
                eprintln!("FAIL: {f}");
            }
            std::process::exit(1);
        }
        verify_fast_attack_and_oscillation();
        verify_dual_transport_drift_and_splice();
        verify_s8_subms_intra_region();
        verify_s9_adaptive_cadence();
        verify_s10_oneway_congest_4n();
        verify_s11_carry_cadence();
        println!("CLOCK_HARNESS_ASSERT_OK");
    }
}

/// Scenario 10 (`S8_subms_intra_region`, v0.6.0 H4):
/// 6-node intra-region mesh with bidirectional pair sums spread across `[-0.8, +0.1] ms`:
/// asserts zero false freezes, shifted BF <= 3 passes per tick, and detection of a real
/// `-5 ms` 3-cycle alongside a `-0.3 ms` noise pair (`bf_detects_real_cycle_beside_noise_pair`).
fn verify_s8_subms_intra_region() {
    let n = |id: u16| NodeId::new(id).unwrap();
    let mut rng = Rng(0x5eed_c10c_0000_000a);
    let mut warm = GaugeWarmState::default();
    let mut max_bf_passes = 0usize;
    let mut freezes = 0u64;
    let base_pots_ns: [i64; 6] = [
        0,
        750_000_000,
        -420_000_000,
        1_100_000_000,
        -900_000_000,
        310_000_000,
    ];

    for tick in 1..=600i64 {
        let now_ns = tick * 1_000_000_000;
        let mut obs = BTreeMap::new();
        let mut rtts = BTreeMap::new();
        for u in 1u16..=6 {
            for v in (u + 1)..=6 {
                let same_az = (u - 1) / 2 == (v - 1) / 2;
                let (d_uv_ms, d_vu_ms, irtt_ns) = if same_az {
                    // Intra-AZ pair sums spread over [-0.8, +0.1] ms with asymmetric steal
                    // (drives w_shifted < 0 so shifted BF runs and converges in <= 3 passes).
                    let pair_sum_ms = -0.80 + 0.90 * rng.uniform();
                    let asym_ms = -0.35 + 0.70 * rng.uniform();
                    (
                        pair_sum_ms * 0.5 + asym_ms,
                        pair_sum_ms * 0.5 - asym_ms,
                        350_000i64,
                    )
                } else {
                    // Cross-AZ intra-region links (~1.0-1.5 ms symmetric).
                    let d = 1.0 + 0.5 * rng.uniform();
                    (d, d, (d * 2_000_000.0).round() as i64)
                };
                let pot_diff = base_pots_ns[(v - 1) as usize] - base_pots_ns[(u - 1) as usize];
                let raw_uv = (d_uv_ms * 1_000_000.0).round() as i64 + pot_diff;
                let raw_vu = (d_vu_ms * 1_000_000.0).round() as i64 - pot_diff;
                let mk_o = |raw_ns: i64| DirectedObservation {
                    raw_offset_ns: raw_ns,
                    baseline_offset_ns: raw_ns,
                    p95_offset_ns: raw_ns,
                    jitter_ms: 0.05,
                    loss_short: 0.0,
                    loss_long: 0.0,
                    capacity_mbps: 1000.0,
                    residual_mbps: 1000.0,
                    effective_mtu: 8976,
                    mtu_verified: true,
                    link_down: false,
                };
                obs.insert(EdgeKey::new(n(u), n(v)), mk_o(raw_uv));
                obs.insert(EdgeKey::new(n(v), n(u)), mk_o(raw_vu));
                rtts.insert(EdgeKey::new(n(u), n(v)), irtt_ns);
                rtts.insert(EdgeKey::new(n(v), n(u)), irtt_ns);
            }
        }
        let sol = solve_gauge_warm_at(&obs, &rtts, &mut warm, now_ns).expect("S8 solve");
        if sol.negative_cycle_detected {
            freezes += 1;
        }
        if warm.last_bf_passes > max_bf_passes {
            max_bf_passes = warm.last_bf_passes;
        }
    }

    // Also verify real -5 ms 3-cycle beside a -0.3 ms noise pair (`bf_detects_real_cycle_beside_noise_pair`).
    let mut obs_cyc = BTreeMap::new();
    let mk_c = |ms: f64| DirectedObservation {
        raw_offset_ns: (ms * 1_000_000.0).round() as i64,
        baseline_offset_ns: 10_000_000,
        p95_offset_ns: (ms * 1_000_000.0).round() as i64,
        jitter_ms: 0.1,
        loss_short: 0.0,
        loss_long: 0.0,
        capacity_mbps: 1000.0,
        residual_mbps: 1000.0,
        effective_mtu: 8976,
        mtu_verified: true,
        link_down: false,
    };
    for u in 1u16..=6 {
        for v in (u + 1)..=6 {
            obs_cyc.insert(EdgeKey::new(n(u), n(v)), mk_c(10.0));
            obs_cyc.insert(EdgeKey::new(n(v), n(u)), mk_c(10.0));
        }
    }
    obs_cyc.insert(EdgeKey::new(n(1), n(2)), mk_c(-0.15));
    obs_cyc.insert(EdgeKey::new(n(2), n(1)), mk_c(-0.15));
    obs_cyc.insert(EdgeKey::new(n(4), n(5)), mk_c(-2.0));
    obs_cyc.insert(EdgeKey::new(n(5), n(4)), mk_c(20.0));
    obs_cyc.insert(EdgeKey::new(n(5), n(6)), mk_c(-2.0));
    obs_cyc.insert(EdgeKey::new(n(6), n(5)), mk_c(20.0));
    obs_cyc.insert(EdgeKey::new(n(6), n(4)), mk_c(-1.0));
    obs_cyc.insert(EdgeKey::new(n(4), n(6)), mk_c(20.0));
    let mut warm_cyc = GaugeWarmState::default();
    let sol_cyc =
        solve_gauge_warm_at(&obs_cyc, &BTreeMap::new(), &mut warm_cyc, 1_000_000_000).unwrap();
    let real_cyc_ok = sol_cyc.negative_cycle_detected
        && sol_cyc.negative_cycles.contains(&vec![n(4), n(5), n(6)]);

    println!(
        "| S8_subms_intra_region | 6n 600s | freezes={freezes} | max_bf_passes={max_bf_passes} | real_3cyc={real_cyc_ok} | [-0.8,+0.1]ms | ok |"
    );
    assert_eq!(
        freezes, 0,
        "S8_subms_intra_region falsely froze {freezes} times"
    );
    assert!(
        max_bf_passes <= 3,
        "S8_subms_intra_region exceeded 3 shifted-BF passes (got {max_bf_passes})"
    );
    assert!(
        real_cyc_ok,
        "bf_detects_real_cycle_beside_noise_pair failed: neg={} cycles={:?}",
        sol_cyc.negative_cycle_detected, sol_cyc.negative_cycles
    );
}

fn verify_fast_attack_and_oscillation() {
    // 1) 24 h zero-false-trigger fast attack under exponential queuing (mean 3 ms) + 2% 10-20 ms spikes.
    let mut rng = Rng(0xfa57_a77a_c000_0001);
    let mut st = IncomingEdgeStats::new(0.2, 100);
    let mut triggers = 0u64;
    let base_rtt_ns = 40_000_000i64;
    let base_owd_ns = 20_000_000i64;
    for i in 1..=864_000u64 {
        let tx_ns = (i as i64) * 100_000_000;
        let spike = if rng.uniform() < 0.02 {
            10.0 + rng.uniform() * 10.0
        } else {
            0.0
        };
        let q_ms = rng.exp_ms(3.0) + spike;
        let q_ns = (q_ms * 1e6).round() as i64;
        let rx_ns = tx_ns + base_owd_ns + q_ns;
        st.record_tx(i, tx_ns);
        st.record_probe(
            1,
            i,
            tx_ns,
            rx_ns,
            1,
            1,
            i,
            (rx_ns - tx_ns - base_rtt_ns).max(0) as u64,
        );
        if i >= 20 && st.check_fast_attack() {
            triggers += 1;
        }
        if i % 10 == 0 {
            st.tick_1s(rx_ns);
        }
    }
    assert_eq!(
        triggers, 0,
        "expected 0 fast-attack false triggers in 24h noisy run, got {triggers}"
    );

    // 2) +40 ms clock-step immunity (OWD jumps +40 ms, 4-TS RTT remains flat at 40 ms -> 0 triggers).
    let mut st_clk = IncomingEdgeStats::new(0.2, 100);
    let mut clk_triggers = 0u64;
    for i in 1..=40u64 {
        let tx_ns = (i as i64) * 100_000_000;
        let step_ns = if i > 20 { 40_000_000 } else { 0 };
        let rx_ns = tx_ns + base_owd_ns + step_ns;
        let dwell_ns = (rx_ns - tx_ns - base_rtt_ns).max(0) as u64;
        st_clk.record_tx(i, tx_ns);
        st_clk.record_probe(1, i, tx_ns, rx_ns, 1, 1, i, dwell_ns);
        if i == 20 {
            st_clk.tick_1s(rx_ns);
        }
        if i > 20 && st_clk.check_fast_attack() {
            clk_triggers += 1;
        }
    }
    assert_eq!(
        clk_triggers, 0,
        "clock step triggered fast attack {clk_triggers} times"
    );

    // 3) 300 ms transient 3-sample spike immunity (must not trigger 8-sample window fast attack).
    let mut st_spk = IncomingEdgeStats::new(0.2, 100);
    let mut spk_triggers = 0u64;
    for i in 1..=40u64 {
        let tx_ns = (i as i64) * 100_000_000;
        let spike_ns = if (21..=23).contains(&i) {
            300_000_000
        } else {
            0
        };
        let rx_ns = tx_ns + base_owd_ns + spike_ns;
        let dwell_ns = 0; // true RTT spike
        st_spk.record_tx(i, tx_ns);
        // Echo previous sequence so rx_ns - local_tx reflects true RTT = 40 + spike_ns.
        let echo_tx = tx_ns - base_rtt_ns - spike_ns;
        st_spk.record_tx(10_000 + i, echo_tx);
        st_spk.record_probe(1, i, tx_ns, rx_ns, 1, 1, 10_000 + i, dwell_ns);
        if i == 20 {
            st_spk.tick_1s(rx_ns);
        }
        if i > 20 && st_spk.check_fast_attack() {
            spk_triggers += 1;
        }
    }
    assert_eq!(
        spk_triggers, 0,
        "3-sample 300 ms spike triggered fast attack {spk_triggers} times"
    );

    // 4) 20-headend load-coupled oscillation test: exponential hold-down bounds switches/headend.
    let cfg = AntiFlapConfig::default();
    let mut sms: Vec<AntiFlapState> = (0..20).map(|_| AntiFlapState::new(cfg.clone())).collect();
    let mk_p = |hop: u16, cost: f64| veer_common::AbstractPath {
        hops: vec![
            NodeId::new(1).unwrap(),
            NodeId::new(hop).unwrap(),
            NodeId::new(9).unwrap(),
        ],
        cost_ms: cost,
        path_rtt_ms: cost * 2.0,
        min_capacity_mbps: 1000.0,
        min_residual_mbps: 1000.0,
        min_verified_mtu: 1420,
        all_mtu_verified: true,
    };
    for sm in &mut sms {
        sm.commit_install(0, mk_p(2, 20.0), false);
    }
    let mut total_switches = 0u64;
    for t in 1..=3600u64 {
        let on_p2 = sms
            .iter()
            .filter(|s| s.active.as_ref().unwrap().hops[1].get() == 2)
            .count() as f64;
        let on_p3 = 20.0 - on_p2;
        let cost_p2 = 20.0 + on_p2 * 3.0;
        let cost_p3 = 20.0 + on_p3 * 3.0;
        let (best_hop, best_cost) = if cost_p2 <= cost_p3 {
            (2, cost_p2)
        } else {
            (3, cost_p3)
        };
        let mut next_installs = Vec::new();
        for (idx, sm) in sms.iter_mut().enumerate() {
            let cur_hop = sm.active.as_ref().unwrap().hops[1].get();
            let cur_cost = if cur_hop == 2 { cost_p2 } else { cost_p3 };
            if let Proposal::Install {
                path, is_failover, ..
            } = sm.propose_with_excursion(
                t,
                veer_common::ObjectiveKind::MinLatency,
                Some(mk_p(best_hop, best_cost)),
                true,
                Some(cur_cost),
                Some(1000.0),
                false,
                None,
                Some(t),
            ) {
                next_installs.push((idx, path, is_failover));
            }
        }
        for (idx, path, is_fo) in next_installs {
            sms[idx].commit_install(t, path, is_fo);
            total_switches += 1;
        }
    }
    let max_per_headend = sms.iter().map(|s| s.switch_count - 1).max().unwrap_or(0);
    println!("| Fast-attack & oscillation | 24h false={triggers} | clk={clk_triggers} | spk={spk_triggers} | 20-headend total_sw={total_switches} max/he={max_per_headend} | ok |");
    // With decay_s=300 and max_hold_s=600, each headend's hold halves from 600->300 at +300 s,
    // yielding a theoretical bound of ~14-15 switches/hour (vs ~1,200 without hold-down).
    assert!(
        max_per_headend <= 15,
        "hold-down failed to bound oscillation: max/headend={max_per_headend}"
    );
}

/// v0.4.0 PR 5: Synthetic dual-transport (v4 reference + asymmetric v6) drift & reference-splice
/// harness. Verifies:
///   1. Clock-free delta `r_ab^v6 - r_ab^v4` and single-end asymmetry divergence stay accurate
///      under 30 ppm crystal drift and +750 ms initial offset.
///   2. Reference-only gauge stays strictly unpolluted by v6 asymmetry (20/20 ms).
///   3. On primary v4 failure at t=1800 s, constant-delta splicing onto v6 preserves continuous
///      gauge accuracy without clock jumps across the remaining 30 minutes.
fn verify_dual_transport_drift_and_splice() {
    let n1 = NodeId::new(1).unwrap();
    let n2 = NodeId::new(2).unwrap();
    let mut rng = Rng(0xd0a1_72a5_0000_0004);
    let mut s12_v4 = IncomingEdgeStats::new(0.2, 100);
    let mut s21_v4 = IncomingEdgeStats::new(0.2, 100);
    let mut s12_v6 = IncomingEdgeStats::new(0.2, 100);
    let mut s21_v6 = IncomingEdgeStats::new(0.2, 100);
    let mut warm = GaugeWarmState::default();

    let mut delta_ab_ewma = 0.0f64;
    let mut delta_ba_ewma = 0.0f64;
    let mut delta_init = false;
    let mut splice_shift_ab_ns = 0i64;
    let mut splice_shift_ba_ns = 0i64;

    let mut max_delta_err_ms = 0.0f64;
    let mut max_div_err_ms = 0.0f64;
    let mut max_pre_splice_gauge_err_ms = 0.0f64;
    let mut max_post_splice_gauge_err_ms = 0.0f64;

    let mut last_seq_21_v4 = 0u64;
    let mut last_seq_21_v6 = 0u64;
    let mut last_rx_21_v4 = 0i64;
    let mut last_rx_21_v6 = 0i64;

    let clk = |node: u16, t_s: f64| -> i64 {
        let (off_s, ppm) = if node == 1 {
            (10.0, 10.0)
        } else {
            (10.75, -20.0)
        }; // 30 ppm relative drift
        ((off_s + t_s * (1.0 + ppm * 1e-6)) * 1e9).round() as i64
    };

    for t_s in 0u64..3600 {
        let v4_alive = t_s < 1800;
        for sub in 0u64..10 {
            let seq = t_s * 10 + sub + 1;
            let tf = t_s as f64 + (sub as f64) * 0.1;
            let j1 = rng.exp_ms(0.15);
            let j2 = rng.exp_ms(0.15);
            let j3 = rng.exp_ms(0.15);
            let j4 = rng.exp_ms(0.15);

            // True delays: v4 = 20/20 ms symmetric; v6 = 12 ms (1->2), 28 ms (2->1) asymmetric.
            if v4_alive {
                let tx1 = clk(1, tf);
                let rx2 = clk(2, tf + (20.0 + j1) * 1e-3);
                s21_v4.record_tx(seq, tx1);
                let dwell1 = if last_seq_21_v4 > 0 {
                    tx1.saturating_sub(last_rx_21_v4).max(0) as u64
                } else {
                    0
                };
                s12_v4.record_probe(
                    1,
                    seq,
                    tx1,
                    rx2,
                    1,
                    u64::from(last_seq_21_v4 > 0),
                    last_seq_21_v4,
                    dwell1,
                );

                let tx2 = clk(2, tf + 0.05);
                let rx1 = clk(1, tf + 0.05 + (20.0 + j2) * 1e-3);
                s12_v4.record_tx(seq, tx2);
                let dwell2 = tx2.saturating_sub(rx2).max(0) as u64;
                s21_v4.record_probe(1, seq, tx2, rx1, 1, 1, seq, dwell2);
                last_seq_21_v4 = seq;
                last_rx_21_v4 = rx1;
            }

            // Secondary v6 transport runs continuously (staggered by 25 ms).
            let tx1_v6 = clk(1, tf + 0.025);
            let rx2_v6 = clk(2, tf + 0.025 + (12.0 + j3) * 1e-3);
            s21_v6.record_tx(seq, tx1_v6);
            let dwell1_v6 = if last_seq_21_v6 > 0 {
                tx1_v6.saturating_sub(last_rx_21_v6).max(0) as u64
            } else {
                0
            };
            s12_v6.record_probe(
                1,
                seq,
                tx1_v6,
                rx2_v6,
                1,
                u64::from(last_seq_21_v6 > 0),
                last_seq_21_v6,
                dwell1_v6,
            );

            let tx2_v6 = clk(2, tf + 0.075);
            let rx1_v6 = clk(1, tf + 0.075 + (28.0 + j4) * 1e-3);
            s12_v6.record_tx(seq, tx2_v6);
            let dwell2_v6 = tx2_v6.saturating_sub(rx2_v6).max(0) as u64;
            s21_v6.record_probe(1, seq, tx2_v6, rx1_v6, 1, 1, seq, dwell2_v6);
            last_seq_21_v6 = seq;
            last_rx_21_v6 = rx1_v6;
        }

        let now_ns = ((t_s as f64 + 1.0) * 1e9) as i64;
        s12_v4.tick_1s(now_ns);
        s21_v4.tick_1s(now_ns);
        s12_v6.tick_1s(now_ns);
        s21_v6.tick_1s(now_ns);

        if t_s == 1800 {
            splice_shift_ab_ns = -(delta_ab_ewma * 1e6).round() as i64;
            splice_shift_ba_ns = -(delta_ba_ewma * 1e6).round() as i64;
        }

        let mut obs = BTreeMap::new();
        let mut rtts = BTreeMap::new();
        if v4_alive {
            if let (Some(r12), Some(r21), Some(x12), Some(x21)) = (
                s12_v4.snapshot(now_ns),
                s21_v4.snapshot(now_ns),
                s12_v6.snapshot(now_ns),
                s21_v6.snapshot(now_ns),
            ) {
                let d_ab = (x12.raw_offset_ns - r12.raw_offset_ns) as f64 / 1e6;
                let d_ba = (x21.raw_offset_ns - r21.raw_offset_ns) as f64 / 1e6;
                if !delta_init {
                    delta_ab_ewma = d_ab;
                    delta_ba_ewma = d_ba;
                    delta_init = true;
                } else {
                    delta_ab_ewma = 0.2 * d_ab + 0.8 * delta_ab_ewma;
                    delta_ba_ewma = 0.2 * d_ba + 0.8 * delta_ba_ewma;
                }
                if t_s >= 30 {
                    max_delta_err_ms = max_delta_err_ms.max((delta_ab_ewma - (-8.0)).abs());
                    if let (Some(rr), Some(xr)) = (r12.indep_rtt_ns, x12.indep_rtt_ns) {
                        let div_ms = (((xr as i128) - (rr as i128))
                            - 2 * ((x12.raw_offset_ns as i128) - (r12.raw_offset_ns as i128)))
                            as f64
                            / 2_000_000.0;
                        max_div_err_ms = max_div_err_ms.max((div_ms - 8.0).abs());
                    }
                }
                for (k, sn) in [(EdgeKey::new(n1, n2), r12), (EdgeKey::new(n2, n1), r21)] {
                    if let Some(ir) = sn.indep_rtt_ns {
                        rtts.insert(k, ir);
                    }
                    obs.insert(
                        k,
                        DirectedObservation {
                            raw_offset_ns: sn.raw_offset_ns,
                            baseline_offset_ns: sn.baseline_offset_ns,
                            p95_offset_ns: sn.p95_offset_ns,
                            jitter_ms: sn.jitter_ms,
                            loss_short: sn.loss_short,
                            loss_long: sn.loss_long,
                            capacity_mbps: 1000.0,
                            residual_mbps: 1000.0,
                            effective_mtu: 1400,
                            mtu_verified: true,
                            link_down: false,
                        },
                    );
                }
            }
        } else if let (Some(x12), Some(x21)) = (s12_v6.snapshot(now_ns), s21_v6.snapshot(now_ns)) {
            for (k, sn, sh) in [
                (EdgeKey::new(n1, n2), x12, splice_shift_ab_ns),
                (EdgeKey::new(n2, n1), x21, splice_shift_ba_ns),
            ] {
                if let Some(ir) = sn.indep_rtt_ns {
                    rtts.insert(k, ir);
                }
                obs.insert(
                    k,
                    DirectedObservation {
                        raw_offset_ns: sn.raw_offset_ns.saturating_add(sh),
                        baseline_offset_ns: sn.baseline_offset_ns.saturating_add(sh),
                        p95_offset_ns: sn.p95_offset_ns.saturating_add(sh),
                        jitter_ms: sn.jitter_ms,
                        loss_short: sn.loss_short,
                        loss_long: sn.loss_long,
                        capacity_mbps: 1000.0,
                        residual_mbps: 1000.0,
                        effective_mtu: 1400,
                        mtu_verified: true,
                        link_down: false,
                    },
                );
            }
        }

        if let Some(sol) = solve_gauge_warm_at(&obs, &rtts, &mut warm, now_ns) {
            if t_s >= 30 {
                for k in [EdgeKey::new(n1, n2), EdgeKey::new(n2, n1)] {
                    if let Some(e) = sol.edges.get(&k) {
                        let err = (e.delay_ms - 20.0).abs();
                        if v4_alive {
                            max_pre_splice_gauge_err_ms = max_pre_splice_gauge_err_ms.max(err);
                        } else {
                            max_post_splice_gauge_err_ms = max_post_splice_gauge_err_ms.max(err);
                        }
                    }
                }
            }
        }
    }

    println!(
        "| Dual-transport drift & splice | 30ppm 1h | delta_err={max_delta_err_ms:.2}ms | div_err={max_div_err_ms:.2}ms | pre_err={max_pre_splice_gauge_err_ms:.2}ms | post_err={max_post_splice_gauge_err_ms:.2}ms | ok |"
    );
    assert!(
        max_delta_err_ms < 0.75,
        "dual-transport delta error too high: {max_delta_err_ms:.3} ms"
    );
    assert!(
        max_div_err_ms < 1.0,
        "asymmetry divergence error too high: {max_div_err_ms:.3} ms"
    );
    assert!(
        max_pre_splice_gauge_err_ms < 1.5,
        "pre-splice gauge polluted: {max_pre_splice_gauge_err_ms:.3} ms"
    );
    assert!(
        max_post_splice_gauge_err_ms < 2.0,
        "post-splice gauge jump: {max_post_splice_gauge_err_ms:.3} ms"
    );
}

/// Scenario 11 (`S9_adaptive_cadence`, v0.6.0 H17 + P1-7 reverse pin-request + P2-18 250ms base):
/// Simulates a 2-node link over 2,400 s where each sender pins ONLY from its own local incoming
/// stats plus the peer's `PROBE_FLAG_PIN_REQ` flag (zero oracle!):
/// - `S9` (100 ms base -> 800 ms at k=3): >= 80% quiet probe savings, 0 false link_down, p99 within +0.1 ms.
/// - `S9b` (250 ms base -> 1000 ms at k=2): verifies P2-18 phase-empty 1 s tick causes 0 false link_down.
/// - `S9d`: probes lost while the cadence stretches cause 0 false link_down.
/// - `S9e`: raising the boot epoch while stretched causes 0 false link_down at a `v0.8.0` receiver.
fn verify_s9_adaptive_cadence() {
    use veer_probe::stats::AdaptiveProbeLadder;

    fn sim_adaptive(base_ms: u64, adaptive: bool) -> (f64, u64, u64, u64, u8) {
        let mut rng = Rng(0x5eed_c10c_0000_000b);
        // st_ab lives at Node B (measures A -> B); st_ba lives at Node A (measures B -> A).
        let mut st_ab = IncomingEdgeStats::new(0.2, base_ms);
        let mut st_ba = IncomingEdgeStats::new(0.2, base_ms);
        // lad_ab lives at Node A (sends A -> B); lad_ba lives at Node B (sends B -> A).
        let mut lad_ab = AdaptiveProbeLadder::new(base_ms);
        let mut lad_ba = AdaptiveProbeLadder::new(base_ms);
        let mut warm = GaugeWarmState::default();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut seq_ab = 0u64;
        let mut seq_ba = 0u64;
        let mut quiet_tx = 0u64;
        let mut total_tx = 0u64;
        let mut false_downs = 0u64;
        let mut max_k_seen = 0u8;
        let mut errs_ms = Vec::new();
        let drift_b = 15e-6f64;
        let clk_b = |t: f64| -> i64 { ((0.8 + t * (1.0 + drift_b)) * 1e9) as i64 };
        let clk_a = |t: f64| -> i64 { (t * 1e9) as i64 };
        let mut last_rx_ab = 0i64;
        let mut last_seq_ab = 0u64;
        let mut last_rx_ba = 0i64;
        let mut last_seq_ba = 0u64;
        let ticks_per_sec = (1000 / base_ms).max(1);

        for t_s in 0u64..2400 {
            let step_ba_ms = if t_s >= 1800 { 40.0 } else { 0.0 };
            for step in 0u64..ticks_per_sec {
                let dt_f = step as f64 * (base_ms as f64 / 1000.0);
                let tf = t_s as f64 + dt_f;
                let now_ms = t_s * 1000 + step * base_ms;
                let now_ns_a = clk_a(tf);
                let now_ns_b = clk_b(tf);
                let j1 = rng.exp_ms(0.15);
                let j2 = rng.exp_ms(0.15);

                // P1-7 (zero oracle!):
                // Node A only sees `st_ba` (incoming B->A) + `st_ba.peer_pin_requested` (from Node B).
                // Node B only sees `st_ab` (incoming A->B) + `st_ab.peer_pin_requested` (from Node A).
                let a_in_pin = st_ba.current_excursion_abs_ns(now_ns_a) > 3_000_000
                    || st_ba.has_short_loss()
                    || st_ba.link_down;
                let b_in_pin = st_ab.current_excursion_abs_ns(now_ns_b) > 3_000_000
                    || st_ab.has_short_loss()
                    || st_ab.link_down;
                lad_ab.update(now_ms, adaptive, a_in_pin || st_ba.peer_pin_requested);
                lad_ba.update(now_ms, adaptive, b_in_pin || st_ab.peer_pin_requested);
                max_k_seen = max_k_seen.max(lad_ab.k()).max(lad_ba.k());

                if !adaptive || lad_ab.should_send(now_ms) {
                    seq_ab += 1;
                    total_tx += 1;
                    if (900..1800).contains(&t_s) {
                        quiet_tx += 1;
                    }
                    let tx = clk_a(tf);
                    let rx = clk_b(tf + (20.0 + j1) * 1e-3);
                    st_ba.record_tx(seq_ab, tx);
                    let dwell = tx.saturating_sub(last_rx_ba).max(0) as u64;
                    st_ab.set_peer_probe_interval_log2(if adaptive { lad_ab.k() } else { 0 });
                    st_ab.peer_pin_requested = a_in_pin; // carried via PROBE_FLAG_PIN_REQ in A->B probe
                    st_ab.record_probe(1, seq_ab, tx, rx, 1, 1, last_seq_ba, dwell);
                    last_rx_ab = rx;
                    last_seq_ab = seq_ab;
                }
                if !adaptive || lad_ba.should_send(now_ms) {
                    seq_ba += 1;
                    let half = (base_ms as f64) * 0.0005;
                    let tx = clk_b(tf + half);
                    let rx = clk_a(tf + half + (20.0 + step_ba_ms + j2) * 1e-3);
                    st_ab.record_tx(seq_ba, tx);
                    let dwell = tx.saturating_sub(last_rx_ab).max(0) as u64;
                    st_ba.set_peer_probe_interval_log2(if adaptive { lad_ba.k() } else { 0 });
                    st_ba.peer_pin_requested = b_in_pin; // carried via PROBE_FLAG_PIN_REQ in B->A probe
                    st_ba.record_probe(1, seq_ba, tx, rx, 1, 1, last_seq_ab, dwell);
                    last_rx_ba = rx;
                    last_seq_ba = seq_ba;
                }
                // Check scaled silent timeout: must NEVER fire false link_down!
                let thr_ab = compute_probe_silent_thr_ns(st_ab.effective_probe_interval_ms());
                let thr_ba = compute_probe_silent_thr_ns(st_ba.effective_probe_interval_ms());
                let check_off = (base_ms as f64) * 0.0009;
                if st_ab.check_silent_timeout(clk_b(tf + check_off), thr_ab) {
                    false_downs += 1;
                }
                if st_ba.check_silent_timeout(clk_a(tf + check_off), thr_ba) {
                    false_downs += 1;
                }
            }
            let tick_ns = ((t_s + 1) as i64) * 1_000_000_000;
            st_ab.tick_1s(clk_b((t_s + 1) as f64));
            st_ba.tick_1s(tick_ns);
            if st_ab.link_down || st_ba.link_down {
                false_downs += 1;
            }
            if let (Some(sab), Some(sba)) = (
                st_ab.snapshot(clk_b((t_s + 1) as f64)),
                st_ba.snapshot(tick_ns),
            ) {
                let mut obs = BTreeMap::new();
                let mut rtts = BTreeMap::new();
                for (k, sn) in [(EdgeKey::new(n1, n2), sab), (EdgeKey::new(n2, n1), sba)] {
                    if let Some(ir) = sn.indep_rtt_ns {
                        rtts.insert(k, ir);
                    }
                    obs.insert(
                        k,
                        DirectedObservation {
                            raw_offset_ns: sn.raw_offset_ns,
                            baseline_offset_ns: sn.baseline_offset_ns,
                            p95_offset_ns: sn.p95_offset_ns,
                            jitter_ms: sn.jitter_ms,
                            loss_short: sn.loss_short,
                            loss_long: sn.loss_long,
                            capacity_mbps: 1000.0,
                            residual_mbps: 1000.0,
                            effective_mtu: 1420,
                            mtu_verified: true,
                            link_down: false,
                        },
                    );
                }
                if let Some(sol) = solve_gauge_warm_at(&obs, &rtts, &mut warm, tick_ns) {
                    if (60..1790).contains(&t_s) || t_s >= 1860 {
                        if let (Some(eab), Some(eba)) = (
                            sol.edges.get(&EdgeKey::new(n1, n2)),
                            sol.edges.get(&EdgeKey::new(n2, n1)),
                        ) {
                            errs_ms.push((eab.delay_ms - 20.0).abs());
                            errs_ms.push((eba.delay_ms - (20.0 + step_ba_ms)).abs());
                        }
                    }
                }
            }
        }
        errs_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let p99 = errs_ms[(errs_ms.len() * 99) / 100];
        (p99, quiet_tx, total_tx, false_downs, max_k_seen)
    }

    let (base_p99, base_quiet_tx, _, base_downs, _) = sim_adaptive(100, false);
    let (adap_p99, adap_quiet_tx, _, adap_downs, max_k) = sim_adaptive(100, true);
    let quiet_savings_pct = (1.0 - (adap_quiet_tx as f64 / base_quiet_tx.max(1) as f64)) * 100.0;
    println!(
        "| S9_adaptive_cadence | 2400s | p99_base={base_p99:.3}ms | p99_adap={adap_p99:.3}ms | quiet_savings={quiet_savings_pct:.1}% | max_k={max_k} false_down={adap_downs} |"
    );
    assert_eq!(base_downs, 0);
    assert_eq!(adap_downs, 0, "S9 adaptive cadence caused false link_down");
    assert_eq!(max_k, 3, "S9 did not promote to k=3 during quiet phase");
    assert!(
        quiet_savings_pct >= 80.0,
        "S9 quiet probe savings {quiet_savings_pct:.1}% < 80%"
    );
    assert!(
        adap_p99 <= base_p99 + 0.1,
        "S9 adaptive p99 {adap_p99:.3} ms exceeded baseline {base_p99:.3} ms + 0.1 ms"
    );

    // S9b (P2-18): 250 ms base promotes to k=2 (1000 ms) with 0 false link_downs.
    let (_p99_250, q250_adap, _, d250, k250) = sim_adaptive(250, true);
    assert_eq!(d250, 0, "S9b 250ms base caused false link_down at k={k250}");
    assert_eq!(k250, 2, "S9b 250ms base did not reach k=2 (1000ms)");
    assert!(q250_adap > 0);

    // S9c_pin_flap (W5 #3): trigger toggling every 20 s for 10 min gives at most 1 promotion
    // (both via sticky 30 s receiver PROBE_FLAG_PIN_REQ and via sender 2^min(pin_flaps, 3) backoff),
    // and full S9 savings (>= 80% at k=3) return after the flapping stops.
    let mut rx_st = IncomingEdgeStats::new(0.2, 100);
    let mut lad_sticky = AdaptiveProbeLadder::new(100);
    let mut sticky_promos = 0u64;
    let mut lad_direct = AdaptiveProbeLadder::new(100);
    let mut direct_promos = 0u64;
    let mut post_flap_tx = 0u64;
    let mut post_flap_base_ticks = 0u64;
    // Simulate 3200 s: 0..600 s flapping (every 20 s: 10 s ON / 10 s OFF), 600..3200 s quiet.
    for tick in 0u64..32_000 {
        let now_ms = tick * 100;
        let now_ns = (now_ms as i64) * 1_000_000;
        let t_s = tick / 10;
        let trigger_on = t_s < 600 && (t_s % 20) < 10;

        let prev_k_s = lad_sticky.k();
        let sticky_pin = rx_st.should_request_peer_pin(now_ns, trigger_on);
        lad_sticky.update(now_ms, true, sticky_pin);
        if t_s < 600 && lad_sticky.k() > prev_k_s {
            sticky_promos += 1;
        }

        let prev_k_d = lad_direct.k();
        lad_direct.update(now_ms, true, trigger_on);
        if t_s < 600 && lad_direct.k() > prev_k_d {
            direct_promos += 1;
        }
        // Measure quiet probe savings once the post-flap recovery ladder settles (2200..3200 s).
        if t_s >= 2200 {
            post_flap_base_ticks += 1;
            if lad_direct.should_send(now_ms) {
                post_flap_tx += 1;
            }
        }
    }
    let post_flap_savings =
        (1.0 - (post_flap_tx as f64 / post_flap_base_ticks.max(1) as f64)) * 100.0;
    println!(
        "| S9c_pin_flap | 3200s | sticky_promos={sticky_promos} | direct_promos={direct_promos} | flaps={} | post_k={}/{} | post_savings={post_flap_savings:.1}% |",
        lad_direct.pin_flaps_total(),
        lad_sticky.k(),
        lad_direct.k(),
    );
    assert!(
        sticky_promos <= 1,
        "S9c sticky pin allowed {sticky_promos} promotions during 10m flapping"
    );
    assert!(
        direct_promos <= 1,
        "S9c direct pin backoff allowed {direct_promos} promotions during 10m flapping"
    );
    assert!(
        lad_direct.pin_flaps_total() >= 10,
        "S9c expected pin_flaps_total >= 10, got {}",
        lad_direct.pin_flaps_total()
    );
    assert_eq!(
        lad_direct.pin_flaps(),
        0,
        "S9c pin_flaps did not decay after quiet recovery"
    );
    assert_eq!(
        lad_sticky.k(),
        3,
        "S9c sticky ladder did not recover to k=3"
    );
    assert_eq!(
        lad_direct.k(),
        3,
        "S9c direct ladder did not recover to k=3"
    );
    assert!(
        post_flap_savings >= 80.0,
        "S9c post-flap quiet savings {post_flap_savings:.1}% < 80%"
    );

    // S9d: losing probes while the cadence is stretching must not take a healthy link down.
    // One sender ladder, one receiver, 100 ms probe tick, 10 ms silence check, 20 ms one way.
    // Returns (false_downs, probes dropped, final k).
    fn sim_promotion_loss(drop_announce: bool) -> (u64, u32, u8) {
        let mut ladder = AdaptiveProbeLadder::new(100);
        let mut rx = IncomingEdgeStats::new(0.2, 100);
        let mut in_flight = std::collections::VecDeque::new();
        let (mut seq, mut last_tx_ms, mut last_gap_ms) = (0u64, 0u64, 0u64);
        let (mut false_downs, mut dropped, mut level, mut level_drops) = (0u64, 0u32, 0u8, 0u32);
        for step in 100u64..90_100 {
            let now_ms = step * 10;
            let now_ns = (now_ms as i64) * 1_000_000;
            if now_ms.is_multiple_of(100) {
                ladder.update(now_ms, true, false);
                if ladder.should_send(now_ms) {
                    seq += 1;
                    let gap_ms = now_ms - last_tx_ms;
                    let drop = if drop_announce {
                        // The first two probes that carry each new k.
                        if ladder.k() != level {
                            level = ladder.k();
                            level_drops = 0;
                        }
                        level > 0 && level_drops < 2
                    } else {
                        // The first probe after each widening of the spacing.
                        last_gap_ms > 0 && gap_ms * 2 > last_gap_ms * 3
                    };
                    last_gap_ms = if last_tx_ms > 0 { gap_ms } else { 0 };
                    last_tx_ms = now_ms;
                    if drop {
                        level_drops += 1;
                        dropped += 1;
                    } else {
                        in_flight.push_back((now_ns + 20_000_000, seq, ladder.k(), now_ns));
                    }
                }
            }
            while in_flight.front().is_some_and(|p| p.0 <= now_ns) {
                let (rx_ns, seq, k, tx_ns) = in_flight.pop_front().unwrap();
                if rx.record_probe(1, seq, tx_ns, rx_ns, 1, 0, 0, 0) {
                    rx.apply_peer_advertisement(1, seq, k, false);
                }
            }
            let thr_ns = compute_probe_silent_thr_ns(rx.effective_probe_interval_ms());
            if rx.check_silent_timeout(now_ns, thr_ns) {
                false_downs += 1;
            }
            if now_ms.is_multiple_of(1000) {
                let was_down = rx.link_down;
                rx.tick_1s(now_ns);
                if rx.link_down && !was_down {
                    false_downs += 1;
                }
            }
        }
        (false_downs, dropped, ladder.k())
    }

    let (d_first, n_first, k_first) = sim_promotion_loss(false);
    let (d_two, n_two, k_two) = sim_promotion_loss(true);
    println!(
        "| S9d_promotion_loss | 900s | first_wide_gap: dropped={n_first} false_down={d_first} k={k_first} | first_two_at_new_k: dropped={n_two} false_down={d_two} k={k_two} |"
    );
    assert_eq!(
        (n_first, n_two),
        (3, 6),
        "S9d did not drop what it meant to"
    );
    assert_eq!(
        (d_first, d_two),
        (0, 0),
        "S9d promotion loss caused false link_down"
    );
    assert_eq!((k_first, k_two), (3, 3), "S9d did not reach k=3");

    // S9e: raising our own boot epoch while stretched must not take a healthy link down at a
    // v0.8.0 receiver, which takes k from a probe before accepting it and then, for a higher
    // epoch, resets it to the base. Returns (false_downs, k just before the raise).
    fn sim_epoch_raise(hold: bool) -> (u64, u8) {
        let mut ladder = AdaptiveProbeLadder::new(100);
        let mut rx = IncomingEdgeStats::new(0.2, 100);
        let mut in_flight = std::collections::VecDeque::new();
        let (mut epoch, mut ladder_epoch, mut seq) = (1u64, 1u64, 0u64);
        let (mut false_downs, mut k_before) = (0u64, 0u8);
        for step in 100u64..100_000 {
            let now_ms = step * 10;
            let now_ns = (now_ms as i64) * 1_000_000;
            // The clock-step and probe-echo paths raise it between two probe ticks.
            if now_ms == 850_050 {
                k_before = ladder.k();
                epoch = 2;
            }
            if now_ms.is_multiple_of(100) {
                if hold {
                    hold_on_new_epoch([&mut ladder], &mut ladder_epoch, epoch, now_ms);
                }
                ladder.update(now_ms, true, false);
                if ladder.should_send(now_ms) {
                    seq += 1;
                    in_flight.push_back((now_ns + 20_000_000, epoch, seq, ladder.k(), now_ns));
                }
            }
            while in_flight.front().is_some_and(|p| p.0 <= now_ns) {
                let (rx_ns, epoch, seq, k, tx_ns) = in_flight.pop_front().unwrap();
                let restarted = rx.peer_epoch != 0 && epoch > rx.peer_epoch;
                rx.set_peer_probe_interval_log2(k);
                rx.record_probe(epoch, seq, tx_ns, rx_ns, 1, 0, 0, 0);
                if restarted {
                    rx.set_peer_probe_interval_log2(0);
                }
            }
            let thr_ns = compute_probe_silent_thr_ns(rx.effective_probe_interval_ms());
            if rx.check_silent_timeout(now_ns, thr_ns) {
                false_downs += 1;
            }
            if now_ms.is_multiple_of(1000) {
                let was_down = rx.link_down;
                rx.tick_1s(now_ns);
                if rx.link_down && !was_down {
                    false_downs += 1;
                }
            }
        }
        (false_downs, k_before)
    }

    let (d_held, k_held) = sim_epoch_raise(true);
    let (d_plain, k_plain) = sim_epoch_raise(false);
    println!(
        "| S9e_epoch_raise | 1000s | v0.8.0 receiver: false_down={d_held} k_before={k_held} | without the hold: false_down={d_plain} |"
    );
    assert_eq!((k_held, k_plain), (3, 3), "S9e did not reach k=3");
    assert!(d_plain > 0, "S9e no longer shows what the hold prevents");
    assert_eq!(d_held, 0, "S9e epoch raise caused false link_down");
}

/// Scenario 12 (`S10_oneway_congest_4n`, v0.7.0 H12 + H19):
/// 4-node full mesh (`1=A, 2=B, 3=C, 4=D`). `A->B` carries a one-way sawtooth from `0` to `2.8 ms`
/// (below `QUIET_RTT_EXCESS_NS = 3.0 ms`) for 2 hours, then `0` to `25 ms` one-way bursts for 30 min.
/// Asserts:
/// - read error on edges not incident to the `A-B` pair `<= 0.5 ms`;
/// - `A->B` tracks truth within `1.0 ms`;
/// - `0` false freezes;
/// - wrong route-seconds `<= RTT/2 wrong / 10`.
fn verify_s10_oneway_congest_4n() {
    let mut rng = Rng(0x5eed_c10c_0000_0010);
    let mut edges_list = Vec::new();
    let mut stats: BTreeMap<EdgeKey, IncomingEdgeStats> = BTreeMap::new();
    let mut seqs: BTreeMap<EdgeKey, u64> = BTreeMap::new();
    for u in 1u16..=4 {
        for v in 1u16..=4 {
            if u == v {
                continue;
            }
            let k = EdgeKey::new(NodeId::new(u).unwrap(), NodeId::new(v).unwrap());
            edges_list.push((u, v, k));
            stats.insert(k, IncomingEdgeStats::new(0.2, 200));
            seqs.insert(k, 0);
        }
    }

    let mut warm = GaugeWarmState::default();
    let af_cfg = AntiFlapConfig {
        abs_hysteresis_ms: 3.0,
        rtt_pct_hysteresis: 0.05,
        confirm_ticks: 3,
        min_hold_s: 15,
        max_hold_s: 60,
        decay_s: 300,
        severe_hold_override: false,
        use_residual_bw: false,
    };
    let mut sm_veer_ab = AntiFlapState::new(af_cfg.clone());
    let mut sm_veer_ba = AntiFlapState::new(af_cfg.clone());
    let mut sm_rtt2_ab = AntiFlapState::new(af_cfg.clone());
    let mut sm_rtt2_ba = AntiFlapState::new(af_cfg);

    let warmup_s = 60u64;
    let sawtooth_end_s = warmup_s + 7200; // 2 hours
    let total_s = sawtooth_end_s + 1800; // + 30 min bursts
    let mut max_non_ab_err_ms = 0.0f64;
    let mut max_ab_track_err_ms = 0.0f64;
    let mut freezes = 0u64;
    let mut downweight_ticks = 0u64;
    let mut veer_wrong = 0u64;
    let mut rtt2_wrong = 0u64;
    let mut route_secs = 0u64;

    let n1 = NodeId::new(1).unwrap();
    let n2 = NodeId::new(2).unwrap();

    for t_s in 0..total_s {
        let ab_extra_ms = if t_s < warmup_s {
            0.0
        } else if t_s < sawtooth_end_s {
            // 2 h one-way sawtooth 0 -> 2.8 ms (period 300 s, always below 3.0 ms quiet threshold).
            let phase = ((t_s - warmup_s) % 300) as f64;
            2.8 * (phase / 299.0)
        } else {
            // 30 min one-way 0 -> 25 ms bursts (period 120 s: 10 s ramp, 70 s hold, 40 s quiet).
            let phase = (t_s - sawtooth_end_s) % 120;
            if phase < 10 {
                25.0 * (phase as f64 / 10.0)
            } else if phase < 80 {
                25.0
            } else {
                0.0
            }
        };

        let mut true_map = BTreeMap::new();
        for &(u, v, k) in &edges_list {
            let base = true_delay_ms(ScenarioKind::Control, u, v, t_s, 0);
            let td = if u == 1 && v == 2 {
                base + ab_extra_ms
            } else {
                base
            };
            true_map.insert((u, v), td);
            let st = stats.get_mut(&k).unwrap();
            for p in 0..5u64 {
                let t_tx_s = t_s as f64 + (p as f64) * 0.2;
                let noise_ms = rng.exp_ms(0.2);
                let t_rx_s = t_tx_s + (td + noise_ms) / 1000.0;
                let tx_ns = node_clock_ns(ScenarioKind::Control, u, t_tx_s, 0);
                let rx_ns = node_clock_ns(ScenarioKind::Control, v, t_rx_s, 0);
                let s = seqs.entry(k).or_insert(0);
                *s += 1;
                st.record_probe(1, *s, tx_ns, rx_ns, 1, 0, 0, 0);
            }
            let tick_ns = node_clock_ns(ScenarioKind::Control, v, (t_s + 1) as f64, 0);
            st.tick_1s(tick_ns);
        }

        let anchor_now_ns = node_clock_ns(ScenarioKind::Control, 1, (t_s + 1) as f64, 0);
        let mut obs = BTreeMap::new();
        for &(_u, v, k) in &edges_list {
            let v_now_ns = node_clock_ns(ScenarioKind::Control, v, (t_s + 1) as f64, 0);
            if let Some(sn) = stats[&k].snapshot(v_now_ns) {
                obs.insert(
                    k,
                    DirectedObservation {
                        raw_offset_ns: sn.raw_offset_ns,
                        baseline_offset_ns: sn.baseline_offset_ns,
                        p95_offset_ns: sn.p95_offset_ns,
                        jitter_ms: sn.jitter_ms,
                        loss_short: sn.loss_short,
                        loss_long: sn.loss_long,
                        capacity_mbps: 1000.0,
                        residual_mbps: 900.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: sn.link_down,
                    },
                );
            }
        }
        let Some(sol) = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm, anchor_now_ns)
        else {
            continue;
        };

        if t_s < warmup_s {
            continue;
        }
        if sol.negative_cycle_detected {
            freezes += 1;
        }
        if sol.robust_downweighted_pairs > 0 {
            downweight_ticks += 1;
        }

        // Exclude 20 s EWMA step transients right after sharp sawtooth reset or burst transitions
        // when measuring steady-state A->B tracking against instantaneous truth.
        let in_ab_step_transient = if t_s < sawtooth_end_s {
            (t_s - warmup_s) % 300 < 20
        } else {
            let phase = (t_s - sawtooth_end_s) % 120;
            phase < 25 || (80..100).contains(&phase)
        };

        let mut g_veer = TopologyGraph::new();
        let mut g_rtt2 = TopologyGraph::new();
        for (&k, e) in &sol.edges {
            let u = k.src.get();
            let v = k.dst.get();
            let td = true_map[&(u, v)];
            let is_ab_pair = (u == 1 && v == 2) || (u == 2 && v == 1);
            if !is_ab_pair {
                let err = (e.delay_ms - td).abs();
                if err > max_non_ab_err_ms {
                    max_non_ab_err_ms = err;
                }
            } else if u == 1 && v == 2 && !in_ab_step_transient {
                let err = (e.delay_ms - td).abs();
                if err > max_ab_track_err_ms {
                    max_ab_track_err_ms = err;
                }
            }
            g_veer.insert_edge(
                k.src,
                k.dst,
                GraphEdge {
                    delay_ms: e.delay_ms,
                    jitter_ms: e.jitter_ms,
                    loss_ratio: e.loss_long,
                    rtt_ms: e.rtt_ms.unwrap_or(0.0),
                    capacity_mbps: e.capacity_mbps,
                    residual_mbps: e.residual_mbps,
                    effective_mtu: e.effective_mtu,
                    mtu_verified: e.mtu_verified,
                    link_down: e.link_down,
                },
            );
            g_rtt2.insert_edge(
                k.src,
                k.dst,
                GraphEdge {
                    delay_ms: e.rtt_ms.unwrap_or(0.0) / 2.0,
                    jitter_ms: e.jitter_ms,
                    loss_ratio: e.loss_long,
                    rtt_ms: e.rtt_ms.unwrap_or(0.0),
                    capacity_mbps: e.capacity_mbps,
                    residual_mbps: e.residual_mbps,
                    effective_mtu: e.effective_mtu,
                    mtu_verified: e.mtu_verified,
                    link_down: e.link_down,
                },
            );
        }

        // Step Color 10 routing on both directions A->B and B->A.
        let step_dir = |g: &TopologyGraph, sm: &mut AntiFlapState, src: NodeId, dst: NodeId| {
            let cur_cost = sm
                .active
                .as_ref()
                .and_then(|a| g.summarize_path(&a.hops))
                .map(|p| p.cost_ms);
            let cand = solve_color10_with_fallback(g, src, dst, 4, 0.02, cur_cost.is_none())
                .map(|(p, _)| p);
            if let Proposal::Install {
                path, is_failover, ..
            } = sm.propose(
                t_s,
                veer_common::ObjectiveKind::MinLatency,
                cand,
                cur_cost.is_some(),
                cur_cost,
                None,
                g.negative_cycle,
            ) {
                sm.commit_install(t_s, path, is_failover);
            }
        };
        step_dir(&g_veer, &mut sm_veer_ab, n1, n2);
        step_dir(&g_veer, &mut sm_veer_ba, n2, n1);
        step_dir(&g_rtt2, &mut sm_rtt2_ab, n1, n2);
        step_dir(&g_rtt2, &mut sm_rtt2_ba, n2, n1);

        // Score routing decisions outside burst transition windows (where hysteresis intentionally holds).
        let score_ab =
            !in_ab_step_transient && !(t_s >= sawtooth_end_s && (t_s - sawtooth_end_s) % 120 < 35);
        let true_ab_direct = true_map[&(1, 2)];
        let true_ab_relay = true_map[&(1, 3)] + true_map[&(3, 2)]; // 30 ms
        let true_ba_direct = true_map[&(2, 1)]; // always 20 ms
        let true_ba_relay = true_map[&(2, 3)] + true_map[&(3, 1)]; // 30 ms

        let path_true_cost = |hops: &[NodeId]| -> f64 {
            hops.windows(2)
                .map(|w| true_map[&(w[0].get(), w[1].get())])
                .sum()
        };

        if score_ab {
            let best_ab = true_ab_direct.min(true_ab_relay);
            route_secs += 1;
            if let Some(ref p) = sm_veer_ab.active {
                if path_true_cost(&p.hops) > best_ab + 5.0 {
                    veer_wrong += 1;
                }
            }
            if let Some(ref p) = sm_rtt2_ab.active {
                if path_true_cost(&p.hops) > best_ab + 5.0 {
                    rtt2_wrong += 1;
                }
            }
        }
        // B->A is ALWAYS healthy direct 20 ms vs 30 ms relay; score every second!
        let best_ba = true_ba_direct.min(true_ba_relay);
        route_secs += 1;
        if let Some(ref p) = sm_veer_ba.active {
            if path_true_cost(&p.hops) > best_ba + 5.0 {
                veer_wrong += 1;
            }
        }
        if let Some(ref p) = sm_rtt2_ba.active {
            if path_true_cost(&p.hops) > best_ba + 5.0 {
                rtt2_wrong += 1;
            }
        }
    }

    println!(
        "| S10_oneway_congest_4n | {route_secs} | {veer_wrong} | {rtt2_wrong} | non_AB={max_non_ab_err_ms:.2}ms A->B={max_ab_track_err_ms:.2}ms | freezes={freezes} | dw_ticks={downweight_ticks} |"
    );
    assert!(
        max_non_ab_err_ms <= 0.5,
        "S10 non-AB read error {max_non_ab_err_ms:.3} ms > 0.5 ms"
    );
    assert!(
        max_ab_track_err_ms <= 1.0,
        "S10 A->B tracking error {max_ab_track_err_ms:.3} ms > 1.0 ms"
    );
    assert_eq!(freezes, 0, "S10 had {freezes} false freezes");
    assert!(
        rtt2_wrong >= 500,
        "S10 sanity check: expected RTT/2 wrong >= 500, got {rtt2_wrong}"
    );
    assert!(
        veer_wrong * 10 <= rtt2_wrong,
        "S10 veer_wrong={veer_wrong} > rtt2_wrong/10 ({})",
        rtt2_wrong / 10
    );
    assert!(
        downweight_ticks > 1000,
        "S10 expected H12 robust downweighting to fire across sawtooth ticks, got {downweight_ticks}"
    );

    // Gate W3 P2-10: Combined +5 ppm crystal frequency step on node B DURING active one-way
    // sawtooth congestion on A->B (30 min): non-AB error must stay <= 0.5 ms with 0 freezes.
    let mut warm_comb = GaugeWarmState::default();
    let mut stats_comb: BTreeMap<EdgeKey, IncomingEdgeStats> = BTreeMap::new();
    let mut seqs_comb: BTreeMap<EdgeKey, u64> = BTreeMap::new();
    for &(_, _, k) in &edges_list {
        stats_comb.insert(k, IncomingEdgeStats::new(0.2, 200));
        seqs_comb.insert(k, 0);
    }
    let mut comb_non_ab_err = 0.0f64;
    let mut comb_freezes = 0u64;
    for t_s in 0..1860u64 {
        let ab_extra_ms = if t_s < 60 {
            0.0
        } else {
            2.8 * (((t_s - 60) % 300) as f64 / 299.0)
        };
        let mut true_map = BTreeMap::new();
        for &(u, v, k) in &edges_list {
            let base = true_delay_ms(ScenarioKind::Control, u, v, t_s, 0);
            let td = if u == 1 && v == 2 {
                base + ab_extra_ms
            } else {
                base
            };
            true_map.insert((u, v), td);
            let st = stats_comb.get_mut(&k).unwrap();
            for p in 0..5u64 {
                let t_tx_s = t_s as f64 + (p as f64) * 0.2;
                let noise_ms = rng.exp_ms(0.2);
                let t_rx_s = t_tx_s + (td + noise_ms) / 1000.0;
                // Apply +5 ppm crystal frequency step on node 2 at t = 600 s during sawtooth!
                let tx_ns = node_clock_ns(ScenarioKind::FreqShiftB5ppm, u, t_tx_s, 600);
                let rx_ns = node_clock_ns(ScenarioKind::FreqShiftB5ppm, v, t_rx_s, 600);
                let s = seqs_comb.entry(k).or_insert(0);
                *s += 1;
                st.record_probe(1, *s, tx_ns, rx_ns, 1, 0, 0, 0);
            }
            let tick_ns = node_clock_ns(ScenarioKind::FreqShiftB5ppm, v, (t_s + 1) as f64, 600);
            st.tick_1s(tick_ns);
        }
        let anchor_now_ns = node_clock_ns(ScenarioKind::FreqShiftB5ppm, 1, (t_s + 1) as f64, 600);
        let mut obs = BTreeMap::new();
        for &(_u, v, k) in &edges_list {
            let v_now_ns = node_clock_ns(ScenarioKind::FreqShiftB5ppm, v, (t_s + 1) as f64, 600);
            if let Some(sn) = stats_comb[&k].snapshot(v_now_ns) {
                obs.insert(
                    k,
                    DirectedObservation {
                        raw_offset_ns: sn.raw_offset_ns,
                        baseline_offset_ns: sn.baseline_offset_ns,
                        p95_offset_ns: sn.p95_offset_ns,
                        jitter_ms: sn.jitter_ms,
                        loss_short: sn.loss_short,
                        loss_long: sn.loss_long,
                        capacity_mbps: 1000.0,
                        residual_mbps: 900.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: sn.link_down,
                    },
                );
            }
        }
        let Some(sol) = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm_comb, anchor_now_ns)
        else {
            continue;
        };
        if t_s < 60 {
            continue;
        }
        if sol.negative_cycle_detected {
            comb_freezes += 1;
        }
        for (&k, e) in &sol.edges {
            let u = k.src.get();
            let v = k.dst.get();
            if !((u == 1 && v == 2) || (u == 2 && v == 1)) {
                let err = (e.delay_ms - true_map[&(u, v)]).abs();
                if err > comb_non_ab_err {
                    comb_non_ab_err = err;
                }
            }
        }
    }
    println!(
        "| S10b_freq_plus_congest | 1800s | +5ppm@600s | non_AB={comb_non_ab_err:.2}ms | freezes={comb_freezes} | ok |"
    );
    assert!(
        comb_non_ab_err <= 0.5,
        "S10b combined freq-step + one-way sawtooth non-AB err {comb_non_ab_err:.3} ms > 0.5 ms"
    );
    assert_eq!(comb_freezes, 0, "S10b had {comb_freezes} false freezes");
}

/// Traffic and faults for one run of the two-node carry simulation. Node 0 is A, node 1 is B,
/// and direction `i` is the one node `i` sends.
#[derive(Clone, Copy, Default)]
struct CarryRun {
    /// Whether the daemon's carry hold is applied at all.
    carry_on: bool,
    /// A sends 100 packets of 1420 B per second to B in `from..to` seconds.
    data_s: Option<(u64, u64)>,
    /// From these seconds on, nothing sent A to B or B to A arrives.
    cut_s: [Option<u64>; 2],
    /// 80 packets of 188 B per second and an 8 KB flooding burst every 30 s, both ways.
    idle_load: bool,
    end_s: u64,
}

#[derive(Default)]
struct CarryOutcome {
    /// Time from the cut of a direction to its receiver declaring the link down.
    detect_ms: [Option<u64>; 2],
    false_downs: u64,
    /// Probes sent by both nodes over the whole run, and A's rate over the 70 s before 920 s.
    probes: u64,
    pps_a_850_920: f64,
    ever_carrying: bool,
    /// From `data_s.0`: the first time both ladders are at k=0.
    both_base_at_ms: Option<u64>,
    /// From `data_s.1`: the first time either ladder leaves k=0, and the first time both are at 3.
    stretched_at_ms: Option<u64>,
    both_k3_at_ms: Option<u64>,
    pin_flaps: u64,
}

/// Two nodes, 10 ms steps, the daemon's 100 ms probe tick, 20 ms one way. Interface counters are
/// fed by the probes and the flows, sampled every second and read a second later, as the daemon
/// reads them. The pin and PIN_REQ rules are those of the daemon's probe tick.
fn sim_carry(run: CarryRun) -> CarryOutcome {
    use veer_probe::netlink_stats::{LinkBytesMap, LinkCounters};
    use veer_probe::stats::AdaptiveProbeLadder;

    const STEP_MS: u64 = 10;
    const DELAY_MS: u64 = 20;
    const PROBE_BYTES: u64 = 176;

    struct Node {
        ladder: AdaptiveProbeLadder,
        rx: IncomingEdgeStats,
        carry: CarryMap,
        link: LinkCounters,
        sample: Option<(LinkBytesMap, i64)>,
        seq: u64,
    }
    struct Packets {
        arrive_ms: u64,
        from: usize,
        count: u64,
        bytes: u64,
        /// Sequence, ladder step, PIN_REQ and send time of a probe.
        probe: Option<(u64, u8, bool, i64)>,
    }

    let peer = |i: usize| NodeId::new(2 - i as u16).unwrap();
    let mut nodes: [Node; 2] = std::array::from_fn(|i| Node {
        ladder: AdaptiveProbeLadder::new(100),
        rx: IncomingEdgeStats::new(0.2, 100),
        carry: CarryMap::new(BTreeMap::from([(peer(i), vec!["wg0".to_string()])])),
        link: LinkCounters::default(),
        sample: None,
        seq: 0,
    });
    let mut wire: std::collections::VecDeque<Packets> = Default::default();
    let mut out = CarryOutcome::default();
    let mut probes_a = 0u64;

    let first_step = 100 / STEP_MS;
    for step in first_step..run.end_s * 1000 / STEP_MS {
        let now_ms = step * STEP_MS;
        let now_ns = (now_ms as i64) * 1_000_000;
        let t_s = now_ms / 1000;

        if now_ms.is_multiple_of(1000) {
            for (i, node) in nodes.iter_mut().enumerate() {
                if let Some((sample, ts_ns)) = &node.sample {
                    node.carry.observe(sample, *ts_ns);
                }
                node.sample = Some((BTreeMap::from([("wg0".to_string(), node.link)]), now_ns));
                out.ever_carrying |= node.carry.busy(peer(i), now_ns);
                let was_down = node.rx.link_down;
                node.rx.tick_1s(now_ns);
                if node.rx.link_down && !was_down && run.cut_s[1 - i].is_none_or(|c| t_s < c) {
                    out.false_downs += 1;
                }
            }
        }

        // (from, packets, bytes each) of the flows that send in this step.
        let mut flows: Vec<(usize, u64, u64)> = Vec::new();
        if run.data_s.is_some_and(|(a, b)| (a..b).contains(&t_s)) {
            flows.push((0, 1, 1420));
        }
        if run.idle_load {
            let count = (step + 1) * 8 / 10 - step * 8 / 10;
            for from in 0..2 {
                flows.push((from, count, 188));
                if now_ms.is_multiple_of(30_000) {
                    flows.push((from, 7, 1200));
                }
            }
        }
        for (from, count, bytes) in flows {
            nodes[from].link.tx_packets += count;
            nodes[from].link.tx_bytes += count * bytes;
            wire.push_back(Packets {
                arrive_ms: now_ms + DELAY_MS,
                from,
                count,
                bytes,
                probe: None,
            });
        }

        if now_ms.is_multiple_of(100) {
            for (i, node) in nodes.iter_mut().enumerate() {
                let loss_down = node.rx.link_down || node.rx.has_short_loss();
                let excursion = node.rx.is_h17_excursion_pinned(now_ns);
                let peer_req = node.rx.peer_pin_requested;
                let send_pin_req = node
                    .rx
                    .should_request_peer_pin(now_ns, loss_down || excursion);
                let carrying = run.carry_on && node.carry.busy(peer(i), now_ns);
                step_ladder(
                    &mut node.ladder,
                    now_ms,
                    true,
                    loss_down,
                    loss_down || excursion || peer_req,
                    3,
                    carrying,
                );
                if !node.ladder.should_send(now_ms) {
                    continue;
                }
                node.seq += 1;
                node.rx.record_tx(node.seq, now_ns);
                node.link.tx_packets += 1;
                node.link.tx_bytes += PROBE_BYTES;
                out.probes += 1;
                probes_a += u64::from(i == 0 && (850..920).contains(&t_s));
                wire.push_back(Packets {
                    arrive_ms: now_ms + DELAY_MS,
                    from: i,
                    count: 1,
                    bytes: PROBE_BYTES,
                    probe: Some((node.seq, node.ladder.k(), send_pin_req, now_ns)),
                });
            }
        }

        while wire.front().is_some_and(|p| p.arrive_ms <= now_ms) {
            let p = wire.pop_front().unwrap();
            if run.cut_s[p.from].is_some_and(|c| p.arrive_ms >= c * 1000) {
                continue;
            }
            let node = &mut nodes[1 - p.from];
            node.link.rx_packets += p.count;
            node.link.rx_bytes += p.count * p.bytes;
            if let Some((seq, k, pin, tx_ns)) = p.probe {
                if node.rx.record_probe(1, seq, tx_ns, now_ns, 1, 0, 0, 0) {
                    node.rx.apply_peer_advertisement(1, seq, k, pin);
                }
            }
        }

        for (i, node) in nodes.iter_mut().enumerate() {
            // Node i receives direction 1 - i.
            let from = 1 - i;
            let thr_ns = compute_probe_silent_thr_ns(node.rx.effective_probe_interval_ms());
            let fired = node.rx.check_silent_timeout(now_ns, thr_ns);
            let cut_ms = run.cut_s[from].map(|c| c * 1000).filter(|&c| now_ms >= c);
            match cut_ms {
                Some(cut_ms) if node.rx.link_down => {
                    out.detect_ms[from].get_or_insert(now_ms - cut_ms);
                }
                None if fired => out.false_downs += 1,
                _ => {}
            }
        }

        let ks = [nodes[0].ladder.k(), nodes[1].ladder.k()];
        if let Some((from_s, to_s)) = run.data_s {
            if t_s >= from_s && ks == [0, 0] {
                out.both_base_at_ms.get_or_insert(now_ms);
            }
            if t_s >= to_s {
                if ks != [0, 0] {
                    out.stretched_at_ms.get_or_insert(now_ms);
                }
                if ks == [3, 3] {
                    out.both_k3_at_ms.get_or_insert(now_ms);
                }
            }
        }
    }
    out.pps_a_850_920 = probes_a as f64 / 70.0;
    out.pin_flaps = nodes.iter().map(|n| n.ladder.pin_flaps_total()).sum();
    out
}

/// Scenario 13 (`S11_carry_cadence`): a healthy link climbs to k=3, then carries data.
/// - `a`: with data both ladders return to k=0, and a cut of both directions is declared at once.
/// - `b`: a cut of the data direction only is declared at once by its receiver.
/// - `c`: the same cut with no data takes the 800 ms cadence's threshold.
/// - `d`: after the data stops, k=0 is held for 30 s, then the ladder climbs back with no flap
///   (k=1 one 60 s quiet step after the hold ends).
/// - `e`: an idle link with S-BFD-like load and flooding bursts is never taken for carrying.
fn verify_s11_carry_cadence() {
    let base = CarryRun {
        carry_on: true,
        data_s: Some((900, u64::MAX)),
        end_s: 930,
        ..CarryRun::default()
    };
    let a = sim_carry(CarryRun {
        cut_s: [Some(920), Some(920)],
        ..base
    });
    let b = sim_carry(CarryRun {
        cut_s: [Some(920), None],
        ..base
    });
    let c = sim_carry(CarryRun {
        data_s: None,
        cut_s: [Some(920), Some(920)],
        ..base
    });
    let d = sim_carry(CarryRun {
        data_s: Some((900, 920)),
        end_s: 1800,
        ..base
    });
    let idle = CarryRun {
        data_s: None,
        idle_load: true,
        end_s: 900,
        ..base
    };
    let e = sim_carry(idle);
    let e_off = sim_carry(CarryRun {
        carry_on: false,
        ..idle
    });

    let ms = |v: Option<u64>| v.unwrap_or(u64::MAX);
    let (a_ab, a_ba, b_ab) = (ms(a.detect_ms[0]), ms(a.detect_ms[1]), ms(b.detect_ms[0]));
    let (c_ab, c_ba) = (ms(c.detect_ms[0]), ms(c.detect_ms[1]));
    let (base_at, stretched_at, k3_at) = (
        ms(a.both_base_at_ms),
        ms(d.stretched_at_ms),
        ms(d.both_k3_at_ms),
    );
    let false_downs: u64 = [&a, &b, &c, &d, &e].iter().map(|r| r.false_downs).sum();
    println!(
        "| S11_carry_cadence | 1800s | a: k0_at={:.1}s detect={a_ab}/{a_ba}ms | b: detect={b_ab}ms | c_no_data: detect={c_ab}/{c_ba}ms pps={:.2} |",
        base_at as f64 / 1000.0,
        c.pps_a_850_920,
    );
    println!(
        "| S11_carry_cadence | d: k1_after_data={:.1}s k3_again={:.0}s flaps={} | e_idle: carrying={} probes={}/{} | false_down={false_downs} |",
        stretched_at.saturating_sub(920_000) as f64 / 1000.0,
        k3_at as f64 / 1000.0,
        d.pin_flaps,
        e.ever_carrying,
        e.probes,
        e_off.probes,
    );
    // The control comes first: it is what a carrying link is measured against.
    assert!(
        [c_ab, c_ba].iter().all(|t| (1990..=2810).contains(t)),
        "S11c without data detected in {c_ab}/{c_ba} ms, not 2.0-2.8 s"
    );
    assert!(
        c.pps_a_850_920 <= 1.3,
        "S11c idle link probes at {:.2} pps",
        c.pps_a_850_920
    );
    assert!(
        [a_ab, a_ba, b_ab].iter().all(|&t| t <= 360),
        "S11 carrying link detected in {a_ab}/{a_ba}/{b_ab} ms (> 360), no better than {c_ab} ms"
    );
    assert!(
        base_at <= 904_000,
        "S11a both ladders at k=0 only at {base_at} ms"
    );
    assert!(
        (1_009_000..=1_012_000).contains(&stretched_at) && k3_at <= 1_800_000,
        "S11d left k=0 at {stretched_at} ms and reached k=3 again at {k3_at} ms"
    );
    assert_eq!(d.pin_flaps, 0, "S11d counted the carry hold as a flap");
    assert_eq!(false_downs, 0, "S11 declared a healthy link down");
    assert!(!e.ever_carrying, "S11e idle link taken for carrying");
    assert_eq!(e.probes, e_off.probes, "S11e changed the idle probe count");
}
