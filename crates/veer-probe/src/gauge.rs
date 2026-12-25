// SPDX-License-Identifier: MIT OR Apache-2.0
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use veer_common::{EdgeKey, NodeId};

#[derive(Debug, Clone, Copy)]
pub struct DirectedObservation {
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    pub p95_offset_ns: i64,
    pub jitter_ms: f64,
    pub loss_short: f64,
    pub loss_long: f64,
    pub capacity_mbps: f64,
    pub residual_mbps: f64,
    pub effective_mtu: u16,
    pub mtu_verified: bool,
    pub link_down: bool,
}

const ATTRIBUTION_VALIDITY_S: u64 = 3600; // 1h validity when disconnected from quiet anchor
const QUIET_RTT_EXCESS_NS: i128 = 3_000_000; // 3.0 ms above pair RTT floor
const RTT_WINDOW_HOURS: usize = 24; // 24-hour rolling RTT floor per pair
const HOUR_NS: i64 = 3_600_000_000_000;
const DRIFT_SAMPLE_INTERVAL_NS: i64 = 60_000_000_000; // sample node clock model every 60 s
const DRIFT_HISTORY_MAX: usize = 60; // keep up to 60 min of quiet snapshots per node
const DRIFT_MIN_SAMPLES: usize = 4;
const DRIFT_MIN_SPAN_S: f64 = 180.0;
const MAX_DRIFT_NS_PER_S: f64 = 500_000.0; // +-500 ppm clamp
const BF_SHIFT_DELTA_NS: i128 = 500_000; // +0.5 ms per-edge shift for H4 delta-shifted BF
const MAX_REPORTED_NEG_CYCLES: usize = 4;
const INCONSISTENCY_THRESH_MS: f64 = 2.0;

#[derive(Debug, Clone)]
pub struct SolvedEdge {
    pub delay_ms: f64,
    pub baseline_delay_ms: f64,
    pub p95_delay_ms: f64,
    pub raw_offset_ms: f64,
    pub rtt_ms: Option<f64>,
    pub indep_rtt_ms: Option<f64>,
    pub jitter_ms: f64,
    pub loss_short: f64,
    pub loss_long: f64,
    pub capacity_mbps: f64,
    pub residual_mbps: f64,
    pub effective_mtu: u16,
    pub mtu_verified: bool,
    pub link_down: bool,
    pub attribution_valid: bool,
    pub attribution_age_s: u64,
}

#[derive(Debug, Clone)]
pub struct CycleReport {
    pub label: String,
    /// Ordered cycle vertices (`Gate W3 P2-7` completeness check for H14 scoped freeze).
    pub nodes: Vec<NodeId>,
    pub forward_sum_ms: f64,
    pub reverse_sum_ms: Option<f64>,
    pub indep_rtt_sum_ms: Option<f64>,
    pub closure_error_ms: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct GaugeSolution {
    pub anchor_node: NodeId,
    pub node_potentials_ms: BTreeMap<NodeId, f64>,
    pub edges: BTreeMap<EdgeKey, SolvedEdge>,
    pub cycles: Vec<CycleReport>,
    pub negative_cycle_detected: bool,
    pub negative_cycle_raw_detected: bool,
    /// Up to 4 canonicalized directed negative cycles (`< -1.0 ms`) discovered by the O(E)
    /// pair pass and delta-shifted reduced-weight Bellman-Ford (H4).
    pub negative_cycles: Vec<Vec<NodeId>>,
    /// H14: Complete node set `C` of discovered negative cycles when `< 4` cycles were found
    /// without truncation and the display-DFS-only path did not fire. `None` triggers global
    /// freeze when `negative_cycle_detected` is true.
    pub scoped_negative_cycle_nodes: Option<BTreeSet<NodeId>>,
    /// H12: Number of quiet pairs downweighted by Cauchy one-way divergence/RTT-excess or
    /// Huber IRLS residual clipping during this gauge solve.
    pub robust_downweighted_pairs: usize,
    pub gauge_inconsistency_ms: f64,
    pub gauge_inconsistent: bool,
}

impl GaugeSolution {
    /// H14: Returns `true` if re-optimization for a policy whose active path is `active_hops`
    /// must be frozen due to a negative cycle (scoped to `C` when `scoped_negative_cycle_nodes`
    /// is complete; global otherwise).
    pub fn is_path_frozen_by_negative_cycle(&self, active_hops: Option<&[NodeId]>) -> bool {
        if !self.negative_cycle_detected {
            return false;
        }
        match &self.scoped_negative_cycle_nodes {
            Some(c_nodes) => active_hops.is_some_and(|hs| hs.iter().any(|h| c_nodes.contains(h))),
            None => true,
        }
    }
}

/// O4 + H12: Zero-heap-allocation 24-hour rolling RTT floor ring buffer (`[u32; 24]` in
/// microseconds) plus anchored per-direction slow EWMAs (`alpha_slow = 0.025`) in exactly `136 B`
/// inline (zero size growth vs v0.6.0 O4).
#[derive(Debug, Clone)]
struct PairClockState {
    rtt_ring_us: [u32; RTT_WINDOW_HOURS],
    last_hour: i32,
    valid_mask: u32,
    smooth_jitter_ms: f32,
    // H19/H12: Anchored per-direction slow EWMA (`alpha_slow = 0.025`) of `raw_offset_ns`
    // so both local and remote LSA edges compute `(div_f, div_r)` with zero wire overhead.
    slow_f_ns: f32,
    slow_r_ns: f32,
    anchor_f_ns: i64,
    anchor_r_ns: i64,
}

const _: () = assert!(std::mem::size_of::<PairClockState>() == 136);

impl PairClockState {
    #[inline]
    fn ns_to_us_sat(rtt_ns: i128) -> u32 {
        (rtt_ns.max(0) / 1_000).min(u32::MAX as i128) as u32
    }

    fn new(now_ns: i64, seed_rtt_ns: i128, inst_j: f64, raw_f_ns: i64, raw_r_ns: i64) -> Self {
        let hour = now_ns
            .div_euclid(HOUR_NS)
            .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        let slot = hour.rem_euclid(RTT_WINDOW_HOURS as i32) as usize;
        let mut rtt_ring_us = [0u32; RTT_WINDOW_HOURS];
        rtt_ring_us[slot] = Self::ns_to_us_sat(seed_rtt_ns);
        Self {
            rtt_ring_us,
            last_hour: hour,
            valid_mask: 1u32 << slot,
            smooth_jitter_ms: inst_j as f32,
            slow_f_ns: 0.0,
            slow_r_ns: 0.0,
            anchor_f_ns: raw_f_ns,
            anchor_r_ns: raw_r_ns,
        }
    }

    /// Updates anchored slow EWMAs (`alpha_slow = 0.2 / 8 = 0.025`) and returns `(div_f_ns, div_r_ns)`.
    /// Re-anchors smoothly at `10 s` to preserve sub-microsecond `f32` precision with zero
    /// discontinuity across multi-year uptimes, and hard-resets past `1000 s` (clock reset).
    fn update_divergence(&mut self, raw_f_ns: i64, raw_r_ns: i64) -> (f64, f64) {
        const ALPHA_SLOW: f64 = 0.025;
        const SMOOTH_REANCHOR_NS: i128 = 10_000_000_000; // 10 s (sub-us f32 precision)
        const HARD_RESET_NS: i128 = 1_000_000_000_000; // 1000 s (clock reset / epoch jump)
        let mut rel_f = raw_f_ns as i128 - self.anchor_f_ns as i128;
        let mut rel_r = raw_r_ns as i128 - self.anchor_r_ns as i128;
        if rel_f.abs() > HARD_RESET_NS || rel_r.abs() > HARD_RESET_NS {
            self.anchor_f_ns = raw_f_ns;
            self.anchor_r_ns = raw_r_ns;
            self.slow_f_ns = 0.0;
            self.slow_r_ns = 0.0;
            return (0.0, 0.0);
        }
        let mut slow_f = self.slow_f_ns as f64;
        let mut slow_r = self.slow_r_ns as f64;
        if rel_f.abs() > SMOOTH_REANCHOR_NS {
            let shift = slow_f.round() as i64;
            self.anchor_f_ns = self.anchor_f_ns.saturating_add(shift);
            slow_f -= shift as f64;
            rel_f = raw_f_ns as i128 - self.anchor_f_ns as i128;
        }
        if rel_r.abs() > SMOOTH_REANCHOR_NS {
            let shift = slow_r.round() as i64;
            self.anchor_r_ns = self.anchor_r_ns.saturating_add(shift);
            slow_r -= shift as f64;
            rel_r = raw_r_ns as i128 - self.anchor_r_ns as i128;
        }
        let rf = rel_f as f64;
        let rr = rel_r as f64;
        slow_f = ALPHA_SLOW * rf + (1.0 - ALPHA_SLOW) * slow_f;
        slow_r = ALPHA_SLOW * rr + (1.0 - ALPHA_SLOW) * slow_r;
        self.slow_f_ns = slow_f as f32;
        self.slow_r_ns = slow_r as f32;
        (rf - slow_f, rr - slow_r)
    }

    fn update_rtt(&mut self, now_ns: i64, rtt_ns: i128) -> i128 {
        let hour = now_ns
            .div_euclid(HOUR_NS)
            .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        let rtt_us = Self::ns_to_us_sat(rtt_ns);
        let gap = hour as i64 - self.last_hour as i64;
        if gap >= RTT_WINDOW_HOURS as i64 || gap < 0 {
            self.valid_mask = 0;
            self.last_hour = hour;
        } else if gap > 0 {
            for step in 1..=gap {
                let s = (self.last_hour as i64 + step).rem_euclid(RTT_WINDOW_HOURS as i64) as usize;
                self.valid_mask &= !(1u32 << s);
            }
            self.last_hour = hour;
        }
        let slot = hour.rem_euclid(RTT_WINDOW_HOURS as i32) as usize;
        if (self.valid_mask & (1u32 << slot)) != 0 {
            if rtt_us < self.rtt_ring_us[slot] {
                self.rtt_ring_us[slot] = rtt_us;
            }
        } else {
            self.rtt_ring_us[slot] = rtt_us;
            self.valid_mask |= 1u32 << slot;
        }
        let mut min_v = u32::MAX;
        let mut mask = self.valid_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.rtt_ring_us[idx] < min_v {
                min_v = self.rtt_ring_us[idx];
            }
        }
        if min_v == u32::MAX {
            rtt_ns
        } else {
            (min_v as i128) * 1_000
        }
    }
}

#[derive(Debug, Clone)]
struct NodeClockModel {
    drift_ns_per_s: f64,
    last_quiet_ns: i64,
    last_hist_ns: Option<i64>,
    quiet_history: VecDeque<(i64, f64)>,
}

impl NodeClockModel {
    fn new(now_ns: i64) -> Self {
        Self {
            drift_ns_per_s: 0.0,
            last_quiet_ns: now_ns,
            last_hist_ns: None,
            quiet_history: VecDeque::with_capacity(DRIFT_HISTORY_MAX),
        }
    }

    fn record_quiet(&mut self, now_ns: i64, pot_ns: f64) {
        self.last_quiet_ns = now_ns;
        if let Some(last_t) = self.last_hist_ns {
            if now_ns.saturating_sub(last_t) < DRIFT_SAMPLE_INTERVAL_NS {
                return;
            }
        }
        self.last_hist_ns = Some(now_ns);
        self.quiet_history.push_back((now_ns, pot_ns));
        while self.quiet_history.len() > DRIFT_HISTORY_MAX {
            self.quiet_history.pop_front();
        }
        if self.quiet_history.len() >= DRIFT_MIN_SAMPLES {
            let (t0, v0) = self.quiet_history[0];
            let span_s = (now_ns - t0) as f64 / 1e9;
            if span_s >= DRIFT_MIN_SPAN_S {
                let n = self.quiet_history.len() as f64;
                let mut sx = 0.0;
                let mut sy = 0.0;
                for &(t, v) in &self.quiet_history {
                    sx += (t - t0) as f64 / 1e9;
                    sy += v - v0;
                }
                let mx = sx / n;
                let my = sy / n;
                let mut var = 0.0;
                let mut cov = 0.0;
                for &(t, v) in &self.quiet_history {
                    let dx = (t - t0) as f64 / 1e9 - mx;
                    let dy = (v - v0) - my;
                    var += dx * dx;
                    cov += dx * dy;
                }
                if var > 1e-6 {
                    self.drift_ns_per_s =
                        (cov / var).clamp(-MAX_DRIFT_NS_PER_S, MAX_DRIFT_NS_PER_S);
                }
            }
        }
    }
}

/// P2-2: Warm-start state retaining node `(offset, drift)` clock models, RTT-gated quiet pair
/// tracking, minute-level robust jitter weights, dense topology cache (T2-2), and cached
/// display cycles (T1-6).
#[derive(Debug, Default, Clone)]
pub struct GaugeWarmState {
    pub nodes: Vec<NodeId>,
    pub potentials_ns: Vec<f64>,
    pub last_iterations: usize,
    /// Number of shifted Bellman-Ford relaxation passes executed during the last solve (H4).
    pub last_bf_passes: usize,
    logical_now_ns: i64,
    last_now_ns: Option<i64>,
    pair_states: BTreeMap<(NodeId, NodeId), PairClockState>,
    node_models: BTreeMap<NodeId, NodeClockModel>,
    // T2-2: Cached sorted edge topology to avoid rebuilding index maps every tick.
    cached_edge_keys: Vec<EdgeKey>,
    cached_pairs: Vec<(usize, usize, NodeId, NodeId)>,
    // T1-6: Cached short-cycle display list refreshed conditionally.
    cached_cycles: Vec<CycleReport>,
    cycle_display_ticks: u64,
}

impl GaugeWarmState {
    /// Clears a node's drift history and removes pair RTT floors touching it (e.g. after a clock step).
    pub fn reset_node_history(&mut self, node: NodeId) {
        if let Some(m) = self.node_models.get_mut(&node) {
            m.quiet_history.clear();
            m.drift_ns_per_s = 0.0;
            m.last_hist_ns = None;
        }
        self.pair_states.retain(|&(a, b), _| a != node && b != node);
    }
}

/// Cold-start compatibility wrapper.
pub fn solve_gauge(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
) -> Option<GaugeSolution> {
    let mut warm = GaugeWarmState::default();
    solve_gauge_warm_at(observations, indep_rtts_ns, &mut warm, 0)
}

/// Warm-started solver advancing an internal 1 s logical clock.
pub fn solve_gauge_warm(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
    warm: &mut GaugeWarmState,
) -> Option<GaugeSolution> {
    let now_ns = warm.logical_now_ns;
    warm.logical_now_ns = warm.logical_now_ns.saturating_add(1_000_000_000);
    solve_gauge_warm_at(observations, indep_rtts_ns, warm, now_ns)
}

/// Warm-started RTT-gated `(offset, drift)` gauge solver evaluated at explicit monotonic `now_ns`.
pub fn solve_gauge_warm_at(
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
    warm: &mut GaugeWarmState,
    now_ns: i64,
) -> Option<GaugeSolution> {
    let mut live_pairs: BTreeSet<(NodeId, NodeId)> = BTreeSet::new();
    let mut bidir_obs: BTreeMap<EdgeKey, DirectedObservation> = BTreeMap::new();
    for (&k, &obs) in observations {
        if k.src == k.dst || obs.link_down {
            continue;
        }
        let rev_key = EdgeKey::new(k.dst, k.src);
        if let Some(rev) = observations.get(&rev_key) {
            if !rev.link_down {
                bidir_obs.insert(k, obs);
                let pair = if k.src < k.dst {
                    (k.src, k.dst)
                } else {
                    (k.dst, k.src)
                };
                live_pairs.insert(pair);
            }
        }
    }
    if bidir_obs.is_empty() {
        return None;
    }

    let mut nodes_set = BTreeSet::new();
    for k in bidir_obs.keys() {
        nodes_set.insert(k.src);
        nodes_set.insert(k.dst);
    }
    let nodes: Vec<NodeId> = nodes_set.into_iter().collect();
    let n = nodes.len();
    let anchor = nodes[0];
    let mut node_idx: BTreeMap<NodeId, usize> = BTreeMap::new();
    for (i, &nid) in nodes.iter().enumerate() {
        node_idx.insert(nid, i);
    }

    // Preserve existing potentials, pair RTT floors, and node clock models across topology churn.
    let prev_anchor = warm.nodes.first().copied();
    let anchor_changed = prev_anchor.is_some() && prev_anchor != Some(anchor);
    let prev_pots: BTreeMap<NodeId, f64> = warm
        .nodes
        .iter()
        .copied()
        .zip(warm.potentials_ns.iter().copied())
        .collect();
    let is_brand_new_graph = warm.nodes.is_empty();
    let is_cold = warm.nodes != nodes || warm.potentials_ns.len() != n;
    let dt_s = match warm.last_now_ns {
        Some(prev) if now_ns > prev => (now_ns - prev) as f64 / 1e9,
        _ => 0.0,
    };
    warm.last_now_ns = Some(now_ns);
    if !is_brand_new_graph {
        warm.pair_states.retain(|p, _| live_pairs.contains(p));
        warm.node_models.retain(|nid, _| node_idx.contains_key(nid));
    }
    let mut is_new_node = vec![false; n];
    for (i, &nid) in nodes.iter().enumerate() {
        if let std::collections::btree_map::Entry::Vacant(e) = warm.node_models.entry(nid) {
            e.insert(NodeClockModel::new(now_ns));
            is_new_node[i] = true;
        }
    }
    // Rebase node clock models whenever the reference anchor changes (e.g., anchor exits or a
    // lower-ID node joins) so old-anchor potentials in `quiet_history` never look like a huge
    // clock-drift step in the new anchor frame.
    if anchor_changed {
        let anchor_prev_drift = if !is_new_node[0] {
            warm.node_models
                .get(&anchor)
                .map(|m| m.drift_ns_per_s)
                .unwrap_or(0.0)
        } else {
            0.0
        };
        for (&nid, m) in &mut warm.node_models {
            if is_new_node[0] || nid == anchor {
                m.drift_ns_per_s = 0.0;
            } else {
                m.drift_ns_per_s = (m.drift_ns_per_s - anchor_prev_drift)
                    .clamp(-MAX_DRIFT_NS_PER_S, MAX_DRIFT_NS_PER_S);
            }
            m.quiet_history.clear();
            m.last_hist_ns = None;
        }
    }

    let prev_node_models_len = warm.node_models.len();
    let prev_edge_keys_match = warm.cached_edge_keys.len() == bidir_obs.len()
        && warm
            .cached_edge_keys
            .iter()
            .zip(bidir_obs.keys())
            .all(|(a, b)| a == b);
    let topo_changed = is_cold || !prev_edge_keys_match;
    if topo_changed {
        warm.cached_edge_keys = bidir_obs.keys().copied().collect();
        warm.cached_pairs = live_pairs
            .iter()
            .map(|&(a, b)| (node_idx[&a], node_idx[&b], a, b))
            .collect();
    }
    let _ = prev_node_models_len;

    // Update per-pair 24h RTT floor & H12/H19 robust Cauchy jitter weights; classify quiet pairs.
    // Tuple: (ai, bi, target_i128, weight, cauchy_downweighted)
    let mut quiet_constraints: Vec<(usize, usize, i128, f64, bool)> =
        Vec::with_capacity(warm.cached_pairs.len());
    let mut all_constraints: Vec<(usize, usize, i128, f64, bool)> =
        Vec::with_capacity(warm.cached_pairs.len());
    let mut quiet_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(ai, bi, a, b) in &warm.cached_pairs {
        let f = bidir_obs[&EdgeKey::new(a, b)];
        let r = bidir_obs[&EdgeKey::new(b, a)];
        let rtt_ns = f.raw_offset_ns as i128 + r.raw_offset_ns as i128;
        let base_rtt_ns = f.baseline_offset_ns as i128 + r.baseline_offset_ns as i128;
        let inst_j = (f.jitter_ms + r.jitter_ms).max(0.2);
        let is_new_pair = !warm.pair_states.contains_key(&(a, b));
        let pst = warm.pair_states.entry((a, b)).or_insert_with(|| {
            PairClockState::new(
                now_ns,
                rtt_ns.min(base_rtt_ns),
                inst_j,
                f.raw_offset_ns,
                r.raw_offset_ns,
            )
        });
        let rtt_floor_ns = pst.update_rtt(now_ns, rtt_ns);
        let (div_f_ns, div_r_ns) = pst.update_divergence(f.raw_offset_ns, r.raw_offset_ns);
        pst.smooth_jitter_ms =
            (pst.smooth_jitter_ms as f64 * (59.0 / 60.0) + inst_j * (1.0 / 60.0)) as f32;
        let rtt_excess_ns = rtt_ns - rtt_floor_ns;
        let pair_cold_quiet = is_brand_new_graph || is_new_pair;
        let is_quiet = pair_cold_quiet
            || (rtt_excess_ns <= QUIET_RTT_EXCESS_NS && f.loss_short <= 0.1 && r.loss_short <= 0.1);
        let target_i128 = if pair_cold_quiet {
            (f.baseline_offset_ns as i128 - r.baseline_offset_ns as i128) / 2
        } else {
            (f.raw_offset_ns as i128 - r.raw_offset_ns as i128) / 2
        };
        let j_w = (pst.smooth_jitter_ms as f64).max(0.5);
        // H12 + Gate W3 P2-10: Cauchy downweight `w = 1 / (j_w^2 * (1 + (x / 1 ms)^2))` where
        // `x = max(rtt_excess, |div_f - div_r|)` gated by a positive frequency-step sub-check:
        // pure symmetric clock-rate shifts yield `div_f + div_r ~= 0` while active one-way
        // congestion yields positive `div_f + div_r ~= |div_f - div_r|` (recovery `div_sum < 0`
        // clears immediately rather than lingering for ~40 s).
        let (weight, cauchy_downweighted) = if pair_cold_quiet {
            (1.0 / (j_w * j_w), false)
        } else {
            let div_diff_ns = (div_f_ns - div_r_ns).abs();
            let div_sum_pos_ns = (div_f_ns + div_r_ns).max(0.0);
            let eff_div_ns = if div_sum_pos_ns > 0.0 && div_sum_pos_ns >= 0.35 * div_diff_ns {
                div_diff_ns.min(2.5 * div_sum_pos_ns)
            } else {
                0.0
            };
            let x_ms = ((rtt_excess_ns.max(0) as f64) / 1_000_000.0).max(eff_div_ns / 1_000_000.0);
            let denom = 1.0 + x_ms * x_ms;
            (1.0 / (j_w * j_w * denom), x_ms > 1.0)
        };
        all_constraints.push((ai, bi, target_i128, weight, cauchy_downweighted));
        if is_quiet {
            quiet_constraints.push((ai, bi, target_i128, weight, cauchy_downweighted));
            quiet_adj[ai].push(bi);
            quiet_adj[bi].push(ai);
        }
    }

    // Partition quiet subgraph into connected components (T2-3 multi-quiet-component relaxation).
    let mut comp_id = vec![usize::MAX; n];
    let mut comp_sizes: Vec<usize> = Vec::new();
    let mut q = VecDeque::new();
    for start in 0..n {
        if comp_id[start] != usize::MAX {
            continue;
        }
        let cid = comp_sizes.len();
        comp_id[start] = cid;
        let mut sz = 1usize;
        q.push_back(start);
        while let Some(u) = q.pop_front() {
            for &v in &quiet_adj[u] {
                if comp_id[v] == usize::MAX {
                    comp_id[v] = cid;
                    sz += 1;
                    q.push_back(v);
                }
            }
        }
        comp_sizes.push(sz);
    }
    let anchor_comp = comp_id[0];
    let connected: Vec<bool> = (0..n).map(|i| comp_id[i] == anchor_comp).collect();

    // Initialize dense potentials: preserve drift-extrapolated values for known nodes,
    // and seed genuinely new nodes via BFS spanning tree from any initialized neighbor.
    let mut pot_f = if !is_cold {
        let mut p = warm.potentials_ns.clone();
        for (i, &nid) in nodes.iter().enumerate() {
            if i == 0 {
                p[0] = 0.0;
            } else if let Some(m) = warm.node_models.get(&nid) {
                p[i] += m.drift_ns_per_s * dt_s;
            }
        }
        p
    } else {
        let anchor_prev = prev_pots.get(&anchor).copied().unwrap_or(0.0);
        let mut coarse: Vec<Option<f64>> = vec![None; n];
        let mut bq = VecDeque::new();
        for (i, &nid) in nodes.iter().enumerate() {
            if !is_brand_new_graph && !is_new_node[i] {
                if let Some(&pp) = prev_pots.get(&nid) {
                    let drift = warm
                        .node_models
                        .get(&nid)
                        .map(|m| m.drift_ns_per_s * dt_s)
                        .unwrap_or(0.0);
                    let val = if i == 0 {
                        0.0
                    } else {
                        (pp - anchor_prev) + drift
                    };
                    coarse[i] = Some(val);
                    bq.push_back(i);
                }
            }
        }
        let mut tree_adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
        for &(ai, bi, a, b) in &warm.cached_pairs {
            let f = bidir_obs[&EdgeKey::new(a, b)];
            let r = bidir_obs[&EdgeKey::new(b, a)];
            let diff_ab =
                ((f.baseline_offset_ns as i128 - r.baseline_offset_ns as i128) / 2) as f64;
            tree_adj[ai].push((bi, diff_ab));
            tree_adj[bi].push((ai, -diff_ab));
        }
        while let Some(u) = bq.pop_front() {
            let tu = coarse[u].unwrap();
            for &(v, d_uv) in &tree_adj[u] {
                if coarse[v].is_none() {
                    coarse[v] = Some(tu + d_uv);
                    bq.push_back(v);
                }
            }
        }
        for start in 0..n {
            if coarse[start].is_some() {
                continue;
            }
            coarse[start] = Some(0.0);
            let mut bq2 = VecDeque::new();
            bq2.push_back(start);
            while let Some(u) = bq2.pop_front() {
                let tu = coarse[u].unwrap();
                for &(v, d_uv) in &tree_adj[u] {
                    if coarse[v].is_none() {
                        coarse[v] = Some(tu + d_uv);
                        bq2.push_back(v);
                    }
                }
            }
        }
        let mut out: Vec<f64> = coarse.into_iter().map(|v| v.unwrap_or(0.0)).collect();
        // Always normalize so anchor (index 0) starts at 0.0 even when a new lower-ID node joins.
        let c0 = out[0];
        if c0 != 0.0 {
            for v in &mut out {
                *v -= c0;
            }
            out[0] = 0.0;
        }
        out
    };

    // T1-5 + T2-3 + H12: Delta-form i128-anchored Jacobi-Preconditioned Conjugate Gradient (PCG)
    // solving across ALL quiet components (size >= 2) with 1 us stopping tolerance, followed by
    // one Huber IRLS residual pass (`c = max(1.0 ms, 3 * MAD)`) when >= 3 constraints exist.
    let active_constraints: Vec<(usize, usize, i128, f64, bool)> = if is_brand_new_graph {
        all_constraints
    } else {
        quiet_constraints
            .into_iter()
            .filter(|&(ai, bi, _, _, _)| comp_id[ai] == comp_id[bi] && comp_sizes[comp_id[ai]] >= 2)
            .collect()
    };

    let base_pot: Vec<i128> = pot_f.iter().map(|&v| v.round() as i128).collect();
    let mut delta_constraints: Vec<(usize, usize, f64, f64)> =
        Vec::with_capacity(active_constraints.len());
    let mut downweighted_flags: Vec<bool> = Vec::with_capacity(active_constraints.len());
    for &(ai, bi, target_i128, w, dw) in &active_constraints {
        let dt = (target_i128 - (base_pot[bi] - base_pot[ai])) as f64;
        delta_constraints.push((ai, bi, dt, w));
        downweighted_flags.push(dw);
    }

    let (mut dx, mut iters) = solve_pcg_delta(
        n,
        &delta_constraints,
        &comp_id,
        &comp_sizes,
        anchor_comp,
        is_brand_new_graph,
    );

    // H12: One Huber IRLS pass on residuals with `c = max(1.0 ms, 3 * MAD)`.
    // Two-node meshes (1 constraint) and clean meshes (all residuals <= 1.0 ms) skip pass #2.
    if !is_brand_new_graph && delta_constraints.len() >= 3 {
        let mut resids: Vec<f64> = delta_constraints
            .iter()
            .map(|&(ai, bi, dt, _)| ((dx[bi] - dx[ai]) - dt).abs())
            .collect();
        let mut sorted = resids.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let mid = sorted.len() / 2;
        let mad_ns = if sorted.len().is_multiple_of(2) {
            0.5 * (sorted[mid - 1] + sorted[mid])
        } else {
            sorted[mid]
        };
        let c_ns = 1_000_000.0_f64.max(3.0 * mad_ns);
        let mut any_clipped = false;
        for (idx, r_ns) in resids.drain(..).enumerate() {
            if r_ns > c_ns {
                delta_constraints[idx].3 *= c_ns / r_ns;
                downweighted_flags[idx] = true;
                any_clipped = true;
            }
        }
        if any_clipped {
            let (dx2, iters2) = solve_pcg_delta(
                n,
                &delta_constraints,
                &comp_id,
                &comp_sizes,
                anchor_comp,
                is_brand_new_graph,
            );
            dx = dx2;
            iters = iters.saturating_add(iters2);
        }
    }
    let robust_downweighted_pairs = downweighted_flags.iter().filter(|&&b| b).count();

    let mut potentials_ns = vec![0i128; n];
    for i in 0..n {
        let p = base_pot[i].saturating_add(dx[i].round() as i128);
        potentials_ns[i] = p;
        pot_f[i] = p as f64;
    }
    potentials_ns[0] = 0;
    pot_f[0] = 0.0;

    // Update per-node quiet clock models and compute attribution age per node.
    // Never reset `last_quiet_ns` for an existing node disconnected from the anchor quiet component.
    let mut node_age_s = vec![0u64; n];
    for (i, &nid) in nodes.iter().enumerate() {
        let model = warm
            .node_models
            .entry(nid)
            .or_insert_with(|| NodeClockModel::new(now_ns));
        if i == 0 {
            model.last_quiet_ns = now_ns;
            node_age_s[i] = 0;
        } else if is_brand_new_graph || connected[i] {
            model.record_quiet(now_ns, pot_f[i]);
            node_age_s[i] = 0;
        } else {
            node_age_s[i] =
                (now_ns.saturating_sub(model.last_quiet_ns).max(0) / 1_000_000_000) as u64;
        }
    }

    // Compute quiet cycle inconsistency (max exact residual across active constraints).
    let mut max_resid_ns = 0.0f64;
    if active_constraints.len() >= 2 {
        for &(ai, bi, target_i128, _, _) in &active_constraints {
            let resid = ((potentials_ns[bi] - potentials_ns[ai]) - target_i128).abs() as f64;
            if resid > max_resid_ns {
                max_resid_ns = resid;
            }
        }
    }
    let gauge_inconsistency_ms = max_resid_ns / 1_000_000.0;
    let gauge_inconsistent = gauge_inconsistency_ms > INCONSISTENCY_THRESH_MS;

    warm.nodes = nodes.clone();
    warm.potentials_ns = pot_f;
    warm.last_iterations = iters;

    let mut potentials_ms = BTreeMap::new();
    for (i, &nid) in nodes.iter().enumerate() {
        potentials_ms.insert(nid, potentials_ns[i] as f64 / 1_000_000.0);
    }

    // H4 (a): Exact O(E) bidirectional pair pass before shifted BF.
    // Sub-ms negative pairs (-1 ms <= s < 0) set `pair_neg_raw` without freezing; pairs < -1 ms
    // freeze immediately, record `[a, b]` (up to 4), and mask both directions before shifted BF.
    let mut pair_neg_raw = false;
    let mut pair_neg_1ms = false;
    let mut cycles_truncated = false;
    let mut negative_cycles: Vec<Vec<NodeId>> = Vec::new();
    let mut masked_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for &(ai, bi, a, b) in &warm.cached_pairs {
        let s = bidir_obs[&EdgeKey::new(a, b)].raw_offset_ns as i128
            + bidir_obs[&EdgeKey::new(b, a)].raw_offset_ns as i128;
        if s < 0 {
            pair_neg_raw = true;
            if s < -1_000_000 {
                pair_neg_1ms = true;
                masked_pairs.insert((ai.min(bi), ai.max(bi)));
                if negative_cycles.len() < MAX_REPORTED_NEG_CYCLES {
                    negative_cycles.push(vec![a, b]);
                } else {
                    cycles_truncated = true;
                }
            }
        }
    }

    // H4 (b): Delta-shifted reduced-weight BF on `w'' = w - (pi_v - pi_u) + 0.5 ms`.
    // Preserves cycle sums up to +L * 0.5 ms so sub-ms noise pairs never trigger O(N*E) BF spins,
    // while catching every negative cycle with sum < -L * 0.5 ms (2-cycles < -1 ms, 3-cycles < -1.5 ms)
    // in 1..3 passes with O(N) per-pass parent-walk early exit.
    let mut min_shifted_w: i128 = i128::MAX;
    let mut min_reduced_w: i128 = i128::MAX;
    let mut bf_edges: Vec<(usize, usize, i128, i128)> = Vec::with_capacity(bidir_obs.len());
    for (&k, &obs) in &bidir_obs {
        let si = node_idx[&k.src];
        let di = node_idx[&k.dst];
        if !masked_pairs.is_empty() && masked_pairs.contains(&(si.min(di), si.max(di))) {
            continue;
        }
        let w_raw = obs.raw_offset_ns as i128;
        let w_red = w_raw - (potentials_ns[di] - potentials_ns[si]);
        if w_red < min_reduced_w {
            min_reduced_w = w_red;
        }
        let w_shifted = w_red + BF_SHIFT_DELTA_NS;
        if w_shifted < min_shifted_w {
            min_shifted_w = w_shifted;
        }
        bf_edges.push((si, di, w_raw, w_shifted));
    }
    let (bf_found_1ms, bf_passes, bf_truncated) = if min_shifted_w >= 0 {
        (false, 0, false)
    } else if negative_cycles.len() >= MAX_REPORTED_NEG_CYCLES {
        (false, 0, true)
    } else {
        find_negative_cycles_shifted_bf(n, &nodes, &bf_edges, &mut negative_cycles)
    };
    cycles_truncated |= bf_truncated;
    warm.last_bf_passes = bf_passes;

    // Opus W3 P2-3: Exact 3-cycle check covering `(-1.5, -1.0] ms` across ALL nodes (not capped by
    // the 16-cycle display DFS). By pigeonhole, any 3-cycle with sum < -1.0 ms has at least one edge
    // with reduced weight < -333_333 ns, so healthy graphs skip this in O(1).
    let mut exact_3cyc_1ms = false;
    if min_reduced_w < -333_333 {
        let mut out_adj: Vec<Vec<(usize, i128)>> = vec![Vec::new(); n];
        for &(si, di, w_raw, _) in &bf_edges {
            out_adj[si].push((di, w_raw));
        }
        for &(u, v, w_uv, w_shifted) in &bf_edges {
            let w_red = w_shifted - BF_SHIFT_DELTA_NS;
            if w_red >= -333_333 {
                continue;
            }
            for &(x, w_vx) in &out_adj[v] {
                if x == u || x == v {
                    continue;
                }
                if let Some(&(_, w_xu)) = out_adj[x].iter().find(|&&(dst, _)| dst == u) {
                    if w_uv.saturating_add(w_vx).saturating_add(w_xu) < -1_000_000 {
                        exact_3cyc_1ms = true;
                        let mut cyc = vec![nodes[u], nodes[v], nodes[x]];
                        if let Some((min_pos, _)) =
                            cyc.iter().enumerate().min_by_key(|&(_, nid)| nid)
                        {
                            cyc.rotate_left(min_pos);
                        }
                        if !negative_cycles.contains(&cyc) {
                            if negative_cycles.len() < MAX_REPORTED_NEG_CYCLES {
                                negative_cycles.push(cyc);
                            } else {
                                cycles_truncated = true;
                            }
                        }
                    }
                }
            }
        }
    }

    let neg_bf_1ms = pair_neg_1ms || bf_found_1ms || exact_3cyc_1ms;
    let neg_raw_detected = pair_neg_raw || bf_found_1ms || exact_3cyc_1ms;

    // T1-6: Run short-cycle display DFS immediately when negative cycle detected, topology changed, or every 10 ticks.
    let cached_negative_cycle = warm.cached_cycles.iter().any(|c| c.forward_sum_ms < -1.0);
    let need_cycle_dfs = neg_raw_detected
        || topo_changed
        || cached_negative_cycle
        || warm.cached_cycles.is_empty()
        || warm.cycle_display_ticks.is_multiple_of(10);
    warm.cycle_display_ticks = warm.cycle_display_ticks.wrapping_add(1);
    if need_cycle_dfs {
        warm.cached_cycles = evaluate_cycles_display(&nodes, &bidir_obs, indep_rtts_ns);
    }
    let cycles = warm.cached_cycles.clone();
    let cycle_neg_1ms = cycles.iter().any(|c| c.forward_sum_ms < -1.0);
    let display_only_neg = cycle_neg_1ms && !neg_bf_1ms;
    let negative_cycle_detected = neg_bf_1ms || cycle_neg_1ms;
    let neg_raw_detected = neg_raw_detected || cycle_neg_1ms;

    // H14 + Gate W3 P2-7: Scoped negative-cycle freeze applies ONLY when `C` is complete:
    // fewer than 4 cycles discovered, no cap truncation, display-DFS-only path did not fire, AND
    // every display DFS cycle summing below -1.0 ms (such as a 4-cycle in `(-2, -1) ms`) has all
    // of its vertices already inside `C`.
    let scoped_negative_cycle_nodes: Option<BTreeSet<NodeId>> = if negative_cycle_detected
        && !cycles_truncated
        && !display_only_neg
        && !negative_cycles.is_empty()
        && negative_cycles.len() < MAX_REPORTED_NEG_CYCLES
    {
        let mut c_nodes = BTreeSet::new();
        for cyc in &negative_cycles {
            for &nid in cyc {
                c_nodes.insert(nid);
            }
        }
        let display_uncovered = cycles
            .iter()
            .filter(|c| c.forward_sum_ms < -1.0)
            .any(|c| c.nodes.iter().any(|nid| !c_nodes.contains(nid)));
        if display_uncovered {
            None
        } else {
            Some(c_nodes)
        }
    } else {
        None
    };

    let mut edges = BTreeMap::new();
    for (&k, &obs) in &bidir_obs {
        let si = node_idx[&k.src];
        let di = node_idx[&k.dst];
        let gauge_ns = potentials_ns[di] - potentials_ns[si];
        let delay_ms = (obs.raw_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let baseline_delay_ms = (obs.baseline_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let p95_delay_ms = (obs.p95_offset_ns as i128 - gauge_ns) as f64 / 1_000_000.0;
        let rev = bidir_obs[&EdgeKey::new(k.dst, k.src)];
        let rtt_ms =
            Some((obs.raw_offset_ns as i128 + rev.raw_offset_ns as i128) as f64 / 1_000_000.0);
        let indep_rtt_ms = indep_rtts_ns
            .get(&k)
            .or_else(|| indep_rtts_ns.get(&EdgeKey::new(k.dst, k.src)))
            .map(|&v| v as f64 / 1_000_000.0);
        let edge_age_s = node_age_s[si].max(node_age_s[di]);
        let edge_neg_veto = match &scoped_negative_cycle_nodes {
            Some(c_nodes) => c_nodes.contains(&k.src) || c_nodes.contains(&k.dst),
            None => negative_cycle_detected,
        };
        let attribution_valid =
            edge_age_s <= ATTRIBUTION_VALIDITY_S && !gauge_inconsistent && !edge_neg_veto;
        edges.insert(
            k,
            SolvedEdge {
                delay_ms,
                baseline_delay_ms,
                p95_delay_ms,
                raw_offset_ms: obs.raw_offset_ns as f64 / 1_000_000.0,
                rtt_ms,
                indep_rtt_ms,
                jitter_ms: obs.jitter_ms,
                loss_short: obs.loss_short,
                loss_long: obs.loss_long,
                capacity_mbps: obs.capacity_mbps,
                residual_mbps: obs.residual_mbps,
                effective_mtu: obs.effective_mtu,
                mtu_verified: obs.mtu_verified,
                link_down: obs.link_down,
                attribution_valid,
                attribution_age_s: edge_age_s,
            },
        );
    }

    Some(GaugeSolution {
        anchor_node: anchor,
        node_potentials_ms: potentials_ms,
        edges,
        cycles,
        negative_cycle_detected,
        negative_cycle_raw_detected: neg_raw_detected,
        negative_cycles,
        scoped_negative_cycle_nodes,
        robust_downweighted_pairs,
        gauge_inconsistency_ms,
        gauge_inconsistent,
    })
}

/// Jacobi-Preconditioned Conjugate Gradient (PCG) delta-form solver shared by the initial
/// Cauchy-weighted pass and the H12 Huber IRLS residual-refinement pass.
fn solve_pcg_delta(
    n: usize,
    delta_constraints: &[(usize, usize, f64, f64)],
    comp_id: &[usize],
    comp_sizes: &[usize],
    anchor_comp: usize,
    is_brand_new_graph: bool,
) -> (Vec<f64>, usize) {
    let mut dx = vec![0.0f64; n];
    if delta_constraints.is_empty() {
        return (dx, 0);
    }
    let mut wsum = vec![0.0f64; n];
    let mut r = vec![0.0f64; n];
    for &(ai, bi, dt, w) in delta_constraints {
        wsum[ai] += w;
        wsum[bi] += w;
        r[bi] += w * dt;
        r[ai] -= w * dt;
    }
    let mut iters = 0usize;
    let mut z = vec![0.0f64; n];
    let mut max_precond_r = 0.0f64;
    let mut rz = 0.0f64;
    for i in 0..n {
        if wsum[i] > 0.0 {
            let zi = r[i] / wsum[i];
            z[i] = zi;
            let az = zi.abs();
            if az > max_precond_r {
                max_precond_r = az;
            }
            rz += r[i] * zi;
        }
    }
    if max_precond_r >= 1_000.0 && rz > 1e-18 {
        let mut p = z.clone();
        let mut ap = vec![0.0f64; n];
        let max_iters = n.clamp(32, 128);
        for iter in 1..=max_iters {
            iters = iter;
            ap.fill(0.0);
            for &(ai, bi, _, w) in delta_constraints {
                let diff = w * (p[bi] - p[ai]);
                ap[bi] += diff;
                ap[ai] -= diff;
            }
            let mut pap = 0.0f64;
            for i in 0..n {
                pap += p[i] * ap[i];
            }
            if pap <= 1e-18 {
                break;
            }
            let alpha = rz / pap;
            max_precond_r = 0.0;
            let mut rz_new = 0.0f64;
            for i in 0..n {
                if wsum[i] > 0.0 {
                    dx[i] += alpha * p[i];
                    r[i] -= alpha * ap[i];
                    let zi = r[i] / wsum[i];
                    z[i] = zi;
                    let az = zi.abs();
                    if az > max_precond_r {
                        max_precond_r = az;
                    }
                    rz_new += r[i] * zi;
                }
            }
            if max_precond_r < 1_000.0 || rz_new <= 1e-18 {
                break;
            }
            let beta = rz_new / rz;
            rz = rz_new;
            for i in 0..n {
                if wsum[i] > 0.0 {
                    p[i] = z[i] + beta * p[i];
                }
            }
        }
    }

    // Shift anchor component so node 0 == 0; center each other quiet component around zero mean dx.
    let anchor_shift = dx[0];
    let mut comp_wsum = vec![0.0f64; comp_sizes.len()];
    let mut comp_dx_sum = vec![0.0f64; comp_sizes.len()];
    for i in 0..n {
        let cid = comp_id[i];
        if cid != anchor_comp && comp_sizes[cid] >= 2 && wsum[i] > 0.0 {
            comp_wsum[cid] += wsum[i];
            comp_dx_sum[cid] += wsum[i] * dx[i];
        }
    }
    for i in 0..n {
        let cid = comp_id[i];
        if is_brand_new_graph || cid == anchor_comp {
            dx[i] -= anchor_shift;
        } else if comp_sizes[cid] >= 2 && comp_wsum[cid] > 0.0 {
            dx[i] -= comp_dx_sum[cid] / comp_wsum[cid];
        }
    }
    dx[0] = 0.0;
    (dx, iters)
}

/// H4: Delta-shifted reduced-weight Bellman-Ford with O(N) per-pass parent-walk early exit and
/// multi-cycle extraction (masking found cycle edges between rounds, up to `MAX_REPORTED_NEG_CYCLES`).
///
/// Each edge tuple is `(u, v, w_raw_ns, w_shifted_ns)` where `w_shifted_ns = w_raw - (pi_v - pi_u) + 500_000`.
/// Returns `(found_any_cycle_below_1ms, total_bf_passes, truncated)`.
fn find_negative_cycles_shifted_bf(
    n: usize,
    nodes: &[NodeId],
    edges: &[(usize, usize, i128, i128)],
    out_cycles: &mut Vec<Vec<NodeId>>,
) -> (bool, usize, bool) {
    if n < 2 || edges.is_empty() {
        return (false, 0, false);
    }
    if out_cycles.len() >= MAX_REPORTED_NEG_CYCLES {
        return (false, 0, true);
    }
    let mut masked = vec![false; edges.len()];
    let mut dist = vec![0i128; n];
    let mut parent: Vec<Option<(usize, usize)>> = vec![None; n];
    let mut relaxed_verts: Vec<usize> = Vec::with_capacity(n);
    let mut relaxed_stamp = vec![0u32; n];
    let mut pass_checked = vec![0u32; n];
    let mut walk_stamp = vec![0u32; n];
    let mut stamp: u32 = 0;
    let mut total_passes: usize = 0;
    let mut found_any = false;

    while out_cycles.len() < MAX_REPORTED_NEG_CYCLES {
        // Skip round immediately if all remaining unmasked edges have w_shifted >= 0.
        let mut min_w = i128::MAX;
        for (i, &(_, _, _, ws)) in edges.iter().enumerate() {
            if !masked[i] && ws < min_w {
                min_w = ws;
            }
        }
        if min_w >= 0 {
            break;
        }

        dist.fill(0);
        parent.fill(None);
        let mut round_cycle: Option<(Vec<NodeId>, Vec<usize>)> = None;

        for _pass in 0..n {
            total_passes += 1;
            stamp = stamp.wrapping_add(1);
            if stamp == 0 {
                relaxed_stamp.fill(0);
                pass_checked.fill(0);
                walk_stamp.fill(0);
                stamp = 1;
            }
            let rel_mark = stamp;
            relaxed_verts.clear();
            for (eidx, &(u, v, _, ws)) in edges.iter().enumerate() {
                if masked[eidx] {
                    continue;
                }
                let cand = dist[u].saturating_add(ws);
                if cand < dist[v] {
                    dist[v] = cand;
                    parent[v] = Some((u, eidx));
                    if relaxed_stamp[v] != rel_mark {
                        relaxed_stamp[v] = rel_mark;
                        relaxed_verts.push(v);
                    }
                }
            }
            if relaxed_verts.is_empty() {
                break;
            }

            // O(N) total parent-walk cycle check across vertices relaxed in this pass.
            stamp = stamp.wrapping_add(1);
            if stamp == 0 {
                relaxed_stamp.fill(0);
                pass_checked.fill(0);
                walk_stamp.fill(0);
                stamp = 1;
            }
            let pass_mark = stamp;
            for &start_v in &relaxed_verts {
                if pass_checked[start_v] == pass_mark {
                    continue;
                }
                stamp = stamp.wrapping_add(1);
                if stamp == 0 {
                    relaxed_stamp.fill(0);
                    pass_checked.fill(0);
                    walk_stamp.fill(0);
                    stamp = 1;
                }
                let cur_walk = stamp;
                let mut cur = start_v;
                let mut entry = None;
                for _ in 0..=n {
                    if walk_stamp[cur] == cur_walk {
                        entry = Some(cur);
                        break;
                    }
                    if pass_checked[cur] == pass_mark {
                        break;
                    }
                    walk_stamp[cur] = cur_walk;
                    pass_checked[cur] = pass_mark;
                    match parent[cur] {
                        Some((p, _)) => cur = p,
                        None => break,
                    }
                }
                if let Some(cyc_start) = entry {
                    let mut cyc_verts = Vec::new();
                    let mut cyc_edges = Vec::new();
                    let mut raw_sum_ns: i128 = 0;
                    let mut c = cyc_start;
                    loop {
                        cyc_verts.push(c);
                        let Some((p, eidx)) = parent[c] else {
                            cyc_verts.clear();
                            break;
                        };
                        cyc_edges.push(eidx);
                        raw_sum_ns = raw_sum_ns.saturating_add(edges[eidx].2);
                        c = p;
                        if c == cyc_start || cyc_verts.len() > n {
                            break;
                        }
                    }
                    if !cyc_verts.is_empty() && c == cyc_start && raw_sum_ns < -1_000_000 {
                        cyc_verts.reverse();
                        let mut node_cyc: Vec<NodeId> =
                            cyc_verts.iter().map(|&idx| nodes[idx]).collect();
                        if let Some((min_pos, _)) =
                            node_cyc.iter().enumerate().min_by_key(|&(_, nid)| nid)
                        {
                            node_cyc.rotate_left(min_pos);
                        }
                        round_cycle = Some((node_cyc, cyc_edges));
                        break;
                    }
                }
            }
            if round_cycle.is_some() {
                break;
            }
        }

        match round_cycle {
            Some((node_cyc, cyc_edges)) => {
                found_any = true;
                out_cycles.push(node_cyc);
                for eidx in cyc_edges {
                    masked[eidx] = true;
                }
            }
            None => break,
        }
    }

    let truncated = out_cycles.len() >= MAX_REPORTED_NEG_CYCLES;
    (found_any, total_passes, truncated)
}

/// Exact virtual-source Bellman-Ford kept in tests to cross-check reduced-weight prechecks.
#[cfg(test)]
fn find_negative_cycle_bf(n: usize, edges: &[(usize, usize, i128)]) -> (bool, bool) {
    if n < 2 || edges.is_empty() {
        return (false, false);
    }
    let mut dist = vec![0i128; n];
    let mut parent: Vec<Option<(usize, i128)>> = vec![None; n];
    let mut last_relaxed = None;
    for iter in 0..n {
        let mut changed = false;
        for &(u, v, w) in edges {
            let cand = dist[u].saturating_add(w);
            if cand < dist[v] {
                dist[v] = cand;
                parent[v] = Some((u, w));
                changed = true;
                if iter + 1 == n {
                    last_relaxed = Some(v);
                }
            }
        }
        if !changed {
            return (false, false);
        }
    }
    let Some(mut cur) = last_relaxed else {
        return (false, false);
    };
    for _ in 0..n {
        if let Some((u, _)) = parent[cur] {
            cur = u;
        } else {
            return (true, false);
        }
    }
    let start = cur;
    let mut sum_ns: i128 = 0;
    for _ in 0..=n {
        let Some((u, w)) = parent[cur] else {
            return (true, false);
        };
        sum_ns = sum_ns.saturating_add(w);
        cur = u;
        if cur == start {
            break;
        }
    }
    (true, sum_ns < -1_000_000)
}

fn evaluate_cycles_display(
    nodes: &[NodeId],
    observations: &BTreeMap<EdgeKey, DirectedObservation>,
    indep_rtts_ns: &BTreeMap<EdgeKey, i64>,
) -> Vec<CycleReport> {
    let mut adj: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for k in observations.keys() {
        adj.entry(k.src).or_default().push(k.dst);
    }
    let mut found: Vec<Vec<NodeId>> = Vec::new();
    for &start in nodes {
        if found.len() >= 16 {
            break;
        }
        let mut path = vec![start];
        let mut visited = BTreeSet::new();
        visited.insert(start);
        dfs_cycles_short(start, start, &adj, &mut path, &mut visited, &mut found, 16);
    }

    let mut reports = Vec::new();
    for cyc in found {
        let mut fwd_ns: i128 = 0;
        let mut rev_ns: i128 = 0;
        let mut indep_sum_ns: i128 = 0;
        let mut all_indep = true;
        let n = cyc.len();
        for i in 0..n {
            let u = cyc[i];
            let v = cyc[(i + 1) % n];
            fwd_ns += observations[&EdgeKey::new(u, v)].raw_offset_ns as i128;
            rev_ns += observations[&EdgeKey::new(v, u)].raw_offset_ns as i128;
            if let Some(&r) = indep_rtts_ns
                .get(&EdgeKey::new(u, v))
                .or_else(|| indep_rtts_ns.get(&EdgeKey::new(v, u)))
            {
                indep_sum_ns += r as i128;
            } else {
                all_indep = false;
            }
        }
        let fwd_ms = fwd_ns as f64 / 1_000_000.0;
        let rev_ms = Some(rev_ns as f64 / 1_000_000.0);
        let (indep_rtt_sum_ms, closure_error_ms) = if all_indep {
            let err = ((fwd_ns + rev_ns) - indep_sum_ns).abs() as f64 / 1_000_000.0;
            (Some(indep_sum_ns as f64 / 1_000_000.0), Some(err))
        } else {
            (None, None)
        };
        let label = cyc
            .iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join("-");
        reports.push(CycleReport {
            label,
            nodes: cyc,
            forward_sum_ms: fwd_ms,
            reverse_sum_ms: rev_ms,
            indep_rtt_sum_ms,
            closure_error_ms,
        });
    }
    reports
}

fn dfs_cycles_short(
    start: NodeId,
    cur: NodeId,
    adj: &BTreeMap<NodeId, Vec<NodeId>>,
    path: &mut Vec<NodeId>,
    visited: &mut BTreeSet<NodeId>,
    out: &mut Vec<Vec<NodeId>>,
    max_cycles: usize,
) {
    if out.len() >= max_cycles || path.len() > 4 {
        return;
    }
    let Some(nbrs) = adj.get(&cur) else {
        return;
    };
    for &nxt in nbrs {
        if nxt == start && path.len() >= 3 {
            out.push(path.clone());
            continue;
        }
        if nxt > start && !visited.contains(&nxt) {
            visited.insert(nxt);
            path.push(nxt);
            dfs_cycles_short(start, nxt, adj, path, visited, out, max_cycles);
            path.pop();
            visited.remove(&nxt);
        }
    }
}

/// Detects a sudden local clock offset step on `target` by combining local incoming
/// edge deltas (+delta) with peer-advertised outgoing edge deltas (-delta).
pub fn detect_clock_step_on_node(target: NodeId, tick_deltas_ns: &BTreeMap<EdgeKey, i64>) -> bool {
    let ins: Vec<i64> = tick_deltas_ns
        .iter()
        .filter(|(k, _)| k.dst == target)
        .map(|(_, &d)| d)
        .collect();
    let outs: Vec<i64> = tick_deltas_ns
        .iter()
        .filter(|(k, _)| k.src == target)
        .map(|(_, &d)| d)
        .collect();
    if ins.len() < 2 || outs.len() < 2 {
        return false;
    }
    let med_in = median(&ins);
    let med_out = median(&outs);
    let threshold = 5_000_000i64;
    let spread = 2_000_000i64;
    med_in.abs() >= threshold
        && med_out.abs() >= threshold
        && (med_in + med_out).abs() <= spread
        && ins.iter().all(|&x| (x - med_in).abs() <= spread)
        && outs.iter().all(|&x| (x - med_out).abs() <= spread)
}

fn median(vals: &[i64]) -> i64 {
    let mut v = vals.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(raw_ms: f64, base_ms: f64) -> DirectedObservation {
        DirectedObservation {
            raw_offset_ns: (raw_ms * 1_000_000.0).round() as i64,
            baseline_offset_ns: (base_ms * 1_000_000.0).round() as i64,
            p95_offset_ns: (raw_ms * 1_000_000.0).round() as i64,
            jitter_ms: 0.2,
            loss_short: 0.0,
            loss_long: 0.0,
            capacity_mbps: 1000.0,
            residual_mbps: 900.0,
            effective_mtu: 8976,
            mtu_verified: true,
            link_down: false,
        }
    }

    #[test]
    fn excludes_unidirectional_edges_and_uses_independent_rtt() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
        let mut obs = BTreeMap::new();
        for (u, v, d) in [
            (n1, n2, 30.0),
            (n2, n1, 30.0),
            (n2, n3, 50.0),
            (n3, n2, 50.0),
            (n1, n3, 85.0),
            (n3, n1, 85.0),
        ] {
            obs.insert(EdgeKey::new(u, v), mk(d, d));
        }
        obs.insert(EdgeKey::new(n3, n4), mk(10.0, 10.0));
        let mut indep = BTreeMap::new();
        indep.insert(EdgeKey::new(n1, n2), 60_500_000);
        indep.insert(EdgeKey::new(n2, n3), 100_000_000);
        indep.insert(EdgeKey::new(n1, n3), 170_000_000);

        let sol = solve_gauge(&obs, &indep).unwrap();
        assert!(!sol.edges.contains_key(&EdgeKey::new(n3, n4)));
        assert!((sol.cycles[0].closure_error_ms.unwrap() - 0.5).abs() < 0.001);
        assert_eq!(sol.anchor_node, n1);
    }

    #[test]
    fn detects_clock_step_using_both_in_and_out() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let mut deltas = BTreeMap::new();
        deltas.insert(EdgeKey::new(n1, n2), 500_000_000);
        deltas.insert(EdgeKey::new(n3, n2), 499_500_000);
        deltas.insert(EdgeKey::new(n2, n1), -500_200_000);
        deltas.insert(EdgeKey::new(n2, n3), -499_800_000);
        assert!(detect_clock_step_on_node(n2, &deltas));
    }

    #[test]
    fn warm_start_converges_fast_and_bf_catches_high_node_negative_cycle() {
        let mut obs = BTreeMap::new();
        for i in 1u16..=100u16 {
            let u = NodeId::new(i).unwrap();
            let v = NodeId::new((i % 100) + 1).unwrap();
            obs.insert(EdgeKey::new(u, v), mk(10.0, 10.0));
            obs.insert(EdgeKey::new(v, u), mk(10.0, 10.0));
        }
        // Inject a negative cycle strictly at high node IDs 95->96->97->95 (would be missed by 64-cycle DFS!).
        let (n95, n96, n97) = (
            NodeId::new(95).unwrap(),
            NodeId::new(96).unwrap(),
            NodeId::new(97).unwrap(),
        );
        obs.insert(EdgeKey::new(n95, n96), mk(-5.0, 10.0));
        obs.insert(EdgeKey::new(n96, n95), mk(15.0, 10.0));
        obs.insert(EdgeKey::new(n96, n97), mk(-5.0, 10.0));
        obs.insert(EdgeKey::new(n97, n96), mk(15.0, 10.0));
        obs.insert(EdgeKey::new(n97, n95), mk(-5.0, 10.0));
        obs.insert(EdgeKey::new(n95, n97), mk(15.0, 10.0));

        let mut warm = GaugeWarmState::default();
        let t1 = std::time::Instant::now();
        let sol1 = solve_gauge_warm(&obs, &BTreeMap::new(), &mut warm).unwrap();
        let cold_elapsed = t1.elapsed();
        let cold_iters = warm.last_iterations;
        assert!(sol1.negative_cycle_raw_detected);
        assert!(sol1.negative_cycle_detected);

        let t2 = std::time::Instant::now();
        let sol2 = solve_gauge_warm(&obs, &BTreeMap::new(), &mut warm).unwrap();
        let warm_elapsed = t2.elapsed();
        eprintln!(
            "BENCH gauge_100_node_neg_cycle: cold={cold_elapsed:?} (iters={cold_iters}) warm={warm_elapsed:?} (iters={})",
            warm.last_iterations
        );
        assert!(
            warm.last_iterations <= 3,
            "expected warm-start <=3 iters, got {}",
            warm.last_iterations
        );
        assert!(sol2.negative_cycle_raw_detected);
    }

    #[test]
    fn two_node_step_holds_drift_and_expires_attribution_after_1h() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut warm = GaugeWarmState::default();
        // Relative drift of node 2 vs node 1: -20 ppm (-20_000 ns/s).
        let drift_ns_per_s = -20_000.0;
        let mk_pair = |t_s: i64, extra_ba_ms: f64| {
            let pot_ns = (t_s as f64 * drift_ns_per_s).round() as i64;
            let mut obs = BTreeMap::new();
            let ab_ns = 20_000_000 + pot_ns;
            let ba_ns = ((20.0 + extra_ba_ms) * 1_000_000.0).round() as i64 - pot_ns;
            obs.insert(
                EdgeKey::new(n1, n2),
                DirectedObservation {
                    raw_offset_ns: ab_ns,
                    baseline_offset_ns: ab_ns,
                    p95_offset_ns: ab_ns,
                    jitter_ms: 0.2,
                    loss_short: 0.0,
                    loss_long: 0.0,
                    capacity_mbps: 1000.0,
                    residual_mbps: 900.0,
                    effective_mtu: 1420,
                    mtu_verified: true,
                    link_down: false,
                },
            );
            obs.insert(
                EdgeKey::new(n2, n1),
                DirectedObservation {
                    raw_offset_ns: ba_ns,
                    baseline_offset_ns: ba_ns,
                    p95_offset_ns: ba_ns,
                    jitter_ms: 0.2,
                    loss_short: 0.0,
                    loss_long: 0.0,
                    capacity_mbps: 1000.0,
                    residual_mbps: 900.0,
                    effective_mtu: 1420,
                    mtu_verified: true,
                    link_down: false,
                },
            );
            obs
        };
        // 30 minutes quiet history (step by 30 s) so drift model fits -20 ppm.
        for t in (0..=1800i64).step_by(30) {
            let sol = solve_gauge_warm_at(
                &mk_pair(t, 0.0),
                &BTreeMap::new(),
                &mut warm,
                t * 1_000_000_000,
            )
            .unwrap();
            assert!(sol.edges[&EdgeKey::new(n1, n2)].attribution_valid);
        }
        // Step B->A by +80 ms and hold for 2 hours.
        let mut expired = false;
        for t in (1830..=9000i64).step_by(30) {
            let sol = solve_gauge_warm_at(
                &mk_pair(t, 80.0),
                &BTreeMap::new(),
                &mut warm,
                t * 1_000_000_000,
            )
            .unwrap();
            let e_ab = &sol.edges[&EdgeKey::new(n1, n2)];
            let e_ba = &sol.edges[&EdgeKey::new(n2, n1)];
            assert!(
                (e_ab.delay_ms - 20.0).abs() < 0.5,
                "A->B drifted to {} at t={t}",
                e_ab.delay_ms
            );
            assert!(
                (e_ba.delay_ms - 100.0).abs() < 0.5,
                "B->A drifted to {} at t={t}",
                e_ba.delay_ms
            );
            if t > 1800 + 3630 {
                assert!(
                    !e_ab.attribution_valid,
                    "expected expired attribution at t={t}"
                );
                assert!(
                    !e_ba.attribution_valid,
                    "expected expired attribution at t={t}"
                );
                expired = true;
            }
        }
        assert!(expired);
    }

    #[test]
    fn unpinned_anchor_converges_fast_on_noisy_100_node_mesh() {
        let n = 100u16;
        let build_obs = |phase: u64| {
            let mut obs = BTreeMap::new();
            for u in 1..=n {
                // Connect ring + 3 deterministic chords per node so the graph is well-connected.
                for step in [1u16, 7, 19, 37] {
                    let v = ((u - 1 + step) % n) + 1;
                    let jitter_ab =
                        0.2 + (((u as u64 * 31 + v as u64 * 17 + phase * 13) % 25) as f64) * 0.05;
                    let jitter_ba =
                        0.2 + (((v as u64 * 29 + u as u64 * 11 + phase * 7) % 25) as f64) * 0.05;
                    let noise_ab_ns =
                        (((u as u64 * 19 + v as u64 * 43 + phase * 37) % 200) as i64) * 2_000;
                    let noise_ba_ns =
                        (((v as u64 * 23 + u as u64 * 41 + phase * 19) % 200) as i64) * 2_000;
                    let pot_u = (u as i64 - 1) * 5_000_000;
                    let pot_v = (v as i64 - 1) * 5_000_000;
                    let ab_ns = 15_000_000 + (pot_v - pot_u) + noise_ab_ns;
                    let ba_ns = 15_000_000 + (pot_u - pot_v) + noise_ba_ns;
                    obs.entry(EdgeKey::new(
                        NodeId::new(u).unwrap(),
                        NodeId::new(v).unwrap(),
                    ))
                    .or_insert(DirectedObservation {
                        raw_offset_ns: ab_ns,
                        baseline_offset_ns: ab_ns,
                        p95_offset_ns: ab_ns,
                        jitter_ms: jitter_ab,
                        loss_short: 0.0,
                        loss_long: 0.0,
                        capacity_mbps: 1000.0,
                        residual_mbps: 900.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: false,
                    });
                    obs.entry(EdgeKey::new(
                        NodeId::new(v).unwrap(),
                        NodeId::new(u).unwrap(),
                    ))
                    .or_insert(DirectedObservation {
                        raw_offset_ns: ba_ns,
                        baseline_offset_ns: ba_ns,
                        p95_offset_ns: ba_ns,
                        jitter_ms: jitter_ba,
                        loss_short: 0.0,
                        loss_long: 0.0,
                        capacity_mbps: 1000.0,
                        residual_mbps: 900.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: false,
                    });
                }
            }
            obs
        };
        let mut warm = GaugeWarmState::default();
        let sol1 = solve_gauge_warm_at(&build_obs(1), &BTreeMap::new(), &mut warm, 0).unwrap();
        let sol2 =
            solve_gauge_warm_at(&build_obs(2), &BTreeMap::new(), &mut warm, 1_000_000_000).unwrap();
        // Degree-8 sparse 100-node mesh converges in ~68 iters (vs hitting the 400 cap with pinned anchor;
        // complete K_100 meshes converge in ~12 iters).
        assert!(
            warm.last_iterations <= 100,
            "expected <=100 iters on noisy sparse 100-node mesh, got {}",
            warm.last_iterations
        );
        assert_eq!(sol1.node_potentials_ms[&sol1.anchor_node], 0.0);
        assert_eq!(sol2.node_potentials_ms[&sol2.anchor_node], 0.0);
        for u in 1..=n {
            let nid = NodeId::new(u).unwrap();
            let expected_ms = (u as f64 - 1.0) * 5.0;
            let got_ms = sol2.node_potentials_ms[&nid];
            assert!(
                (got_ms - expected_ms).abs() <= 0.5,
                "node {u} potential {got_ms:.4} ms drifted >0.5 ms from expected {expected_ms:.4} ms"
            );
        }
    }

    #[test]
    fn topology_churn_preserves_clock_models_and_expired_attribution() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let mut warm = GaugeWarmState::default();
        let obs_2n = |ba_extra_ms: f64| {
            let mut m = BTreeMap::new();
            m.insert(EdgeKey::new(n1, n2), mk(20.0, 20.0));
            m.insert(EdgeKey::new(n2, n1), mk(20.0 + ba_extra_ms, 20.0));
            m
        };
        let _ = solve_gauge_warm_at(&obs_2n(0.0), &BTreeMap::new(), &mut warm, 0).unwrap();
        // Sustain +80 ms on B->A past 1h validity horizon.
        for t in (60..=3720i64).step_by(60) {
            let _ = solve_gauge_warm_at(
                &obs_2n(80.0),
                &BTreeMap::new(),
                &mut warm,
                t * 1_000_000_000,
            )
            .unwrap();
        }
        let before = solve_gauge_warm_at(
            &obs_2n(80.0),
            &BTreeMap::new(),
            &mut warm,
            3780 * 1_000_000_000,
        )
        .unwrap();
        assert!(!before.edges[&EdgeKey::new(n1, n2)].attribution_valid);

        // Add unrelated leaf node 3 attached only to node 1; expired (1, 2) must stay expired!
        let mut obs_3n = obs_2n(80.0);
        obs_3n.insert(EdgeKey::new(n1, n3), mk(15.0, 15.0));
        obs_3n.insert(EdgeKey::new(n3, n1), mk(15.0, 15.0));
        let after = solve_gauge_warm_at(&obs_3n, &BTreeMap::new(), &mut warm, 3840 * 1_000_000_000)
            .unwrap();
        assert!(!after.edges[&EdgeKey::new(n1, n2)].attribution_valid);
        assert!(after.edges[&EdgeKey::new(n1, n3)].attribution_valid);
    }

    #[test]
    fn fifty_two_day_uptime_offset_delta_form_converges_without_ulp_stall() {
        // > 2^52 ns (~52 days) monotonic uptime delta between node 1 and node 2..4.
        let big_ns: i64 = 10_000_000_000_000_000; // ~115 days
        let mk_obs = |shift_ms: f64| {
            let mut m = BTreeMap::new();
            let pots = [0i64, big_ns, big_ns + 20_000_000, big_ns - 35_000_000];
            for i in 0..4usize {
                for j in (i + 1)..4usize {
                    let u = NodeId::new((i + 1) as u16).unwrap();
                    let v = NodeId::new((j + 1) as u16).unwrap();
                    let extra = if i == 1 && j == 2 {
                        (shift_ms * 1e6).round() as i64
                    } else {
                        0
                    };
                    let ab = 15_000_000 + (pots[j] - pots[i]) + extra;
                    let ba = 15_000_000 + (pots[i] - pots[j]);
                    let mk_e = |x: i64| DirectedObservation {
                        raw_offset_ns: x,
                        baseline_offset_ns: x,
                        p95_offset_ns: x,
                        jitter_ms: 0.3,
                        loss_short: 0.0,
                        loss_long: 0.0,
                        capacity_mbps: 1000.0,
                        residual_mbps: 900.0,
                        effective_mtu: 1420,
                        mtu_verified: true,
                        link_down: false,
                    };
                    m.insert(EdgeKey::new(u, v), mk_e(ab));
                    m.insert(EdgeKey::new(v, u), mk_e(ba));
                }
            }
            m
        };
        let mut warm = GaugeWarmState::default();
        let _ = solve_gauge_warm_at(&mk_obs(0.0), &BTreeMap::new(), &mut warm, 0).unwrap();
        let sol =
            solve_gauge_warm_at(&mk_obs(0.5), &BTreeMap::new(), &mut warm, 1_000_000_000).unwrap();
        assert!(
            warm.last_iterations <= 15,
            "delta-form PCG took {} iters at 115-day offset",
            warm.last_iterations
        );
        let e23 = &sol.edges[&EdgeKey::new(NodeId::new(2).unwrap(), NodeId::new(3).unwrap())];
        assert!((e23.delay_ms - 15.5).abs() <= 0.5, "got {}", e23.delay_ms);
    }

    #[test]
    fn bf_precheck_matches_exact_bf_on_10000_random_graphs() {
        let mut rng = 0x1234_5678_9abc_def0u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for _ in 0..10_000 {
            let n = 3 + (next_u64() % 6) as usize;
            let pots: Vec<i128> = (0..n)
                .map(|_| ((next_u64() % 200_000) as i128 - 100_000) * 1000)
                .collect();
            let mut edges = Vec::new();
            let mut min_rw = i128::MAX;
            for u in 0..n {
                for v in 0..n {
                    if u != v && (next_u64() % 3) != 0 {
                        let w = ((next_u64() % 40) as i128 - 5) * 1_000_000;
                        let rw = w - (pots[v] - pots[u]);
                        if rw < min_rw {
                            min_rw = rw;
                        }
                        edges.push((u, v, w));
                    }
                }
            }
            if min_rw >= 0 {
                let (raw_neg, neg_1ms) = find_negative_cycle_bf(n, &edges);
                assert!(
                    !raw_neg && !neg_1ms,
                    "precheck false negative on graph with min_rw={min_rw}"
                );
            }
        }
    }

    #[test]
    fn pcg_converges_on_200_node_sparse_ring_and_multi_quiet_component() {
        let n = 200u16;
        let mut obs = BTreeMap::new();
        for u in 1..=n {
            let v = (u % n) + 1;
            let pu = (u as i64 - 1) * 2_000_000;
            let pv = (v as i64 - 1) * 2_000_000;
            let ab = 10_000_000 + (pv - pu);
            let ba = 10_000_000 + (pu - pv);
            let mk_e = |x: i64| DirectedObservation {
                raw_offset_ns: x,
                baseline_offset_ns: x,
                p95_offset_ns: x,
                jitter_ms: 0.4,
                loss_short: 0.0,
                loss_long: 0.0,
                capacity_mbps: 1000.0,
                residual_mbps: 900.0,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: false,
            };
            obs.insert(
                EdgeKey::new(NodeId::new(u).unwrap(), NodeId::new(v).unwrap()),
                mk_e(ab),
            );
            obs.insert(
                EdgeKey::new(NodeId::new(v).unwrap(), NodeId::new(u).unwrap()),
                mk_e(ba),
            );
        }
        let mut warm = GaugeWarmState::default();
        let sol = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm, 0).unwrap();
        assert!(
            warm.last_iterations <= 128,
            "PCG exceeded 128 iters: {}",
            warm.last_iterations
        );
        for u in 1..=n {
            let nid = NodeId::new(u).unwrap();
            let exp = (u as f64 - 1.0) * 2.0;
            let got = sol.node_potentials_ms[&nid];
            assert!((got - exp).abs() <= 0.5, "node {u} got {got} exp {exp}");
        }

        // Multi-quiet-component check: anchor 1 has all links congested, while quiet component {2,3,4}
        // stays internally consistent and still expires attribution_valid after 3600 s.
        let mut w4 = GaugeWarmState::default();
        let mk_4 = |cong_anchor: bool| {
            let mut m = BTreeMap::new();
            let add_pair = |m: &mut BTreeMap<EdgeKey, DirectedObservation>,
                            a: u16,
                            b: u16,
                            d_ab: f64,
                            d_ba: f64| {
                m.insert(
                    EdgeKey::new(NodeId::new(a).unwrap(), NodeId::new(b).unwrap()),
                    mk(d_ab, 10.0),
                );
                m.insert(
                    EdgeKey::new(NodeId::new(b).unwrap(), NodeId::new(a).unwrap()),
                    mk(d_ba, 10.0),
                );
            };
            let ae = if cong_anchor { 50.0 } else { 0.0 };
            add_pair(&mut m, 1, 2, 10.0 + ae, 10.0 + ae);
            add_pair(&mut m, 2, 3, 10.0, 10.0);
            add_pair(&mut m, 3, 4, 10.0, 10.0);
            add_pair(&mut m, 2, 4, 10.0, 10.0);
            m
        };
        let _ = solve_gauge_warm_at(&mk_4(false), &BTreeMap::new(), &mut w4, 0).unwrap();
        let mut sol_end = None;
        for t in (60..=3720i64).step_by(60) {
            sol_end =
                solve_gauge_warm_at(&mk_4(true), &BTreeMap::new(), &mut w4, t * 1_000_000_000);
        }
        let s = sol_end.unwrap();
        let e23 = &s.edges[&EdgeKey::new(NodeId::new(2).unwrap(), NodeId::new(3).unwrap())];
        assert!(
            (e23.delay_ms - 10.0).abs() <= 0.5,
            "non-anchor quiet component drifted: {}",
            e23.delay_ms
        );
        assert!(
            !e23.attribution_valid,
            "disconnected quiet component must expire attribution after 1h"
        );
    }

    #[test]
    fn anchor_exit_does_not_corrupt_drift_or_asymmetric_delay() {
        // Reproduces 3-node zero-drift graph where original anchor (node 1) exits,
        // followed by a 90/10 ms asymmetric delay shift on 2 <-> 3 for 5 minutes.
        let (n1, n2, n3) = (
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(3).unwrap(),
        );
        // Non-zero static clock offsets (zero drift): c1=0, c2=+1000ms, c3=+2000ms.
        let off_ns = |id: u16| -> i64 {
            match id {
                1 => 0,
                2 => 1_000_000_000,
                3 => 2_000_000_000,
                _ => 0,
            }
        };
        let mk_obs = |u: u16, v: u16, owd_ms: f64, base_ms: f64| -> DirectedObservation {
            let clk_diff = off_ns(v) - off_ns(u);
            let raw = (owd_ms * 1_000_000.0) as i64 + clk_diff;
            let base = (base_ms * 1_000_000.0) as i64 + clk_diff;
            DirectedObservation {
                raw_offset_ns: raw,
                baseline_offset_ns: base,
                p95_offset_ns: raw,
                jitter_ms: 0.2,
                loss_short: 0.0,
                loss_long: 0.0,
                capacity_mbps: 1000.0,
                residual_mbps: 900.0,
                effective_mtu: 1420,
                mtu_verified: true,
                link_down: false,
            }
        };

        let mut warm = GaugeWarmState::default();
        // 5 minutes quiet with all 3 nodes at symmetric 20/20 ms (populates quiet_history under anchor 1).
        for sec in (0..=300i64).step_by(10) {
            let mut obs = BTreeMap::new();
            for (u, v) in [(1, 2), (2, 1), (2, 3), (3, 2), (1, 3), (3, 1)] {
                obs.insert(
                    EdgeKey::new(NodeId::new(u).unwrap(), NodeId::new(v).unwrap()),
                    mk_obs(u, v, 20.0, 20.0),
                );
            }
            let _ = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm, sec * 1_000_000_000)
                .unwrap();
        }

        // Original anchor (node 1) exits; 1 quiet minute on {2, 3}, then 5 minutes at true 90/10 ms.
        for sec in (310..=370i64).step_by(10) {
            let mut obs = BTreeMap::new();
            obs.insert(EdgeKey::new(n2, n3), mk_obs(2, 3, 20.0, 20.0));
            obs.insert(EdgeKey::new(n3, n2), mk_obs(3, 2, 20.0, 20.0));
            let _ = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm, sec * 1_000_000_000)
                .unwrap();
        }
        let mut last_sol = None;
        for sec in (380..=680i64).step_by(10) {
            let mut obs = BTreeMap::new();
            obs.insert(EdgeKey::new(n2, n3), mk_obs(2, 3, 90.0, 20.0));
            obs.insert(EdgeKey::new(n3, n2), mk_obs(3, 2, 10.0, 20.0));
            last_sol = solve_gauge_warm_at(&obs, &BTreeMap::new(), &mut warm, sec * 1_000_000_000);
        }
        let sol = last_sol.unwrap();
        assert_eq!(sol.anchor_node, n2);
        let d23 = sol.edges[&EdgeKey::new(n2, n3)].delay_ms;
        let d32 = sol.edges[&EdgeKey::new(n3, n2)].delay_ms;
        assert!(
            (d23 - 90.0).abs() <= 0.5,
            "expected ~90 ms on 2->3 after anchor exit, got {d23}"
        );
        assert!(
            (d32 - 10.0).abs() <= 0.5,
            "expected ~10 ms on 3->2 after anchor exit, got {d32}"
        );
        assert!(sol.edges[&EdgeKey::new(n2, n3)].attribution_valid);

        // Lower-ID node 1 re-joining must also keep potentials normalized with anchor=0.
        let mut rejoin_obs = BTreeMap::new();
        for (u, v) in [(1, 2), (2, 1), (2, 3), (3, 2)] {
            rejoin_obs.insert(
                EdgeKey::new(NodeId::new(u).unwrap(), NodeId::new(v).unwrap()),
                mk_obs(u, v, 20.0, 20.0),
            );
        }
        let s_rejoin = solve_gauge_warm_at(
            &rejoin_obs,
            &BTreeMap::new(),
            &mut warm,
            690 * 1_000_000_000,
        )
        .unwrap();
        assert_eq!(s_rejoin.anchor_node, n1);
        assert_eq!(s_rejoin.node_potentials_ms[&n1], 0.0);
        let r23 = s_rejoin.edges[&EdgeKey::new(n2, n3)].delay_ms;
        assert!(
            (r23 - 20.0).abs() <= 0.5,
            "expected ~20 ms after anchor rejoin, got {r23}"
        );
    }

    #[test]
    fn bf_detects_real_cycle_beside_noise_pair() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let mut obs = BTreeMap::new();
        // 6-node mesh with clean symmetric 10 ms edges.
        for u in 1u16..=6 {
            for v in (u + 1)..=6 {
                obs.insert(EdgeKey::new(n(u), n(v)), mk(10.0, 10.0));
                obs.insert(EdgeKey::new(n(v), n(u)), mk(10.0, 10.0));
            }
        }
        // Inject a sub-ms noise pair on (1 <-> 2): sum = -0.3 ms (must NOT mask real cycles).
        obs.insert(EdgeKey::new(n(1), n(2)), mk(-0.15, 0.2));
        obs.insert(EdgeKey::new(n(2), n(1)), mk(-0.15, 0.2));
        // Inject a real -5.0 ms directed 3-cycle on 4 -> 5 -> 6 -> 4 (reverse edges +20 ms).
        obs.insert(EdgeKey::new(n(4), n(5)), mk(-2.0, 10.0));
        obs.insert(EdgeKey::new(n(5), n(4)), mk(20.0, 10.0));
        obs.insert(EdgeKey::new(n(5), n(6)), mk(-2.0, 10.0));
        obs.insert(EdgeKey::new(n(6), n(5)), mk(20.0, 10.0));
        obs.insert(EdgeKey::new(n(6), n(4)), mk(-1.0, 10.0));
        obs.insert(EdgeKey::new(n(4), n(6)), mk(20.0, 10.0));

        let mut warm = GaugeWarmState::default();
        let sol = solve_gauge_warm(&obs, &BTreeMap::new(), &mut warm).unwrap();
        assert!(sol.negative_cycle_raw_detected);
        assert!(sol.negative_cycle_detected);
        assert!(
            sol.negative_cycles.contains(&vec![n(4), n(5), n(6)]),
            "expected [4, 5, 6] in negative_cycles, got {:?}",
            sol.negative_cycles
        );
    }

    #[test]
    fn shifted_bf_subms_noise_pairs_do_not_freeze_and_converge_fast() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let mut obs = BTreeMap::new();
        // 6-node 3-AZ intra-region cluster: intra-AZ pairs (1,2), (3,4), (5,6) have pair sums
        // spread across [-0.8, +0.1] ms with asymmetric VM CPU steal so w_shifted < 0 actually
        // exercises shifted BF, while inter-AZ links are 1.0 ms symmetric.
        for u in 1u16..=6 {
            for v in (u + 1)..=6 {
                obs.insert(EdgeKey::new(n(u), n(v)), mk(1.0, 1.0));
                obs.insert(EdgeKey::new(n(v), n(u)), mk(1.0, 1.0));
            }
        }
        // Pair (1,2): sum = -0.80 ms (-0.75 + -0.05 -> w_shifted(1->2) = -0.25 ms < 0).
        obs.insert(EdgeKey::new(n(1), n(2)), mk(-0.75, 0.2));
        obs.insert(EdgeKey::new(n(2), n(1)), mk(-0.05, 0.2));
        // Pair (3,4): sum = -0.45 ms (-0.60 + +0.15 -> w_shifted(3->4) = -0.10 ms < 0).
        obs.insert(EdgeKey::new(n(3), n(4)), mk(-0.60, 0.2));
        obs.insert(EdgeKey::new(n(4), n(3)), mk(0.15, 0.2));
        // Pair (5,6): sum = +0.10 ms (+0.05 + +0.05).
        obs.insert(EdgeKey::new(n(5), n(6)), mk(0.05, 0.2));
        obs.insert(EdgeKey::new(n(6), n(5)), mk(0.05, 0.2));

        let mut warm = GaugeWarmState::default();
        let sol = solve_gauge_warm(&obs, &BTreeMap::new(), &mut warm).unwrap();
        assert!(
            !sol.negative_cycle_detected,
            "sub-ms noise pairs must not freeze"
        );
        assert!(
            sol.negative_cycle_raw_detected,
            "raw 2-cycle < 0 sets raw flag"
        );
        assert!(sol.negative_cycles.is_empty());
        assert!(
            warm.last_bf_passes >= 1 && warm.last_bf_passes <= 3,
            "expected shifted BF in 1..=3 passes on sub-ms noise pairs, got {}",
            warm.last_bf_passes
        );
    }

    #[test]
    fn cached_negative_display_cycle_is_cleared_on_the_next_healthy_tick() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let mut negative = BTreeMap::new();
        for (u, v, raw) in [(1, 2, -2.0), (2, 3, -2.0), (3, 1, -2.0)] {
            negative.insert(EdgeKey::new(n(u), n(v)), mk(raw, 10.0));
            negative.insert(EdgeKey::new(n(v), n(u)), mk(20.0, 10.0));
        }
        let healthy: BTreeMap<_, _> = [(1, 2), (2, 1), (1, 3), (3, 1), (2, 3), (3, 2)]
            .into_iter()
            .map(|(u, v)| (EdgeKey::new(n(u), n(v)), mk(10.0, 10.0)))
            .collect();
        let mut warm = GaugeWarmState::default();
        let first = solve_gauge_warm(&negative, &BTreeMap::new(), &mut warm).unwrap();
        assert!(first.negative_cycle_detected);
        let second = solve_gauge_warm(&healthy, &BTreeMap::new(), &mut warm).unwrap();
        assert!(
            !second.negative_cycle_detected,
            "stale display cycle must not freeze a healthy tick"
        );
        assert!(second.scoped_negative_cycle_nodes.is_none());
    }

    #[test]
    fn shifted_bf_extracts_up_to_four_disjoint_negative_cycles() {
        let n = |id: u16| NodeId::new(id).unwrap();
        let mut obs = BTreeMap::new();
        // 15 nodes with 5 disjoint -6 ms 3-cycles connected into one graph.
        for g in 0u16..5 {
            let a = g * 3 + 1;
            let b = g * 3 + 2;
            let c = g * 3 + 3;
            for (u, v) in [(a, b), (b, c), (c, a)] {
                obs.insert(EdgeKey::new(n(u), n(v)), mk(-2.0, 10.0));
                obs.insert(EdgeKey::new(n(v), n(u)), mk(20.0, 10.0));
            }
            if g + 1 < 5 {
                let next_a = (g + 1) * 3 + 1;
                obs.insert(EdgeKey::new(n(a), n(next_a)), mk(10.0, 10.0));
                obs.insert(EdgeKey::new(n(next_a), n(a)), mk(10.0, 10.0));
            }
        }
        let mut warm = GaugeWarmState::default();
        let sol = solve_gauge_warm(&obs, &BTreeMap::new(), &mut warm).unwrap();
        assert!(sol.negative_cycle_detected);
        assert_eq!(
            sol.negative_cycles.len(),
            4,
            "must cap reported cycles at 4"
        );
    }

    #[test]
    fn exact_3cycle_check_catches_high_node_neg_1_2ms_cycle() {
        // Opus W3 P2-3: 8-node full mesh where node 1 alone saturates the 16-cycle display DFS,
        // and a real -1.2 ms 3-cycle sits strictly on high-ID nodes {6, 7, 8} (inside (-1.5, -1.0] ms).
        let n = |id: u16| NodeId::new(id).unwrap();
        let mut obs = BTreeMap::new();
        for u in 1u16..=8 {
            for v in (u + 1)..=8 {
                obs.insert(EdgeKey::new(n(u), n(v)), mk(10.0, 10.0));
                obs.insert(EdgeKey::new(n(v), n(u)), mk(10.0, 10.0));
            }
        }
        obs.insert(EdgeKey::new(n(6), n(7)), mk(-0.40, 10.0));
        obs.insert(EdgeKey::new(n(7), n(6)), mk(20.0, 10.0));
        obs.insert(EdgeKey::new(n(7), n(8)), mk(-0.40, 10.0));
        obs.insert(EdgeKey::new(n(8), n(7)), mk(20.0, 10.0));
        obs.insert(EdgeKey::new(n(8), n(6)), mk(-0.40, 10.0));
        obs.insert(EdgeKey::new(n(6), n(8)), mk(20.0, 10.0));

        let mut warm = GaugeWarmState::default();
        let sol = solve_gauge_warm(&obs, &BTreeMap::new(), &mut warm).unwrap();
        assert!(
            sol.negative_cycle_detected,
            "must catch -1.2 ms 3-cycle on high nodes {{6,7,8}}"
        );
        assert!(
            sol.negative_cycles.contains(&vec![n(6), n(7), n(8)]),
            "expected [6, 7, 8] in negative_cycles, got {:?}",
            sol.negative_cycles
        );
    }
}
