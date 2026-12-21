use veer_common::{AbstractPath, NodeId, ObjectiveKind};

#[derive(Debug, Clone)]
pub struct AntiFlapConfig {
    pub abs_hysteresis_ms: f64,
    pub rtt_pct_hysteresis: f64,
    pub confirm_ticks: u32,
    pub min_hold_s: u64,
    pub max_hold_s: u64,
    pub decay_s: u64,
    pub severe_hold_override: bool,
    pub use_residual_bw: bool,
}

impl Default for AntiFlapConfig {
    fn default() -> Self {
        Self {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.10,
            confirm_ticks: 3,
            min_hold_s: 30,
            max_hold_s: 600,
            decay_s: 300,
            severe_hold_override: false,
            use_residual_bw: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Proposal {
    NoChange,
    Install {
        path: AbstractPath,
        reason: String,
        is_failover: bool,
        live_old_cost_ms: Option<f64>,
    },
    Frozen(String),
}

/// Two-phase commit anti-flapping state machine (fixes Mythos Stage 2 C1, C2, M2, M4):
/// - `propose()` never mutates `active`, `last_switch_s`, or `switch_count`.
/// - `commit_install()` is called ONLY after `install_route()` AND `verify_route()` succeed!
/// - `!current_path_still_valid` always takes precedence over `topology_frozen` (no blackhole!).
/// - Objective-aware comparator (`WidestPath` compares bottleneck capacity first).
/// - Step-wise exponential decay (one halving per `decay_s`, fixing the cliff drop bug!).
#[derive(Debug, Clone)]
pub struct AntiFlapState {
    pub active: Option<AbstractPath>,
    prev_active_hops: Option<Vec<NodeId>>,
    candidate_hops: Option<Vec<NodeId>>,
    confirm_count: u32,
    last_confirm_gen: Option<u64>,
    last_switch_s: u64,
    last_severe_override_s: Option<u64>,
    pending_severe_override: bool,
    last_decay_s: u64,
    pub current_hold_s: u64,
    pub switch_count: u64,
    cfg: AntiFlapConfig,
}

impl AntiFlapState {
    pub fn update_config(
        &mut self,
        abs_hysteresis_ms: Option<f64>,
        rtt_pct_hysteresis: Option<f64>,
        confirm_ticks: Option<u32>,
        min_hold_s: Option<u64>,
        max_hold_s: Option<u64>,
    ) -> Result<(), String> {
        let new_abs = abs_hysteresis_ms.unwrap_or(self.cfg.abs_hysteresis_ms);
        let new_pct = rtt_pct_hysteresis.unwrap_or(self.cfg.rtt_pct_hysteresis);
        let new_confirm = confirm_ticks.unwrap_or(self.cfg.confirm_ticks);
        let new_min = min_hold_s.unwrap_or(self.cfg.min_hold_s);
        let new_max = max_hold_s.unwrap_or(self.cfg.max_hold_s);
        if !(new_abs.is_finite() && new_abs > 0.0) {
            return Err(format!("invalid abs_hysteresis_ms: {new_abs}"));
        }
        if !(new_pct.is_finite() && new_pct >= 0.0) {
            return Err(format!("invalid rtt_pct_hysteresis: {new_pct}"));
        }
        if new_confirm < 1 {
            return Err("confirm_ticks must be >= 1".to_string());
        }
        if new_min > new_max {
            return Err(format!("min_hold_s ({new_min}) > max_hold_s ({new_max})"));
        }
        self.cfg.abs_hysteresis_ms = new_abs;
        self.cfg.rtt_pct_hysteresis = new_pct;
        self.cfg.confirm_ticks = new_confirm;
        self.cfg.min_hold_s = new_min;
        self.cfg.max_hold_s = new_max;
        self.current_hold_s = self.current_hold_s.clamp(new_min, new_max);
        Ok(())
    }

    pub fn new(cfg: AntiFlapConfig) -> Self {
        let hold = cfg.min_hold_s;
        Self {
            active: None,
            prev_active_hops: None,
            candidate_hops: None,
            confirm_count: 0,
            last_confirm_gen: None,
            last_switch_s: 0,
            last_severe_override_s: None,
            pending_severe_override: false,
            last_decay_s: 0,
            current_hold_s: hold,
            switch_count: 0,
            cfg,
        }
    }

    pub fn tick_decay(&mut self, now_s: u64) {
        if self.active.is_some()
            && self.current_hold_s > self.cfg.min_hold_s
            && now_s.saturating_sub(self.last_decay_s) >= self.cfg.decay_s
        {
            self.current_hold_s = (self.current_hold_s / 2).max(self.cfg.min_hold_s);
            self.last_decay_s = now_s;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn propose(
        &mut self,
        now_s: u64,
        objective: ObjectiveKind,
        candidate: Option<AbstractPath>,
        current_path_still_valid: bool,
        current_path_updated_cost: Option<f64>,
        current_path_updated_bw: Option<f64>,
        topology_frozen: bool,
    ) -> Proposal {
        self.propose_with_excursion(
            now_s,
            objective,
            candidate,
            current_path_still_valid,
            current_path_updated_cost,
            current_path_updated_bw,
            topology_frozen,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn propose_with_excursion(
        &mut self,
        now_s: u64,
        objective: ObjectiveKind,
        candidate: Option<AbstractPath>,
        current_path_still_valid: bool,
        current_path_updated_cost: Option<f64>,
        current_path_updated_bw: Option<f64>,
        topology_frozen: bool,
        current_path_excursion_ms: Option<f64>,
        confirm_gen: Option<u64>,
    ) -> Proposal {
        self.tick_decay(now_s);
        self.pending_severe_override = false;

        // 1) Initial installation (requires candidate).
        if self.active.is_none() {
            return match candidate {
                Some(cand) => Proposal::Install {
                    path: cand,
                    reason: "initial".to_string(),
                    is_failover: false,
                    live_old_cost_ms: None,
                },
                None => Proposal::Frozen("awaiting_initial_path".to_string()),
            };
        }

        let cur = self.active.as_ref().unwrap();
        let live_old = current_path_updated_cost.or(Some(cur.cost_ms));

        // 2) Current path dead -> failover bypasses hold-down, hysteresis AND negative-cycle freeze (Mythos C1)!
        if !current_path_still_valid {
            return match candidate {
                Some(cand) => Proposal::Install {
                    path: cand,
                    reason: "failover".to_string(),
                    is_failover: true,
                    live_old_cost_ms: live_old,
                },
                None => Proposal::Frozen("current_down_no_alternate".to_string()),
            };
        }

        // 3) Freeze re-optimization (while current path is healthy!) on negative cycle.
        if topology_frozen {
            self.confirm_count = 0;
            self.candidate_hops = None;
            return Proposal::Frozen("negative_cycle_freeze".to_string());
        }

        let Some(cand) = candidate else {
            self.confirm_count = 0;
            self.candidate_hops = None;
            return Proposal::Frozen("no_candidate_path".to_string());
        };

        // Same hop sequence: refresh cached metrics without switching.
        if cand.hops == cur.hops {
            self.active = Some(cand);
            self.candidate_hops = None;
            self.confirm_count = 0;
            return Proposal::NoChange;
        }

        // Hold-down window check (with optional T2-5 severe excursion override, default off).
        let in_hold = now_s.saturating_sub(self.last_switch_s) < self.current_hold_s;
        if in_hold {
            let sev_thr = 50.0_f64.max(0.5 * cur.path_rtt_ms.max(0.0));
            let severe = self.cfg.severe_hold_override
                && current_path_excursion_ms.is_some_and(|e| e >= sev_thr)
                && self.prev_active_hops.as_ref() != Some(&cand.hops)
                && self
                    .last_severe_override_s
                    .is_none_or(|t| now_s.saturating_sub(t) >= self.cfg.max_hold_s);
            if !severe {
                self.confirm_count = 0;
                self.candidate_hops = None;
                self.last_confirm_gen = None;
                return Proposal::NoChange;
            }
            self.pending_severe_override = true;
        }

        // Objective-aware improvement test (fixes Mythos M2) with T1-7 margin-scaled confirm ticks.
        let cur_cost = current_path_updated_cost.unwrap_or(cur.cost_ms);
        let cur_bw_fallback = if self.cfg.use_residual_bw {
            cur.min_residual_mbps
        } else {
            cur.min_capacity_mbps
        };
        let cur_bw = current_path_updated_bw.unwrap_or(cur_bw_fallback);
        let cand_bw = if self.cfg.use_residual_bw {
            cand.min_residual_mbps
        } else {
            cand.min_capacity_mbps
        };
        let mut req_confirms = self.cfg.confirm_ticks;
        let better = match objective {
            ObjectiveKind::WidestPath => {
                if cand_bw > cur_bw + 1.0 {
                    true
                } else if (cand_bw - cur_bw).abs() <= 1.0 {
                    let threshold = self
                        .cfg
                        .abs_hysteresis_ms
                        .max(self.cfg.rtt_pct_hysteresis * cur.path_rtt_ms.max(0.0));
                    let margin = cur_cost - cand.cost_ms;
                    if margin >= threshold {
                        let eff_thr = threshold.max(1.0);
                        req_confirms = (((self.cfg.confirm_ticks as f64) * eff_thr / margin.max(eff_thr))
                            .ceil() as u32)
                            .clamp(1, self.cfg.confirm_ticks);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            ObjectiveKind::MinLatency | ObjectiveKind::DisjointPair | ObjectiveKind::FlexAlgo => {
                let threshold = self
                    .cfg
                    .abs_hysteresis_ms
                    .max(self.cfg.rtt_pct_hysteresis * cur.path_rtt_ms.max(0.0));
                let margin = cur_cost - cand.cost_ms;
                if margin >= threshold {
                    let eff_thr = threshold.max(1.0);
                    req_confirms = (((self.cfg.confirm_ticks as f64) * eff_thr / margin.max(eff_thr))
                        .ceil() as u32)
                        .clamp(1, self.cfg.confirm_ticks);
                    true
                } else {
                    false
                }
            }
        };

        if !better {
            self.confirm_count = 0;
            self.candidate_hops = None;
            self.last_confirm_gen = None;
            self.pending_severe_override = false;
            return Proposal::NoChange;
        }

        if self.candidate_hops.as_ref() == Some(&cand.hops) {
            let is_new_gen = match (confirm_gen, self.last_confirm_gen) {
                (Some(g), Some(prev)) => g != prev,
                _ => true,
            };
            if is_new_gen {
                self.confirm_count = self.confirm_count.saturating_add(1);
                self.last_confirm_gen = confirm_gen;
            }
        } else {
            self.candidate_hops = Some(cand.hops.clone());
            self.confirm_count = 1;
            self.last_confirm_gen = confirm_gen;
        }

        if self.confirm_count >= req_confirms {
            Proposal::Install {
                path: cand,
                reason: if self.pending_severe_override {
                    "severe_excursion_override".to_string()
                } else {
                    "hysteresis_confirmed".to_string()
                },
                is_failover: false,
                live_old_cost_ms: Some(cur_cost),
            }
        } else {
            self.pending_severe_override = false;
            Proposal::NoChange
        }
    }

    /// Commits a previously proposed installation AFTER netlink apply + verify succeeded (2PC!).
    pub fn commit_install(&mut self, now_s: u64, path: AbstractPath, is_failover: bool) {
        self.prev_active_hops = self.active.as_ref().map(|a| a.hops.clone());
        if self.pending_severe_override {
            self.last_severe_override_s = Some(now_s);
            self.pending_severe_override = false;
        }
        self.active = Some(path);
        self.candidate_hops = None;
        self.confirm_count = 0;
        self.last_confirm_gen = None;
        self.last_switch_s = now_s;
        self.last_decay_s = now_s;
        if !is_failover && self.switch_count > 0 {
            self.current_hold_s = (self.current_hold_s * 2).min(self.cfg.max_hold_s);
        }
        self.switch_count += 1;
    }

    pub fn seed_existing(&mut self, now_s: u64, path: AbstractPath) {
        self.active = Some(path);
        self.last_switch_s = now_s;
        self.last_decay_s = now_s;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_path(hops: &[u16], cost: f64, rtt: f64, bw: f64) -> AbstractPath {
        AbstractPath {
            hops: hops.iter().map(|&h| NodeId::new(h).unwrap()).collect(),
            cost_ms: cost,
            path_rtt_ms: rtt,
            min_capacity_mbps: bw,
            min_residual_mbps: bw,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        }
    }

    #[test]
    fn two_phase_commit_does_not_mutate_on_failed_install() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        let p = sm.propose(0, ObjectiveKind::MinLatency, Some(mk_path(&[1, 2, 4], 83.0, 169.0, 300.0)), true, None, None, false);
        assert!(matches!(p, Proposal::Install { .. }));
        // Not committed -> active remains None so next tick retries!
        assert!(sm.active.is_none());
        assert_eq!(sm.switch_count, 0);
        sm.commit_install(0, mk_path(&[1, 2, 4], 83.0, 169.0, 300.0), false);
        assert_eq!(sm.switch_count, 1);
    }

    #[test]
    fn dead_current_path_bypasses_negative_cycle_freeze() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        sm.commit_install(0, mk_path(&[1, 2, 4], 83.0, 169.0, 300.0), false);
        let p = sm.propose(5, ObjectiveKind::MinLatency, Some(mk_path(&[1, 3, 4], 94.0, 190.0, 200.0)), false, None, None, true);
        assert!(matches!(p, Proposal::Install { is_failover: true, .. }));
    }

    #[test]
    fn widest_path_switches_to_wider_even_if_slower() {
        let mut sm = AntiFlapState::new(AntiFlapConfig { confirm_ticks: 1, min_hold_s: 10, ..Default::default() });
        sm.commit_install(0, mk_path(&[1, 3, 4], 50.0, 100.0, 200.0), false);
        let wider = mk_path(&[1, 2, 4], 80.0, 160.0, 480.0);
        let p = sm.propose(20, ObjectiveKind::WidestPath, Some(wider), true, Some(50.0), Some(200.0), false);
        assert!(matches!(p, Proposal::Install { .. }));
    }

    #[test]
    fn damping_reaches_max_hold_and_decays_stepwise() {
        let cfg = AntiFlapConfig { confirm_ticks: 1, min_hold_s: 30, max_hold_s: 600, decay_s: 300, ..Default::default() };
        let mut sm = AntiFlapState::new(cfg);
        let mut t = 0u64;
        sm.commit_install(t, mk_path(&[1, 2, 4], 80.0, 100.0, 300.0), false);
        for _ in 0..5 {
            t += sm.current_hold_s;
            sm.commit_install(t, mk_path(&[1, 3, 4], 80.0, 100.0, 300.0), false);
        }
        assert_eq!(sm.current_hold_s, 600);
        // After 1 decay interval: 600 -> 300 (NOT cliff-dropped to 30!)
        sm.tick_decay(t + 300);
        assert_eq!(sm.current_hold_s, 300);
        sm.tick_decay(t + 301);
        assert_eq!(sm.current_hold_s, 300);
        sm.tick_decay(t + 600);
        assert_eq!(sm.current_hold_s, 150);
    }

    #[test]
    fn update_config_validates_before_mutating() {
        let mut sm = AntiFlapState::new(AntiFlapConfig {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.1,
            confirm_ticks: 3,
            min_hold_s: 30,
            max_hold_s: 120,
            decay_s: 60,
            severe_hold_override: false,
            use_residual_bw: false,
        });
        assert!(sm.update_config(Some(5.0), None, None, Some(45), Some(100)).is_ok());
        assert_eq!(sm.current_hold_s, 45);
        assert!(sm.update_config(None, None, None, Some(150), Some(80)).is_err());
        assert!(sm.update_config(Some(f64::NAN), None, None, None, None).is_err());
        assert!(sm.update_config(None, None, Some(0), None, None).is_err());
        // Previous valid state preserved after rejected updates.
        assert_eq!(sm.current_hold_s, 45);
    }

    #[test]
    fn margin_scaled_confirm_ticks_scales_with_improvement() {
        let cfg = AntiFlapConfig { abs_hysteresis_ms: 3.0, rtt_pct_hysteresis: 0.10, confirm_ticks: 3, min_hold_s: 0, ..Default::default() };

        // margin = 9.0 = 3 * thr -> confirms in 1 tick.
        let mut s1 = AntiFlapState::new(cfg.clone());
        s1.commit_install(0, mk_path(&[1, 2], 30.0, 30.0, 100.0), false);
        assert!(matches!(s1.propose(1, ObjectiveKind::MinLatency, Some(mk_path(&[1, 3, 2], 21.0, 42.0, 100.0)), true, Some(30.0), Some(100.0), false), Proposal::Install { .. }));

        // margin = 4.5 = 1.5 * thr -> confirms in 2 ticks.
        let mut s2 = AntiFlapState::new(cfg.clone());
        s2.commit_install(0, mk_path(&[1, 2], 30.0, 30.0, 100.0), false);
        assert!(matches!(s2.propose(1, ObjectiveKind::MinLatency, Some(mk_path(&[1, 3, 2], 25.5, 51.0, 100.0)), true, Some(30.0), Some(100.0), false), Proposal::NoChange));
        assert!(matches!(s2.propose(2, ObjectiveKind::MinLatency, Some(mk_path(&[1, 3, 2], 25.5, 51.0, 100.0)), true, Some(30.0), Some(100.0), false), Proposal::Install { .. }));

        // margin = 3.0 = 1.0 * thr -> requires all 3 ticks (same confirm_gen never double counts).
        let mut s3 = AntiFlapState::new(cfg);
        s3.commit_install(0, mk_path(&[1, 2], 30.0, 30.0, 100.0), false);
        assert!(matches!(s3.propose_with_excursion(1, ObjectiveKind::MinLatency, Some(mk_path(&[1, 3, 2], 27.0, 54.0, 100.0)), true, Some(30.0), Some(100.0), false, None, Some(10)), Proposal::NoChange));
        assert!(matches!(s3.propose_with_excursion(1, ObjectiveKind::MinLatency, Some(mk_path(&[1, 3, 2], 27.0, 54.0, 100.0)), true, Some(30.0), Some(100.0), false, None, Some(10)), Proposal::NoChange));
        assert!(matches!(s3.propose_with_excursion(2, ObjectiveKind::MinLatency, Some(mk_path(&[1, 3, 2], 27.0, 54.0, 100.0)), true, Some(30.0), Some(100.0), false, None, Some(11)), Proposal::NoChange));
        assert!(matches!(s3.propose_with_excursion(3, ObjectiveKind::MinLatency, Some(mk_path(&[1, 3, 2], 27.0, 54.0, 100.0)), true, Some(30.0), Some(100.0), false, None, Some(12)), Proposal::Install { .. }));
    }

    #[test]
    fn severe_hold_override_is_opt_in_rate_limited_and_blocks_ping_pong() {
        let off_cfg = AntiFlapConfig { min_hold_s: 30, max_hold_s: 600, severe_hold_override: false, ..Default::default() };
        let mut off = AntiFlapState::new(off_cfg);
        off.commit_install(0, mk_path(&[1, 2], 20.0, 40.0, 100.0), false);
        off.commit_install(40, mk_path(&[1, 3, 2], 30.0, 60.0, 100.0), false);
        assert!(matches!(
            off.propose_with_excursion(45, ObjectiveKind::MinLatency, Some(mk_path(&[1, 4, 2], 35.0, 70.0, 100.0)), true, Some(110.0), Some(100.0), false, Some(80.0), Some(1)),
            Proposal::NoChange
        ));

        let on_cfg = AntiFlapConfig { min_hold_s: 30, max_hold_s: 600, severe_hold_override: true, ..Default::default() };
        let mut on = AntiFlapState::new(on_cfg);
        on.commit_install(0, mk_path(&[1, 2], 20.0, 40.0, 100.0), false);
        on.commit_install(40, mk_path(&[1, 3, 2], 30.0, 60.0, 100.0), false);
        // Ping-pong back to prev_active_hops [1, 2] is blocked even under severe excursion.
        assert!(matches!(
            on.propose_with_excursion(45, ObjectiveKind::MinLatency, Some(mk_path(&[1, 2], 35.0, 70.0, 100.0)), true, Some(110.0), Some(100.0), false, Some(80.0), Some(1)),
            Proposal::NoChange
        ));
        // Distinct path [1, 4, 2] overrides hold-down once.
        let p = on.propose_with_excursion(45, ObjectiveKind::MinLatency, Some(mk_path(&[1, 4, 2], 35.0, 70.0, 100.0)), true, Some(110.0), Some(100.0), false, Some(80.0), Some(2));
        assert!(matches!(p, Proposal::Install { .. }));
        on.commit_install(45, mk_path(&[1, 4, 2], 35.0, 70.0, 100.0), false);
        // Second severe override inside max_hold_s (600 s) is blocked.
        assert!(matches!(
            on.propose_with_excursion(50, ObjectiveKind::MinLatency, Some(mk_path(&[1, 5, 2], 40.0, 80.0, 100.0)), true, Some(150.0), Some(100.0), false, Some(100.0), Some(3)),
            Proposal::NoChange
        ));
    }

    #[test]
    fn pending_severe_override_does_not_leak_into_failover_commit() {
        let cfg = AntiFlapConfig {
            confirm_ticks: 3,
            min_hold_s: 30,
            max_hold_s: 600,
            severe_hold_override: true,
            ..Default::default()
        };
        let mut sm = AntiFlapState::new(cfg);
        sm.commit_install(0, mk_path(&[1, 2], 20.0, 40.0, 100.0), false);
        sm.commit_install(40, mk_path(&[1, 3, 2], 30.0, 60.0, 100.0), false);
        // Severe excursion with modest margin (requires 2/3 confirms) returns NoChange on tick 1.
        assert!(matches!(
            sm.propose_with_excursion(
                45,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 4, 2], 54.0, 108.0, 100.0)),
                true,
                Some(60.0),
                Some(100.0),
                false,
                Some(80.0),
                Some(1),
            ),
            Proposal::NoChange
        ));
        // An unrelated failover commit must NOT stamp last_severe_override_s.
        sm.commit_install(46, mk_path(&[1, 5, 2], 35.0, 70.0, 100.0), true);
        assert_eq!(sm.last_severe_override_s, None);
    }

    #[test]
    fn widest_path_switches_on_residual_bandwidth_when_enabled() {
        let cfg = AntiFlapConfig {
            confirm_ticks: 3,
            min_hold_s: 10,
            use_residual_bw: true,
            ..Default::default()
        };
        let mut sm = AntiFlapState::new(cfg);
        let mut cur = mk_path(&[1, 2, 4], 20.0, 40.0, 500.0);
        cur.min_residual_mbps = 5.0;
        let mut cand = mk_path(&[1, 3, 4], 30.0, 60.0, 450.0);
        cand.min_residual_mbps = 450.0;
        sm.commit_install(0, cur, false);
        assert!(matches!(
            sm.propose(20, ObjectiveKind::WidestPath, Some(cand.clone()), true, Some(20.0), Some(5.0), false),
            Proposal::NoChange
        ));
        assert!(matches!(
            sm.propose(21, ObjectiveKind::WidestPath, Some(cand.clone()), true, Some(20.0), Some(5.0), false),
            Proposal::NoChange
        ));
        assert!(matches!(
            sm.propose(22, ObjectiveKind::WidestPath, Some(cand), true, Some(20.0), Some(5.0), false),
            Proposal::Install { .. }
        ));
    }
}
