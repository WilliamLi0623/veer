use te_common::AbstractPath;

#[derive(Debug, Clone)]
pub struct AntiFlapConfig {
    pub abs_hysteresis_ms: f64,
    pub rtt_pct_hysteresis: f64,
    pub confirm_ticks: u32,
    pub min_hold_s: u64,
    pub max_hold_s: u64,
    pub decay_s: u64,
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
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AntiFlapDecision {
    NoChange,
    Install(AbstractPath, String),
    Frozen(String),
}

/// Per-policy anti-flapping state machine implementing Khanna & Zinky lessons:
/// - Absolute + RTT-normalized hysteresis (`max(3 ms, 10% * current_path_rtt)` — gauge invariant!)
/// - Consecutive confirmation counter (default 3 ticks)
/// - Minimum hold time with exponential flap damping (30s -> 60s -> ... -> 600s) and decay
/// - Immediate bypass for link-failure failover
/// - Fail-static freeze on negative cycle or missing topology
#[derive(Debug, Clone)]
pub struct AntiFlapState {
    pub active: Option<AbstractPath>,
    candidate_hops: Option<Vec<te_common::NodeId>>,
    confirm_count: u32,
    last_switch_s: u64,
    current_hold_s: u64,
    pub switch_count: u64,
    cfg: AntiFlapConfig,
}

impl AntiFlapState {
    pub fn new(cfg: AntiFlapConfig) -> Self {
        let hold = cfg.min_hold_s;
        Self {
            active: None,
            candidate_hops: None,
            confirm_count: 0,
            last_switch_s: 0,
            current_hold_s: hold,
            switch_count: 0,
            cfg,
        }
    }

    pub fn evaluate(
        &mut self,
        now_s: u64,
        candidate: Option<AbstractPath>,
        current_path_still_valid: bool,
        current_path_updated_cost: Option<f64>,
        topology_frozen: bool,
    ) -> AntiFlapDecision {
        if topology_frozen {
            self.confirm_count = 0;
            self.candidate_hops = None;
            return AntiFlapDecision::Frozen("negative_cycle_or_stale_lsa".to_string());
        }

        // Decay flap penalty when stable.
        if self.active.is_some()
            && now_s.saturating_sub(self.last_switch_s) >= self.cfg.decay_s
            && self.current_hold_s > self.cfg.min_hold_s
        {
            self.current_hold_s = (self.current_hold_s / 2).max(self.cfg.min_hold_s);
        }

        let Some(cand) = candidate else {
            // Keep existing route on transient graph gap (fail-static).
            self.confirm_count = 0;
            self.candidate_hops = None;
            return AntiFlapDecision::Frozen("no_candidate_path".to_string());
        };

        // Initial installation.
        if self.active.is_none() {
            self.active = Some(cand.clone());
            self.last_switch_s = now_s;
            self.switch_count += 1;
            return AntiFlapDecision::Install(cand, "initial".to_string());
        }

        let cur = self.active.as_ref().unwrap();

        // Failover bypasses hold-down & hysteresis immediately!
        if !current_path_still_valid {
            self.active = Some(cand.clone());
            self.candidate_hops = None;
            self.confirm_count = 0;
            self.last_switch_s = now_s;
            self.switch_count += 1;
            return AntiFlapDecision::Install(cand, "failover".to_string());
        }

        // Same hop sequence: refresh cached cost without switching.
        if cand.hops == cur.hops {
            self.active = Some(cand);
            self.candidate_hops = None;
            self.confirm_count = 0;
            return AntiFlapDecision::NoChange;
        }

        // Hold-down window check.
        if now_s.saturating_sub(self.last_switch_s) < self.current_hold_s {
            self.confirm_count = 0;
            self.candidate_hops = None;
            return AntiFlapDecision::NoChange;
        }

        // Gauge-invariant hysteresis threshold using current path RTT (never raw offset!).
        let cur_cost = current_path_updated_cost.unwrap_or(cur.cost_ms);
        let threshold = self
            .cfg
            .abs_hysteresis_ms
            .max(self.cfg.rtt_pct_hysteresis * cur.path_rtt_ms.max(0.0));
        let improvement = cur_cost - cand.cost_ms;
        if improvement < threshold {
            self.confirm_count = 0;
            self.candidate_hops = None;
            return AntiFlapDecision::NoChange;
        }

        if self.candidate_hops.as_ref() == Some(&cand.hops) {
            self.confirm_count += 1;
        } else {
            self.candidate_hops = Some(cand.hops.clone());
            self.confirm_count = 1;
        }

        if self.confirm_count >= self.cfg.confirm_ticks {
            self.active = Some(cand.clone());
            self.candidate_hops = None;
            self.confirm_count = 0;
            self.last_switch_s = now_s;
            self.current_hold_s = (self.current_hold_s * 2).min(self.cfg.max_hold_s);
            self.switch_count += 1;
            return AntiFlapDecision::Install(cand, "hysteresis_confirmed".to_string());
        }

        AntiFlapDecision::NoChange
    }

    pub fn force_switch(&mut self, now_s: u64, target: AbstractPath, reason: &str) {
        self.active = Some(target);
        self.candidate_hops = None;
        self.confirm_count = 0;
        self.last_switch_s = now_s;
        self.switch_count += 1;
        let _ = reason;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use te_common::NodeId;

    fn mk_path(hops: &[u16], cost: f64, rtt: f64) -> AbstractPath {
        AbstractPath {
            hops: hops.iter().map(|&h| NodeId::new(h).unwrap()).collect(),
            cost_ms: cost,
            path_rtt_ms: rtt,
            min_capacity_mbps: 300.0,
            min_residual_mbps: 290.0,
            min_verified_mtu: 1420,
            all_mtu_verified: true,
        }
    }

    #[test]
    fn sub_hysteresis_jitter_causes_zero_switches_for_one_hour() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        assert!(matches!(
            sm.evaluate(0, Some(mk_path(&[1, 2, 4], 83.0, 169.0)), true, Some(83.0), false),
            AntiFlapDecision::Install(_, _)
        ));
        for t in 1..=3600u64 {
            // +/- 2 ms oscillation well below threshold = max(3, 16.9) = 16.9 ms
            let cand = if (t / 5).is_multiple_of(2) {
                mk_path(&[1, 3, 4], 81.0, 169.0)
            } else {
                mk_path(&[1, 2, 4], 83.0, 169.0)
            };
            let d = sm.evaluate(t, Some(cand), true, Some(83.0), false);
            assert_eq!(d, AntiFlapDecision::NoChange, "unexpected switch at t={t}");
        }
        assert_eq!(sm.switch_count, 1);
    }

    #[test]
    fn confirms_after_3_ticks_and_bypasses_hold_on_failover() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        sm.evaluate(0, Some(mk_path(&[1, 2, 4], 83.0, 169.0)), true, Some(83.0), false);
        let better = mk_path(&[1, 3, 4], 83.0, 169.0);
        // Current degraded by +30 ms -> 113 ms (improvement = 30 >= 16.9)
        assert_eq!(sm.evaluate(40, Some(better.clone()), true, Some(113.0), false), AntiFlapDecision::NoChange);
        assert_eq!(sm.evaluate(41, Some(better.clone()), true, Some(113.0), false), AntiFlapDecision::NoChange);
        assert!(matches!(
            sm.evaluate(42, Some(better.clone()), true, Some(113.0), false),
            AntiFlapDecision::Install(_, r) if r == "hysteresis_confirmed"
        ));
        // Failover immediately bypasses doubled 60s hold-down!
        assert!(matches!(
            sm.evaluate(43, Some(mk_path(&[1, 2, 4], 113.0, 200.0)), false, None, false),
            AntiFlapDecision::Install(_, r) if r == "failover"
        ));
    }

    #[test]
    fn freezes_on_negative_cycle() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        sm.evaluate(0, Some(mk_path(&[1, 2, 4], 83.0, 169.0)), true, Some(83.0), false);
        assert!(matches!(
            sm.evaluate(100, Some(mk_path(&[1, 3, 4], 10.0, 100.0)), false, None, true),
            AntiFlapDecision::Frozen(_)
        ));
    }
}
