use veer_common::{AbstractPath, NodeId, ObjectiveKind};

/// Maximum number of distinct better candidates tracked simultaneously by H20 confirm-set hysteresis.
pub const MAX_CONFIRM_SET: usize = 3;

/// H13: Deterministic `splitmix64` confirm-tick jitter bit (`0` or `1`) applied to non-failover
/// improvements while any local first hop has utilization `>= 0.5`, breaking synchronized
/// multi-headend herding across identical ticks.
#[inline]
pub fn confirm_jitter_bit(
    node_id: NodeId,
    policy_idx: usize,
    stats_tick_gen: u64,
    any_first_hop_busy: bool,
) -> u32 {
    if !any_first_hop_busy {
        return 0;
    }
    let seed = (node_id.get() as u64) ^ (policy_idx as u64) ^ stats_tick_gen;
    (veer_common::splitmix64(seed) & 1) as u32
}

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
    /// H22: path first departed from, kept across later switches until it or a shorter path installs.
    revert_anchor: Option<Vec<NodeId>>,
    /// H20: Bounded set of up to `MAX_CONFIRM_SET` (3) better candidates with individual seen counts.
    confirm_set: Vec<(Vec<NodeId>, u32)>,
    /// H20: Consecutive distinct-generation ticks where ANY better candidate was proposed.
    persistence_count: u32,
    last_confirm_gen: Option<u64>,
    last_switch_s: u64,
    last_severe_override_s: Option<u64>,
    pending_severe_override: bool,
    pending_confirm_set_install: bool,
    /// Set by [`Self::set_loss_escape`] for the next proposal only.
    loss_escape: bool,
    last_decay_s: u64,
    pub current_hold_s: u64,
    pub switch_count: u64,
    /// H20: Cumulative committed installs bridged by confirm-set persistence across alternating candidates.
    pub confirm_set_installs: u64,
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
            revert_anchor: None,
            confirm_set: Vec::with_capacity(MAX_CONFIRM_SET),
            persistence_count: 0,
            last_confirm_gen: None,
            last_switch_s: 0,
            last_severe_override_s: None,
            pending_severe_override: false,
            pending_confirm_set_install: false,
            loss_escape: false,
            last_decay_s: 0,
            current_hold_s: hold,
            switch_count: 0,
            confirm_set_installs: 0,
            cfg,
        }
    }

    #[inline]
    fn clear_confirm_set(&mut self) {
        self.confirm_set.clear();
        self.persistence_count = 0;
        self.last_confirm_gen = None;
        self.pending_confirm_set_install = false;
    }

    /// Says, for the next proposal only, that the active path is far over its loss bound and the
    /// candidate is within it. Such a move needs the confirm ticks but not the hold-down or a
    /// latency margin. It happens at most once per `max_hold_s` and never back to the path just
    /// left, so two lossy paths cannot take turns.
    pub fn set_loss_escape(&mut self, due: bool) {
        self.loss_escape = due;
    }

    #[inline]
    pub fn confirm_set_len(&self) -> usize {
        self.confirm_set.len()
    }

    #[inline]
    pub fn persistence_count(&self) -> u32 {
        self.persistence_count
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
        self.propose_with_options(
            now_s,
            objective,
            candidate,
            current_path_still_valid,
            current_path_updated_cost,
            current_path_updated_bw,
            topology_frozen,
            current_path_excursion_ms,
            confirm_gen,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn propose_with_options(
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
        extra_confirm_jitter: u32,
    ) -> Proposal {
        let loss_escape = std::mem::take(&mut self.loss_escape);
        self.tick_decay(now_s);
        self.pending_severe_override = false;
        self.pending_confirm_set_install = false;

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
        // Gate W3 P2-13: clear confirm set so stale pre-outage persistence cannot survive an invalid-path tick.
        if !current_path_still_valid {
            self.clear_confirm_set();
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
            self.clear_confirm_set();
            return Proposal::Frozen("negative_cycle_freeze".to_string());
        }

        let Some(cand) = candidate else {
            self.clear_confirm_set();
            return Proposal::Frozen("no_candidate_path".to_string());
        };

        // Same hop sequence: refresh cached metrics without switching.
        if cand.hops == cur.hops {
            self.active = Some(cand);
            self.clear_confirm_set();
            return Proposal::NoChange;
        }

        // Both overrides share one allowance per `max_hold_s` and never go straight back.
        let may_override = self.prev_active_hops.as_ref() != Some(&cand.hops)
            && self
                .last_severe_override_s
                .is_none_or(|t| now_s.saturating_sub(t) >= self.cfg.max_hold_s);
        let escape_allowed = loss_escape && may_override;

        // Hold-down window check (with optional T2-5 severe excursion override, default off).
        let in_hold = now_s.saturating_sub(self.last_switch_s) < self.current_hold_s;
        if in_hold && !escape_allowed {
            let sev_thr = 50.0_f64.max(0.5 * cur.path_rtt_ms.max(0.0));
            let severe = self.cfg.severe_hold_override
                && may_override
                && current_path_excursion_ms.is_some_and(|e| e >= sev_thr);
            if !severe {
                self.clear_confirm_set();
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
        let mut better = match objective {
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
                        req_confirms = (((self.cfg.confirm_ticks as f64) * eff_thr
                            / margin.max(eff_thr))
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
                    req_confirms = (((self.cfg.confirm_ticks as f64) * eff_thr
                        / margin.max(eff_thr))
                    .ceil() as u32)
                        .clamp(1, self.cfg.confirm_ticks);
                    true
                } else {
                    false
                }
            }
        };

        // H22: Revertive tie-break to the previous or anchor hops after hold-down expires.
        // The strictly-fewer-hops gate is what prevents ping-pong between the two.
        // Prevents traffic from remaining permanently stuck on a longer detour whose latency is
        // within the hysteresis margin of the recovered shorter direct path.
        if !better && !in_hold {
            let bw_ok = match objective {
                ObjectiveKind::WidestPath => cand_bw + 1.0 >= cur_bw,
                _ => true,
            };
            if bw_ok
                && (self.prev_active_hops.as_ref() == Some(&cand.hops)
                    || self.revert_anchor.as_ref() == Some(&cand.hops))
                && cand.hops.len() < cur.hops.len()
                && cand.cost_ms <= cur_cost + 0.5
            {
                req_confirms = self.cfg.confirm_ticks;
                better = true;
            }
        }

        // The escape acts only where ordinary hysteresis would not, so a move that is already due
        // keeps its margin-scaled ticks and the override allowance. Latency and capacity do not
        // decide an escape, and its ticks are not margin-scaled.
        let escape = escape_allowed && (in_hold || !better);
        if escape {
            self.pending_severe_override = true;
            better = true;
            req_confirms = self.cfg.confirm_ticks;
        }

        if !better {
            self.clear_confirm_set();
            self.pending_severe_override = false;
            return Proposal::NoChange;
        }

        // H13: Apply deterministic confirm jitter to non-failover improvements under first-hop load.
        req_confirms = req_confirms.saturating_add(extra_confirm_jitter);

        // H20: Confirm-set hysteresis (at most 3 better candidates + persistence counter).
        let is_new_gen = match (confirm_gen, self.last_confirm_gen) {
            (Some(g), Some(prev)) => g != prev,
            _ => true,
        };
        if is_new_gen {
            self.persistence_count = self.persistence_count.saturating_add(1);
            if let Some((_, cnt)) = self.confirm_set.iter_mut().find(|(h, _)| *h == cand.hops) {
                *cnt = cnt.saturating_add(1);
            } else if self.confirm_set.len() < MAX_CONFIRM_SET {
                self.confirm_set.push((cand.hops.clone(), 1));
            } else {
                // Evict lowest-count entry (tie-break oldest at index 0) to stay bounded to 3.
                let mut min_idx = 0usize;
                for i in 1..self.confirm_set.len() {
                    if self.confirm_set[i].1 < self.confirm_set[min_idx].1 {
                        min_idx = i;
                    }
                }
                self.confirm_set.remove(min_idx);
                self.confirm_set.push((cand.hops.clone(), 1));
            }
            self.last_confirm_gen = confirm_gen;
        }

        let cand_seen_count = self
            .confirm_set
            .iter()
            .find(|(h, _)| *h == cand.hops)
            .map(|(_, c)| *c)
            .unwrap_or(0);

        if cand_seen_count > 0 && self.persistence_count >= req_confirms {
            // Confirm-set bridged install: persistence met req_confirms across alternating candidates
            // even though no single candidate individually reached req_confirms.
            self.pending_confirm_set_install = cand_seen_count < req_confirms;
            Proposal::Install {
                path: cand,
                reason: if escape {
                    "loss_constraint_escape".to_string()
                } else if self.pending_severe_override {
                    "severe_excursion_override".to_string()
                } else {
                    "hysteresis_confirmed".to_string()
                },
                is_failover: false,
                live_old_cost_ms: Some(cur_cost),
            }
        } else {
            self.pending_severe_override = false;
            self.pending_confirm_set_install = false;
            Proposal::NoChange
        }
    }

    /// Commits a previously proposed installation AFTER netlink apply + verify succeeded (2PC!).
    pub fn commit_install(&mut self, now_s: u64, path: AbstractPath, is_failover: bool) {
        self.prev_active_hops = self.active.as_ref().map(|a| a.hops.clone());
        // Not keyed on `is_failover`: a latency-driven detour must not displace the direct path.
        if self.revert_anchor.is_none() {
            self.revert_anchor.clone_from(&self.prev_active_hops);
        }
        if self
            .revert_anchor
            .as_ref()
            .is_some_and(|a| path.hops == *a || path.hops.len() < a.len())
        {
            self.revert_anchor = None;
        }
        if self.pending_severe_override {
            self.last_severe_override_s = Some(now_s);
            self.pending_severe_override = false;
        }
        if !is_failover && self.pending_confirm_set_install {
            self.confirm_set_installs = self.confirm_set_installs.saturating_add(1);
        }
        self.active = Some(path);
        self.clear_confirm_set();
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
        let p = sm.propose(
            0,
            ObjectiveKind::MinLatency,
            Some(mk_path(&[1, 2, 4], 83.0, 169.0, 300.0)),
            true,
            None,
            None,
            false,
        );
        assert!(matches!(p, Proposal::Install { .. }));
        // Not committed -> active remains None so next tick retries!
        assert!(sm.active.is_none());
        assert_eq!(sm.switch_count, 0);
        sm.commit_install(0, mk_path(&[1, 2, 4], 83.0, 169.0, 300.0), false);
        assert_eq!(sm.switch_count, 1);
    }

    /// One `propose` of `cand` with the loss escape requested, one second per generation.
    fn escape(sm: &mut AntiFlapState, now_s: u64, cand: &[u16], frozen: bool) -> Proposal {
        sm.set_loss_escape(true);
        sm.propose_with_options(
            now_s,
            ObjectiveKind::MinLatency,
            Some(mk_path(cand, 90.0, 180.0, 300.0)),
            true,
            Some(50.0),
            None,
            frozen,
            None,
            Some(now_s),
            0,
        )
    }

    #[test]
    fn loss_escape_leaves_inside_hold_down_after_the_confirm_ticks() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        sm.commit_install(100, mk_path(&[1, 4], 50.0, 100.0, 300.0), false);
        assert_eq!(escape(&mut sm, 101, &[1, 3, 4], false), Proposal::NoChange);
        assert_eq!(escape(&mut sm, 102, &[1, 3, 4], false), Proposal::NoChange);
        let p = escape(&mut sm, 103, &[1, 3, 4], false);
        assert!(matches!(
            p,
            Proposal::Install { ref reason, is_failover: false, .. }
                if reason == "loss_constraint_escape"
        ));
        sm.commit_install(103, mk_path(&[1, 3, 4], 90.0, 180.0, 300.0), false);

        // Once per `max_hold_s`, so a third path gets no second escape.
        for t in 104..110 {
            assert_eq!(escape(&mut sm, t, &[1, 2, 4], false), Proposal::NoChange);
        }
        let t0 = 103 + 600;
        assert_eq!(escape(&mut sm, t0, &[1, 2, 4], false), Proposal::NoChange);
        assert_eq!(
            escape(&mut sm, t0 + 1, &[1, 2, 4], false),
            Proposal::NoChange
        );
        assert!(matches!(
            escape(&mut sm, t0 + 2, &[1, 2, 4], false),
            Proposal::Install { .. }
        ));
    }

    #[test]
    fn loss_escape_stays_unused_when_ordinary_hysteresis_already_moves() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        sm.seed_existing(100, mk_path(&[1, 4], 320.0, 20.0, 100.0));
        // The hold-down is over and the margin is large, so one tick is enough.
        sm.set_loss_escape(true);
        let p = sm.propose(
            200,
            ObjectiveKind::MinLatency,
            Some(mk_path(&[1, 3, 4], 90.0, 180.0, 300.0)),
            true,
            Some(320.0),
            None,
            false,
        );
        let Proposal::Install { path, reason, .. } = p else {
            panic!("expected an install, got {p:?}");
        };
        assert_eq!(reason, "hysteresis_confirmed");
        sm.commit_install(200, path, false);
        assert_eq!(sm.last_severe_override_s, None);
    }

    #[test]
    fn loss_escape_never_returns_to_the_previous_path_and_yields_to_the_freeze() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        sm.commit_install(100, mk_path(&[1, 4], 50.0, 100.0, 300.0), false);
        sm.commit_install(101, mk_path(&[1, 3, 4], 50.0, 100.0, 300.0), false);
        for t in 102..110 {
            assert_eq!(escape(&mut sm, t, &[1, 4], false), Proposal::NoChange);
        }
        for t in 110..118 {
            assert!(matches!(
                escape(&mut sm, t, &[1, 2, 4], true),
                Proposal::Frozen(_)
            ));
        }
    }

    #[test]
    fn loss_escape_request_lasts_one_proposal() {
        let mut sm = AntiFlapState::new(AntiFlapConfig {
            confirm_ticks: 1,
            ..Default::default()
        });
        sm.commit_install(100, mk_path(&[1, 4], 50.0, 100.0, 300.0), false);
        sm.set_loss_escape(true);
        let cand = Some(mk_path(&[1, 3, 4], 90.0, 180.0, 300.0));
        let mut run = |t| {
            sm.propose(
                t,
                ObjectiveKind::MinLatency,
                cand.clone(),
                true,
                Some(50.0),
                None,
                false,
            )
        };
        assert!(matches!(run(101), Proposal::Install { .. }));
        assert_eq!(run(102), Proposal::NoChange);
    }

    #[test]
    fn dead_current_path_bypasses_negative_cycle_freeze() {
        let mut sm = AntiFlapState::new(AntiFlapConfig::default());
        sm.commit_install(0, mk_path(&[1, 2, 4], 83.0, 169.0, 300.0), false);
        let p = sm.propose(
            5,
            ObjectiveKind::MinLatency,
            Some(mk_path(&[1, 3, 4], 94.0, 190.0, 200.0)),
            false,
            None,
            None,
            true,
        );
        assert!(matches!(
            p,
            Proposal::Install {
                is_failover: true,
                ..
            }
        ));
    }

    #[test]
    fn widest_path_switches_to_wider_even_if_slower() {
        let mut sm = AntiFlapState::new(AntiFlapConfig {
            confirm_ticks: 1,
            min_hold_s: 10,
            ..Default::default()
        });
        sm.commit_install(0, mk_path(&[1, 3, 4], 50.0, 100.0, 200.0), false);
        let wider = mk_path(&[1, 2, 4], 80.0, 160.0, 480.0);
        let p = sm.propose(
            20,
            ObjectiveKind::WidestPath,
            Some(wider),
            true,
            Some(50.0),
            Some(200.0),
            false,
        );
        assert!(matches!(p, Proposal::Install { .. }));
    }

    #[test]
    fn damping_reaches_max_hold_and_decays_stepwise() {
        let cfg = AntiFlapConfig {
            confirm_ticks: 1,
            min_hold_s: 30,
            max_hold_s: 600,
            decay_s: 300,
            ..Default::default()
        };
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
        assert!(sm
            .update_config(Some(5.0), None, None, Some(45), Some(100))
            .is_ok());
        assert_eq!(sm.current_hold_s, 45);
        assert!(sm
            .update_config(None, None, None, Some(150), Some(80))
            .is_err());
        assert!(sm
            .update_config(Some(f64::NAN), None, None, None, None)
            .is_err());
        assert!(sm.update_config(None, None, Some(0), None, None).is_err());
        // Previous valid state preserved after rejected updates.
        assert_eq!(sm.current_hold_s, 45);
    }

    #[test]
    fn margin_scaled_confirm_ticks_scales_with_improvement() {
        let cfg = AntiFlapConfig {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.10,
            confirm_ticks: 3,
            min_hold_s: 0,
            ..Default::default()
        };

        // margin = 9.0 = 3 * thr -> confirms in 1 tick.
        let mut s1 = AntiFlapState::new(cfg.clone());
        s1.commit_install(0, mk_path(&[1, 2], 30.0, 30.0, 100.0), false);
        assert!(matches!(
            s1.propose(
                1,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 3, 2], 21.0, 42.0, 100.0)),
                true,
                Some(30.0),
                Some(100.0),
                false
            ),
            Proposal::Install { .. }
        ));

        // margin = 4.5 = 1.5 * thr -> confirms in 2 ticks.
        let mut s2 = AntiFlapState::new(cfg.clone());
        s2.commit_install(0, mk_path(&[1, 2], 30.0, 30.0, 100.0), false);
        assert!(matches!(
            s2.propose(
                1,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 3, 2], 25.5, 51.0, 100.0)),
                true,
                Some(30.0),
                Some(100.0),
                false
            ),
            Proposal::NoChange
        ));
        assert!(matches!(
            s2.propose(
                2,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 3, 2], 25.5, 51.0, 100.0)),
                true,
                Some(30.0),
                Some(100.0),
                false
            ),
            Proposal::Install { .. }
        ));

        // margin = 3.0 = 1.0 * thr -> requires all 3 ticks (same confirm_gen never double counts).
        let mut s3 = AntiFlapState::new(cfg);
        s3.commit_install(0, mk_path(&[1, 2], 30.0, 30.0, 100.0), false);
        assert!(matches!(
            s3.propose_with_excursion(
                1,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 3, 2], 27.0, 54.0, 100.0)),
                true,
                Some(30.0),
                Some(100.0),
                false,
                None,
                Some(10)
            ),
            Proposal::NoChange
        ));
        assert!(matches!(
            s3.propose_with_excursion(
                1,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 3, 2], 27.0, 54.0, 100.0)),
                true,
                Some(30.0),
                Some(100.0),
                false,
                None,
                Some(10)
            ),
            Proposal::NoChange
        ));
        assert!(matches!(
            s3.propose_with_excursion(
                2,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 3, 2], 27.0, 54.0, 100.0)),
                true,
                Some(30.0),
                Some(100.0),
                false,
                None,
                Some(11)
            ),
            Proposal::NoChange
        ));
        assert!(matches!(
            s3.propose_with_excursion(
                3,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 3, 2], 27.0, 54.0, 100.0)),
                true,
                Some(30.0),
                Some(100.0),
                false,
                None,
                Some(12)
            ),
            Proposal::Install { .. }
        ));
    }

    #[test]
    fn severe_hold_override_is_opt_in_rate_limited_and_blocks_ping_pong() {
        let off_cfg = AntiFlapConfig {
            min_hold_s: 30,
            max_hold_s: 600,
            severe_hold_override: false,
            ..Default::default()
        };
        let mut off = AntiFlapState::new(off_cfg);
        off.commit_install(0, mk_path(&[1, 2], 20.0, 40.0, 100.0), false);
        off.commit_install(40, mk_path(&[1, 3, 2], 30.0, 60.0, 100.0), false);
        assert!(matches!(
            off.propose_with_excursion(
                45,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 4, 2], 35.0, 70.0, 100.0)),
                true,
                Some(110.0),
                Some(100.0),
                false,
                Some(80.0),
                Some(1)
            ),
            Proposal::NoChange
        ));

        let on_cfg = AntiFlapConfig {
            min_hold_s: 30,
            max_hold_s: 600,
            severe_hold_override: true,
            ..Default::default()
        };
        let mut on = AntiFlapState::new(on_cfg);
        on.commit_install(0, mk_path(&[1, 2], 20.0, 40.0, 100.0), false);
        on.commit_install(40, mk_path(&[1, 3, 2], 30.0, 60.0, 100.0), false);
        // Ping-pong back to prev_active_hops [1, 2] is blocked even under severe excursion.
        assert!(matches!(
            on.propose_with_excursion(
                45,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 2], 35.0, 70.0, 100.0)),
                true,
                Some(110.0),
                Some(100.0),
                false,
                Some(80.0),
                Some(1)
            ),
            Proposal::NoChange
        ));
        // Distinct path [1, 4, 2] overrides hold-down once.
        let p = on.propose_with_excursion(
            45,
            ObjectiveKind::MinLatency,
            Some(mk_path(&[1, 4, 2], 35.0, 70.0, 100.0)),
            true,
            Some(110.0),
            Some(100.0),
            false,
            Some(80.0),
            Some(2),
        );
        assert!(matches!(p, Proposal::Install { .. }));
        on.commit_install(45, mk_path(&[1, 4, 2], 35.0, 70.0, 100.0), false);
        // Second severe override inside max_hold_s (600 s) is blocked.
        assert!(matches!(
            on.propose_with_excursion(
                50,
                ObjectiveKind::MinLatency,
                Some(mk_path(&[1, 5, 2], 40.0, 80.0, 100.0)),
                true,
                Some(150.0),
                Some(100.0),
                false,
                Some(100.0),
                Some(3)
            ),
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
            sm.propose(
                20,
                ObjectiveKind::WidestPath,
                Some(cand.clone()),
                true,
                Some(20.0),
                Some(5.0),
                false
            ),
            Proposal::NoChange
        ));
        assert!(matches!(
            sm.propose(
                21,
                ObjectiveKind::WidestPath,
                Some(cand.clone()),
                true,
                Some(20.0),
                Some(5.0),
                false
            ),
            Proposal::NoChange
        ));
        assert!(matches!(
            sm.propose(
                22,
                ObjectiveKind::WidestPath,
                Some(cand),
                true,
                Some(20.0),
                Some(5.0),
                false
            ),
            Proposal::Install { .. }
        ));
    }

    #[test]
    fn confirm_set_alternating_candidates_install() {
        let cfg = AntiFlapConfig {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.0,
            confirm_ticks: 3,
            min_hold_s: 10,
            ..Default::default()
        };
        let mut sm = AntiFlapState::new(cfg);
        sm.commit_install(0, mk_path(&[1, 2], 50.0, 100.0, 100.0), false);
        let alt_a = mk_path(&[1, 3, 2], 45.0, 90.0, 100.0); // margin = 5 ms => req_confirms = 2..3 (ceil(3*3/5)=2)
                                                            // Use margin = 3.5 ms => ceil(3*3/3.5)=3 confirms required.
        let _ = alt_a;
        let cand_a = mk_path(&[1, 3, 2], 46.5, 93.0, 100.0);
        let cand_b = mk_path(&[1, 4, 2], 46.4, 92.8, 100.0);

        // Tick 1: cand_a -> persistence 1 < 3
        assert!(matches!(
            sm.propose_with_options(
                20,
                ObjectiveKind::MinLatency,
                Some(cand_a.clone()),
                true,
                Some(50.0),
                None,
                false,
                None,
                Some(1),
                0
            ),
            Proposal::NoChange
        ));
        // Tick 2: cand_b -> alternating candidate does NOT reset persistence (now 2 < 3)
        assert!(matches!(
            sm.propose_with_options(
                21,
                ObjectiveKind::MinLatency,
                Some(cand_b.clone()),
                true,
                Some(50.0),
                None,
                false,
                None,
                Some(2),
                0
            ),
            Proposal::NoChange
        ));
        assert_eq!(sm.confirm_set_len(), 2);
        assert_eq!(sm.persistence_count(), 2);
        // Tick 3: cand_a -> persistence hits 3 => installs current best (cand_a) and increments confirm_set_installs!
        let p = sm.propose_with_options(
            22,
            ObjectiveKind::MinLatency,
            Some(cand_a.clone()),
            true,
            Some(50.0),
            None,
            false,
            None,
            Some(3),
            0,
        );
        match p {
            Proposal::Install {
                path, is_failover, ..
            } => {
                assert_eq!(path.hops, cand_a.hops);
                assert!(!is_failover);
                sm.commit_install(22, path, is_failover);
            }
            other => panic!("expected Install, got {other:?}"),
        }
        assert_eq!(sm.confirm_set_installs, 1);
        assert_eq!(sm.confirm_set_len(), 0);
        assert_eq!(sm.persistence_count(), 0);
    }

    #[test]
    fn confirm_set_bounded_three() {
        let cfg = AntiFlapConfig {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.0,
            confirm_ticks: 6,
            min_hold_s: 10,
            ..Default::default()
        };
        let mut sm = AntiFlapState::new(cfg);
        sm.commit_install(0, mk_path(&[1, 2], 50.0, 100.0, 100.0), false);
        for (gen, mid) in [3u16, 4, 5, 6, 7].into_iter().enumerate() {
            let cand = mk_path(&[1, mid, 2], 46.8, 93.6, 100.0);
            let p = sm.propose_with_options(
                20 + gen as u64,
                ObjectiveKind::MinLatency,
                Some(cand),
                true,
                Some(50.0),
                None,
                false,
                None,
                Some(gen as u64 + 1),
                0,
            );
            assert!(matches!(p, Proposal::NoChange));
            assert!(sm.confirm_set_len() <= MAX_CONFIRM_SET);
        }
        assert_eq!(sm.confirm_set_len(), MAX_CONFIRM_SET);
    }

    #[test]
    fn never_installs_below_threshold() {
        let cfg = AntiFlapConfig {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.0,
            confirm_ticks: 4,
            min_hold_s: 10,
            ..Default::default()
        };
        let mut sm = AntiFlapState::new(cfg);
        sm.commit_install(0, mk_path(&[1, 2], 50.0, 100.0, 100.0), false);
        let cand_a = mk_path(&[1, 3, 2], 46.8, 93.6, 100.0);
        let cand_b = mk_path(&[1, 4, 2], 46.8, 93.6, 100.0);
        // Same gen polled repeatedly must NOT advance persistence.
        for _ in 0..5 {
            assert!(matches!(
                sm.propose_with_options(
                    20,
                    ObjectiveKind::MinLatency,
                    Some(cand_a.clone()),
                    true,
                    Some(50.0),
                    None,
                    false,
                    None,
                    Some(10),
                    0
                ),
                Proposal::NoChange
            ));
        }
        assert_eq!(sm.persistence_count(), 1);
        // 2nd and 3rd distinct gens stay below req_confirms=4.
        assert!(matches!(
            sm.propose_with_options(
                21,
                ObjectiveKind::MinLatency,
                Some(cand_b.clone()),
                true,
                Some(50.0),
                None,
                false,
                None,
                Some(11),
                0
            ),
            Proposal::NoChange
        ));
        assert!(matches!(
            sm.propose_with_options(
                22,
                ObjectiveKind::MinLatency,
                Some(cand_a.clone()),
                true,
                Some(50.0),
                None,
                false,
                None,
                Some(12),
                0
            ),
            Proposal::NoChange
        ));
        // Not-better tick clears confirm set completely.
        let not_better = mk_path(&[1, 3, 2], 49.0, 98.0, 100.0);
        assert!(matches!(
            sm.propose_with_options(
                23,
                ObjectiveKind::MinLatency,
                Some(not_better),
                true,
                Some(50.0),
                None,
                false,
                None,
                Some(13),
                0
            ),
            Proposal::NoChange
        ));
        assert_eq!(sm.persistence_count(), 0);
        assert_eq!(sm.confirm_set_len(), 0);
    }

    #[test]
    fn confirm_jitter_deterministic() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        // When no first hop is busy (u < 0.5), jitter is strictly 0.
        for tick in 0..16u64 {
            assert_eq!(confirm_jitter_bit(n1, 0, tick, false), 0);
        }
        // When busy (u >= 0.5), output is deterministic in {0, 1} and varies across nodes/ticks.
        let mut saw0 = false;
        let mut saw1 = false;
        for tick in 0..32u64 {
            let b1 = confirm_jitter_bit(n1, 0, tick, true);
            assert_eq!(b1, confirm_jitter_bit(n1, 0, tick, true));
            assert!(b1 <= 1);
            saw0 |= b1 == 0;
            saw1 |= b1 == 1;
        }
        assert!(
            saw0 && saw1,
            "confirm jitter must produce both 0 and 1 across ticks"
        );
        // Distinct nodes produce distinct sequences.
        let seq1: Vec<u32> = (0..16)
            .map(|t| confirm_jitter_bit(n1, 0, t, true))
            .collect();
        let seq2: Vec<u32> = (0..16)
            .map(|t| confirm_jitter_bit(n2, 0, t, true))
            .collect();
        assert_ne!(seq1, seq2);
    }

    #[test]
    fn h22_revertive_tie_break_returns_to_shorter_direct_without_flap() {
        let cfg = AntiFlapConfig {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.10,
            confirm_ticks: 3,
            min_hold_s: 30,
            max_hold_s: 600,
            ..Default::default()
        };
        let mut sm = AntiFlapState::new(cfg);
        let direct = mk_path(&[1, 2], 100.89, 201.8, 1000.0);
        let detour = mk_path(&[1, 3, 2], 100.98, 202.0, 1000.0);

        // Start on direct [1, 2], then failover to detour [1, 3, 2].
        sm.commit_install(0, direct.clone(), false);
        sm.commit_install(10, detour.clone(), true);

        // During hold-down (t=25 < 10+30), revertive tie-break MUST NOT fire.
        assert!(matches!(
            sm.propose_with_options(
                25,
                ObjectiveKind::MinLatency,
                Some(direct.clone()),
                true,
                Some(100.98),
                None,
                false,
                None,
                Some(1),
                0
            ),
            Proposal::NoChange
        ));

        // After hold-down expires (t >= 40), direct (100.89 ms) vs detour (100.98 ms) is well inside
        // the 10% RTT hysteresis (~20 ms), yet H22 reverts after confirm_ticks=3!
        assert!(matches!(
            sm.propose_with_options(
                40,
                ObjectiveKind::MinLatency,
                Some(direct.clone()),
                true,
                Some(100.98),
                None,
                false,
                None,
                Some(2),
                0
            ),
            Proposal::NoChange
        ));
        assert!(matches!(
            sm.propose_with_options(
                41,
                ObjectiveKind::MinLatency,
                Some(direct.clone()),
                true,
                Some(100.98),
                None,
                false,
                None,
                Some(3),
                0
            ),
            Proposal::NoChange
        ));
        let p = sm.propose_with_options(
            42,
            ObjectiveKind::MinLatency,
            Some(direct.clone()),
            true,
            Some(100.98),
            None,
            false,
            None,
            Some(4),
            0,
        );
        match p {
            Proposal::Install {
                path, is_failover, ..
            } => {
                assert_eq!(path.hops, direct.hops);
                assert!(!is_failover);
                sm.commit_install(42, path, is_failover);
            }
            other => panic!("expected H22 revertive Install, got {other:?}"),
        }

        // Once back on shorter direct [1, 2], detour [1, 3, 2] has MORE hops -> MUST NOT flap back!
        for t in 100..110u64 {
            assert!(matches!(
                sm.propose_with_options(
                    t,
                    ObjectiveKind::MinLatency,
                    Some(detour.clone()),
                    true,
                    Some(100.89),
                    None,
                    false,
                    None,
                    Some(t),
                    0
                ),
                Proposal::NoChange
            ));
        }

        // If direct is worse than detour by > 0.5 ms (e.g. 102.0 vs 100.98), H22 does NOT force revert.
        sm.commit_install(200, detour.clone(), true);
        let slow_direct = mk_path(&[1, 2], 102.0, 204.0, 1000.0);
        for t in 260..270u64 {
            assert!(matches!(
                sm.propose_with_options(
                    t,
                    ObjectiveKind::MinLatency,
                    Some(slow_direct.clone()),
                    true,
                    Some(100.98),
                    None,
                    false,
                    None,
                    Some(t),
                    0
                ),
                Proposal::NoChange
            ));
        }
    }

    /// Commits `chain` in order (bool = is_failover), then offers `cand` after hold-down at a cost
    /// inside the hysteresis margin. Returns the 1-based confirm tick that installed it, if any.
    fn h22_install_tick(chain: &[(&[u16], bool)], cand: &[u16]) -> Option<u64> {
        let mut sm = AntiFlapState::new(AntiFlapConfig {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.10,
            confirm_ticks: 3,
            min_hold_s: 30,
            max_hold_s: 600,
            ..Default::default()
        });
        for (i, (hops, is_failover)) in chain.iter().enumerate() {
            sm.commit_install(i as u64, mk_path(hops, 100.98, 202.0, 1000.0), *is_failover);
        }
        let cand = mk_path(cand, 100.89, 201.8, 1000.0);
        (1..=5u64).find(|&tick| {
            matches!(
                sm.propose_with_options(
                    1000 + tick,
                    ObjectiveKind::MinLatency,
                    Some(cand.clone()),
                    true,
                    Some(100.98),
                    None,
                    false,
                    None,
                    Some(tick),
                    0
                ),
                Proposal::Install { .. }
            )
        })
    }

    #[test]
    fn h22_anchor_survives_chained_failovers() {
        let chain: &[(&[u16], bool)] = &[(&[1, 2], false), (&[1, 3, 2], true), (&[1, 4, 2], true)];
        assert_eq!(h22_install_tick(chain, &[1, 2]), Some(3));
    }

    #[test]
    fn h22_anchor_survives_non_failover_hop() {
        let then_optimised: &[(&[u16], bool)] =
            &[(&[1, 2], false), (&[1, 3, 2], true), (&[1, 4, 5, 2], false)];
        assert_eq!(h22_install_tick(then_optimised, &[1, 2]), Some(3));
        let latency_detour_first: &[(&[u16], bool)] =
            &[(&[1, 2], false), (&[1, 3, 2], false), (&[1, 4, 2], true)];
        assert_eq!(h22_install_tick(latency_detour_first, &[1, 2]), Some(3));
    }

    #[test]
    fn h22_anchor_survives_equal_length_relay_swap() {
        let chain: &[(&[u16], bool)] = &[
            (&[1, 2], false),
            (&[1, 3, 2], true),
            (&[1, 4, 2], false),
            (&[1, 4, 5, 2], true),
        ];
        assert_eq!(h22_install_tick(chain, &[1, 2]), Some(3));
    }

    #[test]
    fn h22_still_reverts_to_immediately_previous_path() {
        let chain: &[(&[u16], bool)] =
            &[(&[1, 2], false), (&[1, 3, 2], false), (&[1, 3, 4, 2], true)];
        assert_eq!(h22_install_tick(chain, &[1, 3, 2]), Some(3));
    }

    #[test]
    fn h22_anchor_dropped_once_a_shorter_path_installs() {
        let chain: &[(&[u16], bool)] = &[
            (&[1, 3, 4, 2], false),
            (&[1, 2], false),
            (&[1, 5, 6, 7, 2], true),
        ];
        assert_eq!(h22_install_tick(chain, &[1, 3, 4, 2]), None);
        assert_eq!(h22_install_tick(chain, &[1, 2]), Some(3));
    }
}
