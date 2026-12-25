// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure, clock-injected origination rate-limiter with exponential backoff and urgent exemptions.
//!
//! Shared by `veerd` (`edge_lsa`, `edge_transport`, `edge_attr`) and simulated by
//! `veerctl estimate` so analytic rate predictions match runtime behavior identically.

/// Reason class for a candidate control-plane origination on a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginationTrigger {
    /// Periodic soft-state full refresh (never delayed; preserves W2 `gap <= lsa_ttl_s / 2`).
    Refresh,
    /// Urgent or consistency-critical event (down, delay jump, topology, attr_gen, MTU drop).
    /// Never delayed (preserves S2 fast failover and Flex-Algo consistency).
    Exempt,
    /// Routine telemetry delta (bounded by `min_ms..=max_ms` with exponential backoff).
    Delta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginationDecision {
    Send,
    Suppress,
}

impl OriginationDecision {
    #[inline]
    pub const fn should_send(self) -> bool {
        matches!(self, Self::Send)
    }
}

/// Pure, allocation-free origination rate-limiter driven by caller-supplied `now_ms`.
#[derive(Debug, Clone)]
pub struct OriginationLimiter {
    min_ms: u64,
    max_ms: u64,
    cur_ms: u64,
    last_tx_ms: Option<u64>,
    pub suppressed: u64,
}

impl OriginationLimiter {
    /// Creates a new limiter.
    /// - `min_ms == 0` disables rate-limiting (legacy v0.4.1 behavior, invariant C2).
    /// - `max_ms` is the ceiling for exponential backoff (typically `effective_lsa_refresh_s * 1000`).
    pub fn new(min_ms: u64, max_ms: u64) -> Self {
        let eff_max = max_ms.max(min_ms);
        Self {
            min_ms,
            max_ms: eff_max,
            cur_ms: min_ms,
            last_tx_ms: None,
            suppressed: 0,
        }
    }

    #[inline]
    pub fn current_interval_ms(&self) -> u64 {
        self.cur_ms
    }

    #[inline]
    pub fn min_interval_ms(&self) -> u64 {
        self.min_ms
    }

    #[inline]
    pub fn max_interval_ms(&self) -> u64 {
        self.max_ms
    }

    /// Evaluates whether a candidate origination at `now_ms` should transmit or be suppressed.
    pub fn poll(&mut self, now_ms: u64, trigger: OriginationTrigger) -> OriginationDecision {
        match trigger {
            OriginationTrigger::Refresh | OriginationTrigger::Exempt => {
                self.last_tx_ms = Some(now_ms);
                OriginationDecision::Send
            }
            OriginationTrigger::Delta => {
                if self.min_ms == 0 {
                    self.last_tx_ms = Some(now_ms);
                    return OriginationDecision::Send;
                }
                match self.last_tx_ms {
                    None => {
                        self.last_tx_ms = Some(now_ms);
                        self.cur_ms = self.min_ms;
                        OriginationDecision::Send
                    }
                    Some(last) => {
                        let elapsed = now_ms.saturating_sub(last);
                        if elapsed >= self.cur_ms {
                            if elapsed < self.cur_ms.saturating_mul(2) {
                                self.cur_ms = self.cur_ms.saturating_mul(2).min(self.max_ms);
                            } else {
                                self.cur_ms = self.min_ms;
                            }
                            self.last_tx_ms = Some(now_ms);
                            OriginationDecision::Send
                        } else {
                            self.suppressed = self.suppressed.saturating_add(1);
                            OriginationDecision::Suppress
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_enforces_rate_bound_backoff_and_exemptions() {
        let mut lim = OriginationLimiter::new(2000, 4000);
        // First delta transmits immediately.
        assert_eq!(
            lim.poll(1000, OriginationTrigger::Delta),
            OriginationDecision::Send
        );
        assert_eq!(lim.current_interval_ms(), 2000);

        // 1 s later: suppressed.
        assert_eq!(
            lim.poll(2000, OriginationTrigger::Delta),
            OriginationDecision::Suppress
        );
        assert_eq!(lim.suppressed, 1);

        // 2 s later: allowed, backs off to 4000 ms under sustained churn.
        assert_eq!(
            lim.poll(3000, OriginationTrigger::Delta),
            OriginationDecision::Send
        );
        assert_eq!(lim.current_interval_ms(), 4000);

        // Next 3 ticks suppressed under 4000 ms backoff.
        assert_eq!(
            lim.poll(4000, OriginationTrigger::Delta),
            OriginationDecision::Suppress
        );
        assert_eq!(
            lim.poll(5000, OriginationTrigger::Delta),
            OriginationDecision::Suppress
        );
        assert_eq!(
            lim.poll(6000, OriginationTrigger::Delta),
            OriginationDecision::Suppress
        );
        // Refresh at 7000 ms ALWAYS sends (W2).
        assert_eq!(
            lim.poll(7000, OriginationTrigger::Refresh),
            OriginationDecision::Send
        );

        // Exempt 100 ms later ALWAYS sends immediately (S2).
        assert_eq!(
            lim.poll(7100, OriginationTrigger::Exempt),
            OriginationDecision::Send
        );

        // After quiet period >= 2*cur_ms (8 s), backoff resets to min_ms (2000).
        assert_eq!(
            lim.poll(16_000, OriginationTrigger::Delta),
            OriginationDecision::Send
        );
        assert_eq!(lim.current_interval_ms(), 2000);
    }

    #[test]
    fn limiter_property_sustained_churn_never_exceeds_rate_or_refresh_gap() {
        let min_ms = 2000u64;
        let refresh_ms = 4000u64;
        let mut lim = OriginationLimiter::new(min_ms, refresh_ms);
        let mut last_send_ms = 0u64;
        let mut delta_sends = 0u64;
        let mut total_sends = 0u64;
        for sec in 1u64..=3600 {
            let now_ms = sec * 1000;
            let trig = if now_ms - last_send_ms >= refresh_ms {
                OriginationTrigger::Refresh
            } else {
                OriginationTrigger::Delta
            };
            if lim.poll(now_ms, trig).should_send() {
                if total_sends > 0 {
                    assert!(
                        now_ms - last_send_ms <= refresh_ms,
                        "W2 violated: gap {} > {refresh_ms}",
                        now_ms - last_send_ms
                    );
                }
                if trig == OriginationTrigger::Delta {
                    delta_sends += 1;
                }
                total_sends += 1;
                last_send_ms = now_ms;
            }
        }
        // Under sustained 1 Hz churn with min=2s, max=4s, rate is bounded <= 1/I_min (0.5 Hz).
        assert!(delta_sends <= 1800, "delta_sends={delta_sends}");
        assert!(total_sends <= 1800, "total_sends={total_sends}");
        assert!(lim.suppressed > 1800);
    }

    #[test]
    fn limiter_zero_disables_damping_legacy_mode() {
        let mut lim = OriginationLimiter::new(0, 4000);
        for sec in 1..=10u64 {
            assert_eq!(
                lim.poll(sec * 1000, OriginationTrigger::Delta),
                OriginationDecision::Send
            );
        }
        assert_eq!(lim.suppressed, 0);
    }
}
