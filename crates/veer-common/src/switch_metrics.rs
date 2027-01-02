// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-cardinality switch timing histograms shared by the daemon and scale model.

use crate::policy::TeEvent;

/// Upper bounds for switch timing buckets, in seconds. The Prometheus renderer adds `+Inf`.
pub const SWITCH_TIMING_BUCKETS_SECONDS: [f64; 12] = [
    0.001, 0.005, 0.010, 0.025, 0.050, 0.100, 0.250, 0.500, 1.000, 2.500, 5.000, 10.000,
];
pub const SWITCH_TIMING_BUCKET_LABELS: [&str; 12] = [
    "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10",
];

/// A cumulative-at-observe-time histogram with fixed buckets and no labels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SwitchTimingHistogram {
    pub buckets: [u64; SWITCH_TIMING_BUCKETS_SECONDS.len()],
    pub count: u64,
    pub sum_seconds: f64,
}

impl Default for SwitchTimingHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; SWITCH_TIMING_BUCKETS_SECONDS.len()],
            count: 0,
            sum_seconds: 0.0,
        }
    }
}

impl SwitchTimingHistogram {
    pub fn observe_millis(&mut self, millis: f64) {
        if !millis.is_finite() || millis < 0.0 {
            return;
        }
        let seconds = millis / 1000.0;
        self.count = self.count.saturating_add(1);
        self.sum_seconds += seconds;
        for (idx, bound) in SWITCH_TIMING_BUCKETS_SECONDS.iter().enumerate() {
            if seconds <= *bound {
                self.buckets[idx] = self.buckets[idx].saturating_add(1);
            }
        }
    }
}

/// Timing observations for all committed route-switch events seen by this daemon.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SwitchTimingHistograms {
    pub install: SwitchTimingHistogram,
    pub detection: SwitchTimingHistogram,
}

impl SwitchTimingHistograms {
    pub fn observe_event(&mut self, event: &TeEvent) {
        if let Some(millis) = event.install_ms {
            self.install.observe_millis(millis);
        }
        if let Some(millis) = event.detection_ms {
            self.detection.observe_millis(millis);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_histogram_records_cumulative_buckets() {
        let mut h = SwitchTimingHistogram::default();
        h.observe_millis(4.0);
        assert_eq!(h.count, 1);
        assert_eq!(h.sum_seconds, 0.004);
        assert_eq!(h.buckets[0], 0);
        assert_eq!(h.buckets[1], 1);
        assert_eq!(h.buckets[2], 1);
        assert_eq!(h.buckets[11], 1);
    }

    #[test]
    fn switch_histogram_rejects_nonfinite_and_tracks_inf_overflow() {
        let mut h = SwitchTimingHistogram::default();
        h.observe_millis(-1.0);
        h.observe_millis(f64::NAN);
        h.observe_millis(f64::INFINITY);
        assert_eq!(h.count, 0);
        h.observe_millis(10_001.0);
        assert_eq!(h.count, 1);
        assert!(h.buckets.iter().all(|&n| n == 0));
    }
}
