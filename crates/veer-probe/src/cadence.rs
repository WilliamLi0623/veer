// SPDX-License-Identifier: MIT OR Apache-2.0
//! Probe cadence rules shared by the daemon and the clock harness, so that what the harness
//! measures is what the daemon runs.

use crate::stats::AdaptiveProbeLadder;

/// Silent-probe timeout threshold in nanoseconds: 3 full missed intervals plus a half-interval
/// arrival-jitter margin (minimum 300 ms), so 2 consecutive random packet drops at 100 ms probe
/// cadence never trigger spurious LINK_DOWN urgent LSA storms.
#[inline]
pub fn compute_probe_silent_thr_ns(probe_interval_ms: u64) -> i64 {
    let ms = probe_interval_ms
        .saturating_mul(3)
        .saturating_add(probe_interval_ms / 2)
        .max(300);
    ms.saturating_mul(1_000_000) as i64
}

/// Moves one transport's ladder forward by one probe tick. Loss or a down link restarts the
/// post-recovery hold; otherwise the pin conditions and the cap decide.
pub fn step_ladder(
    ladder: &mut AdaptiveProbeLadder,
    now_ms: u64,
    peer_adaptive: bool,
    loss_or_down: bool,
    pinned: bool,
    cap_k: u8,
) {
    if loss_or_down {
        ladder.pin_after_recovery(now_ms);
    } else {
        ladder.update_with_max_k(now_ms, peer_adaptive, pinned, cap_k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_threshold_is_three_and_a_half_intervals_with_a_floor() {
        for (interval_ms, thr_ms) in [(50, 300), (100, 350), (200, 700), (400, 1400), (800, 2800)] {
            assert_eq!(compute_probe_silent_thr_ns(interval_ms), thr_ms * 1_000_000);
        }
    }

    #[test]
    fn step_ladder_pins_after_loss_and_otherwise_climbs_up_to_the_cap() {
        let mut ladder = AdaptiveProbeLadder::new(100);
        step_ladder(&mut ladder, 1_000, true, false, false, 1);
        step_ladder(&mut ladder, 61_000, true, false, false, 1);
        step_ladder(&mut ladder, 600_000, true, false, false, 1);
        assert_eq!(ladder.k(), 1);

        // Loss pins for 60 s even though no other pin condition holds.
        step_ladder(&mut ladder, 601_000, true, true, false, 3);
        assert_eq!(ladder.k(), 0);
        step_ladder(&mut ladder, 660_000, true, false, false, 3);
        assert_eq!(ladder.k(), 0);

        // A plain pin, or a peer without the capability, only holds while it lasts.
        let mut ladder = AdaptiveProbeLadder::new(100);
        step_ladder(&mut ladder, 1_000, true, false, false, 3);
        step_ladder(&mut ladder, 61_000, true, false, false, 3);
        step_ladder(&mut ladder, 62_000, true, false, true, 3);
        assert_eq!(ladder.k(), 0);
        step_ladder(&mut ladder, 122_000, false, false, false, 3);
        assert_eq!(ladder.k(), 0);
    }
}
