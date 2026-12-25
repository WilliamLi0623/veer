// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared control-plane window, quantization, and relay-health constants.
//!
//! Centralizing these constants in `te-common` ensures `te-probe`, `veerd`,
//! and `veerctl` (`doctor` / `estimate`) can never drift apart.

/// Sliding sample count for short-window packet loss estimation (10 s at 10 pps).
pub const SHORT_LOSS_WINDOW_PKTS: usize = 100;
/// Sliding sample count for long-window packet loss estimation (100 s at 10 pps).
pub const LONG_LOSS_WINDOW_PKTS: usize = 1000;

/// Quantization step of `loss_short_ppm` when the short window is full (`1e6 / 100`).
pub const SHORT_LOSS_STEP_PPM: u32 = 10_000;
/// Quantization step of `loss_long_ppm` when the long window is full (`1e6 / 1000`).
pub const LONG_LOSS_STEP_PPM: u32 = 1_000;

/// Dequantized short-window loss delta threshold (3 sample steps) so single-probe drops
/// and their 10 s window slide-outs never trigger full LSA / MsgType 9 originations.
pub const LOSS_SHORT_DELTA_PPM: u32 = 3 * SHORT_LOSS_STEP_PPM;
/// Dequantized long-window loss delta threshold (5 sample steps).
pub const LOSS_LONG_DELTA_PPM: u32 = 5 * LONG_LOSS_STEP_PPM;

/// Short-window loss threshold (`10%`) above which `RelayView` treats a directed edge
/// as `Unhealthy` and falls back to blind relay for reliability.
pub const RELAY_LOSSY_PPM: u32 = 100_000;

/// Largest baseline drift slope (500 ppm) that is advertised or extrapolated. Real oscillator
/// drift is far below this, so a faster change is a step in the offset and must not be projected
/// forward.
pub const MAX_BASELINE_SLOPE_NS_PER_S: i32 = 500_000;

/// The drift slope to advertise or extrapolate with, for origin and receiver alike. More than
/// 5 % beyond the limit it is a step in the offset and predicts nothing: a node up to `v0.8.0`
/// advertises such a slope, bounded by `i32` only. Within 5 % it is a pair at the limit whose
/// sampling interval was counted in whole seconds, and counts as the limit.
#[inline]
pub fn usable_drift_slope(slope_ns_per_s: i32) -> i32 {
    let max = MAX_BASELINE_SLOPE_NS_PER_S;
    if slope_ns_per_s.unsigned_abs() > (max + max / 20) as u32 {
        0
    } else {
        slope_ns_per_s.clamp(-max, max)
    }
}
