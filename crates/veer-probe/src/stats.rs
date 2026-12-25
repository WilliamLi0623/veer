use std::collections::VecDeque;

const SHORT_LOSS_WINDOW: usize = veer_common::limits::SHORT_LOSS_WINDOW_PKTS;
const LONG_LOSS_WINDOW: usize = veer_common::limits::LONG_LOSS_WINDOW_PKTS;
const BASELINE_BUCKET_NS: i64 = 60 * 1_000_000_000; // 60s buckets
const BASELINE_BUCKETS: usize = 1440; // 24-hour quiet lower-envelope horizon
const MAX_OUTLIER_DROP_NS: i64 = 50_000_000; // reject sudden -50ms single-sample downward glitch
const BASELINE_EXCURSION_NS: i64 = 3_000_000; // hold buckets >3ms above quiet fit out of slope fitting
const MAX_CLOCK_DRIFT_NS_PER_S: f64 = 500_000.0; // +-500 ppm clamp

/// 64-bit sliding anti-replay window for strictly monotonic u64 sequence numbers.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Returns true if `seq` is accepted (fresh and unseen), false if duplicate or too old.
    pub fn check_and_record(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.highest {
            let diff = seq - self.highest;
            if diff >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << diff) | 1;
            }
            self.highest = seq;
            return true;
        }
        let diff = self.highest - seq;
        if diff >= 64 {
            return false;
        }
        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }
}

#[derive(Debug, Clone, Copy)]
struct MinBucket {
    sample_ns: i64,
    min_val_ns: i64,
}

impl MinBucket {
    #[inline]
    const fn bucket_id(self) -> i64 {
        self.sample_ns / BASELINE_BUCKET_NS
    }
}

/// 24-hour rolling minimum lower-envelope window with exact sample-timestamp linear skew
/// regression (eliminating the 30 s * drift bucket-quantization bias) and excursion gating
/// so sustained path delay steps do not contaminate the quiet clock-drift fit.
///
/// NOTE: Without an external clock reference, static one-way asymmetry is fundamentally
/// unidentifiable; this baseline assumes baseline symmetry across each bidirectional pair.
/// Same-source/same-dest path differences and directed cycle sums remain strictly invariant.
#[derive(Debug, Clone)]
struct BaselineWindow {
    buckets: VecDeque<MinBucket>,
    anchor_t_ns: Option<i64>,
    anchor_val: i64,
    pending_outlier: Option<(i64, u8)>,
    in_excursion: bool,
    excursion_since_ns: Option<i64>,
    // P0-6: Cached robust lower-envelope fit `(t0_ns, v0_ns, slope_ns_per_s, min_intercept_ns)`.
    cached_fit: Option<(i64, i64, f64, f64)>,
    dirty: bool,
}

impl BaselineWindow {
    fn new() -> Self {
        Self {
            buckets: VecDeque::with_capacity(64),
            anchor_t_ns: None,
            anchor_val: 0,
            pending_outlier: None,
            in_excursion: false,
            excursion_since_ns: None,
            cached_fit: None,
            dirty: false,
        }
    }

    fn reset(&mut self) {
        self.buckets.clear();
        self.anchor_t_ns = None;
        self.anchor_val = 0;
        self.pending_outlier = None;
        self.in_excursion = false;
        self.excursion_since_ns = None;
        self.cached_fit = None;
        self.dirty = false;
    }

    fn record(&mut self, now_ns: i64, raw_offset_ns: i64) {
        let bucket = now_ns / BASELINE_BUCKET_NS;
        let est_opt = self.estimate_at_cached(now_ns);
        if let Some(est) = est_opt {
            // Reject isolated downward glitch > 50 ms unless confirmed by 3 consecutive samples.
            if raw_offset_ns < est.saturating_sub(MAX_OUTLIER_DROP_NS) {
                match self.pending_outlier {
                    Some((_v, cnt)) if cnt + 1 >= 3 => {
                        self.reset();
                    }
                    Some((_, cnt)) => {
                        self.pending_outlier = Some((raw_offset_ns, cnt + 1));
                        return;
                    }
                    None => {
                        self.pending_outlier = Some((raw_offset_ns, 1));
                        return;
                    }
                }
            } else {
                self.pending_outlier = None;
            }
        }

        // Always evict buckets older than the 24-hour rolling horizon before checking excursions.
        let mut evicted = false;
        while let Some(front) = self.buckets.front() {
            if bucket - front.bucket_id() >= BASELINE_BUCKETS as i64 {
                self.buckets.pop_front();
                evicted = true;
            } else {
                break;
            }
        }
        if evicted {
            self.dirty = true;
            if self.buckets.is_empty() {
                self.anchor_t_ns = None;
                self.in_excursion = false;
                self.excursion_since_ns = None;
                self.cached_fit = None;
            }
        }

        if self.anchor_t_ns.is_none() {
            self.anchor_t_ns = Some(now_ns);
            self.anchor_val = raw_offset_ns;
        }
        if let Some(last) = self.buckets.back_mut() {
            if last.bucket_id() == bucket {
                if raw_offset_ns < last.min_val_ns {
                    last.min_val_ns = raw_offset_ns;
                    last.sample_ns = now_ns;
                    self.in_excursion = false;
                    self.excursion_since_ns = None;
                    self.dirty = true;
                }
                return;
            }
        }
        // Change-point excursion gate: keep sustained upward steps out of the quiet fit,
        // but re-anchor after the full 24h rolling horizon so permanent shifts converge cleanly.
        if self.buckets.len() >= 4 {
            if let Some(est) = self.estimate_at_cached(now_ns) {
                let above_fit = raw_offset_ns.saturating_sub(est) > BASELINE_EXCURSION_NS;
                let jumped_from_prev = self.buckets.back().is_some_and(|prev| {
                    raw_offset_ns.saturating_sub(prev.min_val_ns) > BASELINE_EXCURSION_NS
                });
                if above_fit && (self.in_excursion || jumped_from_prev) {
                    let since = *self.excursion_since_ns.get_or_insert(now_ns);
                    let horizon_ns = BASELINE_BUCKETS as i64 * BASELINE_BUCKET_NS;
                    if now_ns.saturating_sub(since) >= horizon_ns {
                        self.reset();
                        self.anchor_t_ns = Some(now_ns);
                        self.anchor_val = raw_offset_ns;
                    } else {
                        self.in_excursion = true;
                        return;
                    }
                } else {
                    self.in_excursion = false;
                    self.excursion_since_ns = None;
                }
            }
        }
        // O4: Evict before pushing and grow with `reserve_exact` capped at `BASELINE_BUCKETS`
        // (1,440) so VecDeque never doubles from 1024 to 2048 (halving 24h aged heap per edge).
        while self.buckets.len() >= BASELINE_BUCKETS {
            self.buckets.pop_front();
        }
        if self.buckets.len() == self.buckets.capacity() {
            let cur_cap = self.buckets.capacity().max(64);
            let target_cap = (cur_cap.saturating_mul(2)).min(BASELINE_BUCKETS);
            let extra = target_cap.saturating_sub(self.buckets.len()).max(1);
            self.buckets.reserve_exact(extra);
        }
        self.buckets.push_back(MinBucket {
            sample_ns: now_ns,
            min_val_ns: raw_offset_ns,
        });
        self.dirty = true;
    }

    fn recompute_fit(&self) -> Option<(i64, i64, f64, f64)> {
        if self.buckets.len() < 4 {
            return None;
        }
        let t0 = self.anchor_t_ns?;
        let v0 = self.anchor_val;
        std::thread_local! {
            static FIT_SCRATCH: std::cell::RefCell<Vec<(f64, f64, f64)>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }
        FIT_SCRATCH.with(|cell| {
            let mut resids = cell.borrow_mut();
            resids.clear();
            let n = self.buckets.len();
            if resids.capacity() < n {
                resids.reserve_exact(n);
            }
            for b in &self.buckets {
                resids.push((
                    (b.sample_ns - t0) as f64 / 1e9,
                    (b.min_val_ns - v0) as f64,
                    0.0,
                ));
            }
            let mean_x = resids.iter().map(|(x, _, _)| *x).sum::<f64>() / n as f64;
            let mean_y = resids.iter().map(|(_, y, _)| *y).sum::<f64>() / n as f64;
            let var_x = resids
                .iter()
                .map(|(x, _, _)| (x - mean_x).powi(2))
                .sum::<f64>();
            let slope = if var_x > 1e-6 {
                let cov = resids
                    .iter()
                    .map(|(x, y, _)| (x - mean_x) * (y - mean_y))
                    .sum::<f64>();
                cov / var_x
            } else {
                0.0
            };
            for (x, y, r) in resids.iter_mut() {
                *r = *y - (mean_y + slope * (*x - mean_x));
            }
            resids.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
            let keep = (resids.len() / 2).max(2);
            let lower = &resids[..keep];
            let lx = lower.iter().map(|(x, _, _)| *x).sum::<f64>() / lower.len() as f64;
            let ly = lower.iter().map(|(_, y, _)| *y).sum::<f64>() / lower.len() as f64;
            let lvar = lower.iter().map(|(x, _, _)| (x - lx).powi(2)).sum::<f64>();
            let lslope = if lvar > 1e-6 {
                let lcov = lower
                    .iter()
                    .map(|(x, y, _)| (x - lx) * (y - ly))
                    .sum::<f64>();
                (lcov / lvar).clamp(-MAX_CLOCK_DRIFT_NS_PER_S, MAX_CLOCK_DRIFT_NS_PER_S)
            } else {
                0.0
            };
            let min_intercept = lower
                .iter()
                .map(|(x, y, _)| y - lslope * x)
                .fold(f64::INFINITY, f64::min);
            Some((t0, v0, lslope, min_intercept))
        })
    }

    fn eval_fit(fit: (i64, i64, f64, f64), now_ns: i64) -> i64 {
        let (t0, v0, lslope, min_intercept) = fit;
        let dt_s = (now_ns - t0) as f64 / 1e9;
        v0.saturating_add((min_intercept + lslope * dt_s).round() as i64)
    }

    fn estimate_at_cached(&mut self, now_ns: i64) -> Option<i64> {
        if self.buckets.is_empty() {
            return None;
        }
        if self.buckets.len() < 4 {
            return self.buckets.iter().map(|b| b.min_val_ns).min();
        }
        if self.dirty || self.cached_fit.is_none() {
            self.cached_fit = self.recompute_fit();
            self.dirty = false;
        }
        self.cached_fit.map(|f| Self::eval_fit(f, now_ns))
    }

    #[inline]
    fn cached_slope_ns_per_s(&self) -> f64 {
        self.cached_fit.map(|(_, _, s, _)| s).unwrap_or(0.0)
    }

    /// Estimates the lower-envelope baseline offset at `now_ns` (uses cached fit when clean).
    fn estimate_at(&self, now_ns: i64) -> Option<i64> {
        if self.buckets.is_empty() {
            return None;
        }
        if self.buckets.len() < 4 {
            return self.buckets.iter().map(|b| b.min_val_ns).min();
        }
        if !self.dirty {
            if let Some(fit) = self.cached_fit {
                return Some(Self::eval_fit(fit, now_ns));
            }
        }
        self.recompute_fit().map(|f| Self::eval_fit(f, now_ns))
    }
}

/// P2-8: Compact fixed-size bitmap ring tracker (O(1) push, O(1) OOO recovery, O(1) ratio).
/// Long window (1000 bits) takes 128 B instead of ~16 KB `VecDeque<(u64, bool)>`.
#[derive(Debug, Clone)]
struct BitRing<const WORDS: usize> {
    bits: [u64; WORDS], // 1 = received, 0 = lost
    cap: usize,
    head: usize, // next write slot
    len: usize,
    lost: usize,
    head_seq: Option<u64>,
}

impl<const WORDS: usize> BitRing<WORDS> {
    fn new(cap: usize) -> Self {
        assert!(cap <= WORDS * 64);
        Self {
            bits: [0u64; WORDS],
            cap,
            head: 0,
            len: 0,
            lost: 0,
            head_seq: None,
        }
    }

    fn reset(&mut self) {
        self.bits = [0u64; WORDS];
        self.head = 0;
        self.len = 0;
        self.lost = 0;
        self.head_seq = None;
    }

    #[inline]
    fn get_bit(&self, idx: usize) -> bool {
        (self.bits[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn set_bit(&mut self, idx: usize, val: bool) {
        let mask = 1u64 << (idx & 63);
        if val {
            self.bits[idx >> 6] |= mask;
        } else {
            self.bits[idx >> 6] &= !mask;
        }
    }

    fn push(&mut self, seq: u64, received: bool) {
        if self.len == self.cap {
            let old = self.get_bit(self.head);
            if !old {
                self.lost -= 1;
            }
        } else {
            self.len += 1;
        }
        self.set_bit(self.head, received);
        if !received {
            self.lost += 1;
        }
        self.head = (self.head + 1) % self.cap;
        self.head_seq = Some(seq);
    }

    fn mark_received_ooo(&mut self, seq: u64) {
        let Some(latest) = self.head_seq else {
            return;
        };
        if seq > latest {
            return;
        }
        let age = latest - seq;
        if age as usize >= self.len {
            return;
        }
        let idx = (self.head + self.cap - 1 - age as usize) % self.cap;
        if !self.get_bit(idx) {
            self.set_bit(idx, true);
            self.lost -= 1;
        }
    }

    /// Number of lost slots among the newest `n`.
    fn lost_in_last(&self, n: usize) -> usize {
        (1..=n.min(self.len))
            .filter(|back| !self.get_bit((self.head + self.cap - back) % self.cap))
            .count()
    }

    #[inline]
    fn ratio(&self) -> f64 {
        if self.len == 0 {
            0.0
        } else {
            self.lost as f64 / self.len as f64
        }
    }
}

/// Out-of-order-aware, time-advancing loss tracker over 100-pkt and 1000-pkt bitmap rings.
#[derive(Debug, Clone)]
struct LossWindow {
    /// Head of the rings. Silent ticks move it past sequence numbers nothing was received for.
    last_seq: Option<u64>,
    /// Highest sequence number actually received.
    real_high: Option<u64>,
    short_ring: BitRing<2>, // 100 slots = 16 B
    long_ring: BitRing<16>, // 1000 slots = 128 B
}

impl Default for LossWindow {
    fn default() -> Self {
        Self {
            last_seq: None,
            real_high: None,
            short_ring: BitRing::new(SHORT_LOSS_WINDOW),
            long_ring: BitRing::new(LONG_LOSS_WINDOW),
        }
    }
}

impl LossWindow {
    fn reset(&mut self) {
        self.last_seq = None;
        self.real_high = None;
        self.short_ring.reset();
        self.long_ring.reset();
    }

    fn push(&mut self, seq: u64, received: bool) {
        self.short_ring.push(seq, received);
        self.long_ring.push(seq, received);
    }

    fn record_seq(&mut self, seq: u64) {
        // A sender only counts probes it really sent, so after an outage on its side (paused VM,
        // interface down) it resumes far behind the slots the silent ticks filled in. Those
        // sequence numbers were never sent: kept, they would hide every new probe as too old and
        // hold the loss at 100% for about as long as the outage lasted.
        if let (Some(high), Some(head)) = (self.real_high, self.last_seq) {
            if seq > high && head >= seq.saturating_add(SHORT_LOSS_WINDOW as u64) {
                if seq - high <= SHORT_LOSS_WINDOW as u64 {
                    self.reset();
                } else {
                    // The sender kept sending through the gap, only slower than the silent ticks
                    // assumed, so the losses are real. Keep them and move the head back to it.
                    self.push(seq, true);
                    self.last_seq = Some(seq);
                }
            }
        }
        self.real_high = self.real_high.max(Some(seq));
        match self.last_seq {
            None => {
                self.push(seq, true);
                self.last_seq = Some(seq);
            }
            Some(prev) if seq > prev => {
                let gap = (seq - prev - 1).min(LONG_LOSS_WINDOW as u64);
                let start = seq - gap;
                for missing in start..seq {
                    self.push(missing, false);
                }
                self.push(seq, true);
                self.last_seq = Some(seq);
            }
            Some(_prev) => {
                // O(1) out-of-order recovery: flip previously assumed loss bit back to received.
                self.short_ring.mark_received_ooo(seq);
                self.long_ring.mark_received_ooo(seq);
            }
        }
    }

    /// Advances loss slots when no packet arrived during an entire tick (blackhole detection).
    fn advance_missed(&mut self, count: usize) {
        let Some(prev) = self.last_seq else {
            return;
        };
        let n = count.min(SHORT_LOSS_WINDOW);
        for i in 1..=n as u64 {
            self.push(prev + i, false);
        }
        self.last_seq = Some(prev + n as u64);
    }

    #[inline]
    fn short_ratio(&self) -> f64 {
        self.short_ring.ratio()
    }

    #[inline]
    fn long_ratio(&self) -> f64 {
        self.long_ring.ratio()
    }
}

/// P0-6: Fixed-size direct-mapped ring recording local TX timestamps (O(1), zero heap alloc).
#[derive(Debug, Clone)]
struct TxHistory {
    slots: [(u64, i64); 128], // (seq, tx_mono_raw_ns)
}

impl TxHistory {
    fn new() -> Self {
        Self {
            slots: [(0, 0); 128],
        }
    }

    #[inline]
    fn record(&mut self, seq: u64, tx_ns: i64) {
        self.slots[(seq as usize) & 127] = (seq, tx_ns);
    }

    #[inline]
    fn lookup(&self, seq: u64) -> Option<i64> {
        if seq == 0 {
            return None;
        }
        let (s, ts) = self.slots[(seq as usize) & 127];
        if s == seq {
            Some(ts)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct EdgeSnapshot {
    pub peer_epoch: u64,
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    pub p95_offset_ns: i64,
    pub jitter_ms: f64,
    pub loss_short: f64,
    pub loss_long: f64,
    #[allow(dead_code)]
    pub rx_count: u64,
    pub last_rx_ns: i64,
    #[allow(dead_code)]
    pub last_seq: u64,
    pub link_down: bool,
    pub indep_rtt_ns: Option<i64>,
}

/// H17 (`v0.6.0`) + W5 #3 (`v0.7.0`): Per-adjacency adaptive probe cadence sender ladder
/// (`k in 0..=3`, interval = `base * 2^k <= 1000 ms`; promotes after `60 s / 120 s / 600 s`
/// quiet scaled by `2^min(pin_flaps, 3)` when pin-to-unpin transitions occur within 600 s;
/// immediately returns to `k = 0` on any trigger or pin condition).
///
/// The peer learns a new `k` only from a probe, and until then waits for the old interval. So the
/// first [`ANNOUNCE_PROBES`] probes after a promotion keep the previous spacing.
#[derive(Debug, Clone, Copy)]
pub struct AdaptiveProbeLadder {
    base_interval_ms: u64,
    k: u8,
    quiet_since_ms: u64,
    pin_until_ms: u64,
    last_tx_ms: u64,
    was_pinned: bool,
    pin_flaps: u8,
    last_flap_ms: u64,
    pin_flaps_total: u64,
    announce_left: u8,
}

/// Probes that carry a new, longer cadence before the sender stretches to it. With three, a silent
/// verdict during a promotion takes as many consecutive losses as at a steady cadence.
const ANNOUNCE_PROBES: u8 = 3;

impl AdaptiveProbeLadder {
    pub fn new(base_interval_ms: u64) -> Self {
        Self {
            base_interval_ms: base_interval_ms.max(10),
            k: 0,
            quiet_since_ms: 0,
            pin_until_ms: 0,
            last_tx_ms: 0,
            was_pinned: false,
            pin_flaps: 0,
            last_flap_ms: 0,
            pin_flaps_total: 0,
            announce_left: 0,
        }
    }

    #[inline]
    pub fn k(&self) -> u8 {
        self.k
    }

    #[inline]
    pub fn pin_flaps(&self) -> u8 {
        self.pin_flaps
    }

    #[inline]
    pub fn pin_flaps_total(&self) -> u64 {
        self.pin_flaps_total
    }

    /// Maximum ladder step `k in 0..=3` such that `base_interval_ms * 2^k <= 1000 ms`.
    #[inline]
    pub fn max_k(&self) -> u8 {
        let mut best = 0u8;
        for cand in 1u8..=3 {
            if self.base_interval_ms.saturating_mul(1u64 << cand) <= 1000 {
                best = cand;
            }
        }
        best
    }

    #[inline]
    pub fn current_interval_ms(&self) -> u64 {
        self.interval_ms_at(self.k)
    }

    #[inline]
    fn interval_ms_at(&self, k: u8) -> u64 {
        if k == 0 {
            self.base_interval_ms
        } else {
            self.base_interval_ms.saturating_mul(1u64 << k).min(1000)
        }
    }

    /// Pins this adjacency to `k = 0` for 60 s following link recovery (`H17`).
    pub fn pin_after_recovery(&mut self, now_ms: u64) {
        self.k = 0;
        self.quiet_since_ms = now_ms;
        self.pin_until_ms = now_ms.saturating_add(60_000);
        self.was_pinned = true;
        self.announce_left = 0;
    }

    /// Returns the ladder to the base cadence at once and restarts its quiet time. This is not a
    /// pin: the post-recovery hold and the flap backoff stay as they were.
    pub fn hold_at_base(&mut self, now_ms: u64) {
        self.k = 0;
        self.quiet_since_ms = now_ms;
        self.announce_left = 0;
    }

    /// Advances or resets the ladder at monotonic time `now_ms` with default `cap_k = 3`.
    pub fn update(&mut self, now_ms: u64, peer_supports_adaptive: bool, pinned: bool) {
        self.update_with_max_k(now_ms, peer_supports_adaptive, pinned, 3);
    }

    /// Advances or resets the ladder at monotonic time `now_ms`, capping promotion at `cap_k`
    /// (`0..=3`, used by `probe.adaptive_active_max_k` for quiet non-S-BFD active first hops)
    /// and applying `W5 #3` `2^min(pin_flaps, 3)` backoff on pin-to-unpin transitions within 600 s.
    pub fn update_with_max_k(
        &mut self,
        now_ms: u64,
        peer_supports_adaptive: bool,
        pinned: bool,
        cap_k: u8,
    ) {
        if self.quiet_since_ms == 0 {
            self.quiet_since_ms = now_ms;
        }
        if !peer_supports_adaptive {
            self.k = 0;
            self.quiet_since_ms = now_ms;
            self.was_pinned = false;
            self.announce_left = 0;
            return;
        }
        let eff_pinned = pinned || now_ms < self.pin_until_ms;
        if eff_pinned {
            self.k = 0;
            self.quiet_since_ms = now_ms;
            self.was_pinned = true;
            self.announce_left = 0;
            return;
        }
        if self.pin_flaps > 0 && now_ms.saturating_sub(self.last_flap_ms) >= 600_000 {
            self.pin_flaps = 0;
        }
        if self.was_pinned {
            self.was_pinned = false;
            self.pin_flaps = self.pin_flaps.saturating_add(1);
            self.pin_flaps_total = self.pin_flaps_total.saturating_add(1);
            self.last_flap_ms = now_ms;
            self.quiet_since_ms = now_ms;
        }
        let max_k = self.max_k().min(cap_k.min(3));
        if self.k > max_k {
            self.k = max_k;
            self.quiet_since_ms = now_ms;
            self.announce_left = 0;
            return;
        }
        if self.k >= max_k {
            return;
        }
        let base_hold_ms = match self.k {
            0 => 60_000u64,
            1 => 120_000u64,
            2 => 600_000u64,
            _ => return,
        };
        let hold_ms = base_hold_ms.saturating_mul(1u64 << self.pin_flaps.min(3));
        if now_ms.saturating_sub(self.quiet_since_ms) >= hold_ms {
            self.k += 1;
            self.quiet_since_ms = now_ms;
            self.announce_left = ANNOUNCE_PROBES;
        }
    }

    /// Returns `true` if a probe should be emitted at `now_ms`, updating `last_tx_ms`.
    /// At `k == 0`, always returns `true` so sub-millisecond `probe_tick` jitter never drops
    /// a probe (preserving exact C2 v0.5.0 cadence). For `k > 0`, applies a `base / 4` alignment
    /// margin so integer-ms timer jitter never skips an extra base tick. Right after a promotion the
    /// spacing is still that of the level below (see [`ANNOUNCE_PROBES`]).
    pub fn should_send(&mut self, now_ms: u64) -> bool {
        if self.k == 0 {
            self.last_tx_ms = now_ms;
            return true;
        }
        let margin = self.base_interval_ms / 4;
        let spacing_ms = if self.announce_left > 0 {
            self.interval_ms_at(self.k - 1)
        } else {
            self.current_interval_ms()
        };
        if self.last_tx_ms == 0
            || now_ms
                .saturating_sub(self.last_tx_ms)
                .saturating_add(margin)
                >= spacing_ms
        {
            self.last_tx_ms = now_ms;
            self.announce_left = self.announce_left.saturating_sub(1);
            true
        } else {
            false
        }
    }
}

/// Holds every ladder at the base cadence when `boot_epoch` is not the one in `seen_epoch`, and
/// remembers it. A `v0.6.0` to `v0.8.0` receiver takes a higher epoch for a restart and expects the
/// base interval again, however far this side had stretched. Call it before the ladders decide
/// what to send.
pub fn hold_on_new_epoch<'a>(
    ladders: impl IntoIterator<Item = &'a mut AdaptiveProbeLadder>,
    seen_epoch: &mut u64,
    boot_epoch: u64,
    now_ms: u64,
) {
    if *seen_epoch == boot_epoch {
        return;
    }
    *seen_epoch = boot_epoch;
    for ladder in ladders {
        ladder.hold_at_base(now_ms);
    }
}

/// Per-incoming-directed-edge telemetry state using i64-anchored relative deltas
/// and strictly monotonic 64-bit `boot_epoch`.
#[derive(Debug, Clone)]
pub struct IncomingEdgeStats {
    pub peer_epoch: u64,
    pub replay: ReplayWindow,
    loss: LossWindow,
    baseline: BaselineWindow,
    tx_history: TxHistory,
    anchor_ns: Option<i64>,
    ewma_delta_ns: Option<f64>,
    /// H19: Slow EWMA (`alpha_slow = alpha / 8`) of per-second minimum (`divergence_ns = ewma_fast - ewma_slow`).
    ewma_slow_delta_ns: Option<f64>,
    /// 1 s ticks left in which the filters restart instead of blending in the recovery seed.
    seed_ticks: u8,
    alpha: f64,
    sec_samples: Vec<i64>,
    last_raw_offset_ns: Option<i64>,
    prev_raw_offset_ns: Option<i64>,
    pub jitter_ns: f64,
    pub p95_offset_ns: i64,
    #[allow(dead_code)]
    pub rx_count: u64,
    pub last_rx_ns: i64,
    #[allow(dead_code)]
    pub last_seq: u64,
    pub last_packet_rx_raw_ns: i64,
    pub replay_drops: u64,
    pub epoch_resets: u64,
    pub stale_epoch_drops: u64,
    pub link_down: bool,
    pub last_tick_delta_ns: Option<i64>,
    prev_tick_ewma_ns: Option<f64>,
    indep_rtt_ewma_ns: Option<f64>,
    probe_interval_ms: u64,
    expected_pps: usize,
    got_sample_this_tick: bool,
    silent_ticks: u32,
    consecutive_rx_after_down: u32,
    // T1-7: Compact 8-slot ring of (raw_offset_ns, sample_4ts_rtt_ns) for RTT-gated fast attack.
    recent_attack: [(i64, Option<i64>); 8],
    recent_attack_head: usize,
    recent_attack_len: usize,
    // H17: Peer adaptive probe cadence log2 step `k in 0..=3`, reverse pin request flag,
    // sticky local pin-request deadline (`W5 #3`), and 5-sample trailing min ring.
    adaptive_k: u8,
    pub peer_pin_requested: bool,
    local_pin_req_until_ns: i64,
    trailing_rel_samples: [i64; 5],
    trailing_head: u8,
    trailing_len: u8,
}

impl IncomingEdgeStats {
    /// W5 #3: Sticky receiver-side `PROBE_FLAG_PIN_REQ` decision.
    /// Keeps `PROBE_FLAG_PIN_REQ` asserted for at least 30 s after the last local trigger so
    /// flapping receiver conditions cannot oscillate the peer's sender ladder.
    pub fn should_request_peer_pin(&mut self, now_ns: i64, trigger_now: bool) -> bool {
        const STICKY_NS: i64 = 30_000_000_000;
        if trigger_now {
            self.local_pin_req_until_ns = now_ns.saturating_add(STICKY_NS);
            true
        } else {
            self.local_pin_req_until_ns > 0 && now_ns < self.local_pin_req_until_ns
        }
    }
    #[inline]
    pub fn indep_rtt_ms(&self) -> Option<f64> {
        self.indep_rtt_ewma_ns.map(|ns| ns / 1_000_000.0)
    }

    /// Effective peer probe interval in ms accounting for H17 `probe_interval_log2` (`k in 0..=3`).
    #[inline]
    pub fn effective_probe_interval_ms(&self) -> u64 {
        if self.adaptive_k == 0 {
            self.probe_interval_ms
        } else {
            self.probe_interval_ms
                .saturating_mul(1u64 << self.adaptive_k)
                .min(1000)
        }
    }

    /// Updates receiver-side `expected_pps` and silent threshold scaling from a v3 probe header's
    /// `probe_interval_log2` (`H17`).
    #[inline]
    pub fn set_peer_probe_interval_log2(&mut self, k: u8) {
        let mut eff_k = 0u8;
        let capped = k.min(3);
        for cand in 1..=capped {
            if self.probe_interval_ms.saturating_mul(1u64 << cand) <= 1000 {
                eff_k = cand;
            }
        }
        if eff_k != self.adaptive_k {
            self.adaptive_k = eff_k;
            self.expected_pps = (1000 / self.effective_probe_interval_ms().max(10)).max(1) as usize;
        }
    }

    /// Takes over the cadence and pin request a probe advertises, but only from the newest probe
    /// accepted so far. Call it after [`Self::record_probe`] accepted the probe. A valid probe
    /// that arrives out of order was sent earlier, so it would bring back an older cadence, and
    /// with it a shorter silence threshold than the peer now sends at.
    pub fn apply_peer_advertisement(&mut self, epoch: u64, seq: u64, k: u8, pin_requested: bool) {
        if epoch == self.peer_epoch && seq == self.replay.highest {
            self.set_peer_probe_interval_log2(k);
            self.peer_pin_requested = pin_requested;
        }
    }

    #[inline]
    pub fn has_short_loss(&self) -> bool {
        self.loss.short_ratio() > 0.0
    }

    /// Returns `|last_raw_offset - baseline|` in nanoseconds for H17 excursion pinning (> 3 ms).
    #[inline]
    pub fn current_excursion_abs_ns(&mut self, now_ns: i64) -> i64 {
        let Some(raw) = self.last_raw_offset_ns else {
            return 0;
        };
        let base = self.baseline.estimate_at_cached(now_ns).unwrap_or(raw);
        (raw as i128 - base as i128)
            .unsigned_abs()
            .min(i64::MAX as u128) as i64
    }

    /// H19: Min-EWMA divergence (`ewma_fast - ewma_slow`) in nanoseconds.
    #[inline]
    pub fn divergence_ns(&self) -> f64 {
        match (self.ewma_delta_ns, self.ewma_slow_delta_ns) {
            (Some(fast), Some(slow)) => fast - slow,
            _ => 0.0,
        }
    }

    /// Gate W3 P2-9: Drift-compensated H19 divergence removing steady-state EWMA lag
    /// `slope * (1/alpha_slow - 1/alpha) = slope * (7 / alpha)` so high relative crystal drift
    /// (e.g. 100 ppm -> 3.5 ms raw lag) never permanently pins H17 at `k = 0`.
    #[inline]
    pub fn detrended_divergence_ns(&self) -> f64 {
        let raw_div = self.divergence_ns();
        let slope = self.baseline.cached_slope_ns_per_s();
        let lag_s = 7.0 / self.alpha.max(1e-3);
        raw_div - slope * lag_s
    }

    /// Returns `true` when H17 adaptive cadence should pin to `k = 0` due to delay excursion:
    /// sustained smoothed excursion (`|ewma - baseline| > 3 ms`), drift-compensated H19 min-EWMA
    /// divergence (`|detrended_divergence| > 3 ms`), or an immediate severe single-sample jump
    /// (`|raw - baseline| > 10 ms`), preventing isolated 3-9 ms host scheduler blips on quiet
    /// meshes from wiping multi-minute quiet hold timers.
    #[inline]
    pub fn is_h17_excursion_pinned(&mut self, now_ns: i64) -> bool {
        let Some(raw) = self.last_raw_offset_ns else {
            return false;
        };
        let base = self.baseline.estimate_at_cached(now_ns).unwrap_or(raw);
        if self.detrended_divergence_ns().abs() > 3_000_000.0 {
            return true;
        }
        let raw_exc = (raw as i128 - base as i128).unsigned_abs();
        if raw_exc > 10_000_000 {
            return true;
        }
        if let (Some(anchor), Some(ewma_d)) = (self.anchor_ns, self.ewma_delta_ns) {
            let ewma_abs = anchor as i128 + ewma_d.round() as i128;
            (ewma_abs - base as i128).unsigned_abs() > 3_000_000
        } else {
            raw_exc > 3_000_000
        }
    }

    pub fn new(alpha: f64, probe_interval_ms: u64) -> Self {
        let pps = (1000 / probe_interval_ms.max(10)).max(1) as usize;
        Self {
            peer_epoch: 0,
            replay: ReplayWindow::default(),
            loss: LossWindow::default(),
            baseline: BaselineWindow::new(),
            tx_history: TxHistory::new(),
            anchor_ns: None,
            ewma_delta_ns: None,
            ewma_slow_delta_ns: None,
            seed_ticks: 0,
            alpha,
            sec_samples: Vec::with_capacity(32),
            last_raw_offset_ns: None,
            prev_raw_offset_ns: None,
            jitter_ns: 0.0,
            p95_offset_ns: 0,
            rx_count: 0,
            last_rx_ns: 0,
            last_seq: 0,
            last_packet_rx_raw_ns: 0,
            replay_drops: 0,
            epoch_resets: 0,
            stale_epoch_drops: 0,
            link_down: false,
            last_tick_delta_ns: None,
            prev_tick_ewma_ns: None,
            indep_rtt_ewma_ns: None,
            probe_interval_ms: probe_interval_ms.max(10),
            expected_pps: pps,
            got_sample_this_tick: false,
            silent_ticks: 0,
            consecutive_rx_after_down: 0,
            recent_attack: [(0, None); 8],
            recent_attack_head: 0,
            recent_attack_len: 0,
            adaptive_k: 0,
            peer_pin_requested: false,
            local_pin_req_until_ns: 0,
            trailing_rel_samples: [0; 5],
            trailing_head: 0,
            trailing_len: 0,
        }
    }

    pub fn record_tx(&mut self, seq: u64, tx_ns: i64) {
        self.tx_history.record(seq, tx_ns);
    }

    pub fn reset_filters(&mut self) {
        self.loss.reset();
        self.baseline.reset();
        self.anchor_ns = None;
        self.ewma_delta_ns = None;
        self.ewma_slow_delta_ns = None;
        self.seed_ticks = 0;
        self.sec_samples.clear();
        self.last_raw_offset_ns = None;
        self.prev_raw_offset_ns = None;
        self.jitter_ns = 0.0;
        self.p95_offset_ns = 0;
        self.last_tick_delta_ns = None;
        self.prev_tick_ewma_ns = None;
        self.indep_rtt_ewma_ns = None;
        self.link_down = false;
        self.silent_ticks = 0;
        self.consecutive_rx_after_down = 0;
        self.recent_attack = [(0, None); 8];
        self.recent_attack_head = 0;
        self.recent_attack_len = 0;
        // `adaptive_k` and `expected_pps` stay: they say how often the peer sends, which a reset
        // on this side does not change. A restarted peer's first probe sets them again.
        self.peer_pin_requested = false;
        self.trailing_rel_samples = [0; 5];
        self.trailing_head = 0;
        self.trailing_len = 0;
    }

    /// P0-3: Returns the monotonic deadline at which this adjacency is considered silently dead.
    #[allow(dead_code)]
    pub fn silent_deadline_ns(&self, threshold_ns: i64) -> Option<i64> {
        if self.rx_count == 0 || self.link_down || self.last_packet_rx_raw_ns <= 0 {
            return None;
        }
        Some(self.last_packet_rx_raw_ns.saturating_add(threshold_ns))
    }

    /// P0-3: Sub-second silent timeout check (returns `true` strictly on the UP -> DOWN edge).
    #[allow(dead_code)]
    pub fn check_silent_timeout(&mut self, now_ns: i64, threshold_ns: i64) -> bool {
        if self.rx_count == 0 || self.link_down || self.last_packet_rx_raw_ns <= 0 {
            return false;
        }
        if now_ns.saturating_sub(self.last_packet_rx_raw_ns) >= threshold_ns {
            self.link_down = true;
            self.consecutive_rx_after_down = 0;
            return true;
        }
        false
    }

    /// Strict monotonic epoch check (Mythos Stage 1 C3):
    /// - `epoch < self.peer_epoch` => DROP as stale replay!
    /// - `epoch > self.peer_epoch` => legitimate peer restart/clock reset -> reset filters!
    #[allow(clippy::too_many_arguments)]
    pub fn record_probe(
        &mut self,
        epoch: u64,
        seq: u64,
        tx_raw_ns: i64,
        rx_raw_ns: i64,
        my_boot_epoch: u64,
        echo_peer_epoch: u64,
        echo_seq: u64,
        echo_dwell_ns: u64,
    ) -> bool {
        if self.peer_epoch != 0 {
            if epoch < self.peer_epoch {
                self.stale_epoch_drops += 1;
                return false;
            }
            if epoch > self.peer_epoch {
                self.replay.reset();
                self.reset_filters();
                self.epoch_resets += 1;
            }
        }
        self.peer_epoch = epoch;

        if !self.replay.check_and_record(seq) {
            self.replay_drops += 1;
            return false;
        }

        // Independent 4-timestamp RTT in local CLOCK_MONOTONIC_RAW domain (Mythos C2)!
        let mut sample_rtt_ns: Option<i64> = None;
        if echo_peer_epoch == my_boot_epoch {
            if let Some(local_tx) = self.tx_history.lookup(echo_seq) {
                let raw_span = rx_raw_ns.saturating_sub(local_tx);
                let rtt = raw_span.saturating_sub(echo_dwell_ns as i64);
                if rtt > 0 && rtt < 10_000_000_000 {
                    sample_rtt_ns = Some(rtt);
                    let rf = rtt as f64;
                    self.indep_rtt_ewma_ns = Some(match self.indep_rtt_ewma_ns {
                        None => rf,
                        Some(p) => self.alpha * rf + (1.0 - self.alpha) * p,
                    });
                }
            }
        }

        let raw_offset_ns = rx_raw_ns.saturating_sub(tx_raw_ns);
        self.recent_attack[self.recent_attack_head] = (raw_offset_ns, sample_rtt_ns);
        self.recent_attack_head = (self.recent_attack_head + 1) & 7;
        if self.recent_attack_len < 8 {
            self.recent_attack_len += 1;
        }
        let anchor = *self.anchor_ns.get_or_insert(raw_offset_ns);
        let rel_ns = raw_offset_ns.saturating_sub(anchor);

        if let Some(prev) = self.prev_raw_offset_ns {
            let d = (raw_offset_ns as i128 - prev as i128).abs() as f64;
            self.jitter_ns += (d - self.jitter_ns) / 16.0;
        }
        self.prev_raw_offset_ns = Some(raw_offset_ns);
        self.last_raw_offset_ns = Some(raw_offset_ns);

        if self.sec_samples.len() < 256 {
            self.sec_samples.push(rel_ns);
        }
        self.trailing_rel_samples[self.trailing_head as usize] = rel_ns;
        self.trailing_head = (self.trailing_head + 1) % 5;
        if self.trailing_len < 5 {
            self.trailing_len += 1;
        }
        self.loss.record_seq(seq);
        self.baseline.record(rx_raw_ns, raw_offset_ns);
        self.rx_count += 1;
        self.last_rx_ns = rx_raw_ns;
        self.last_packet_rx_raw_ns = rx_raw_ns;
        self.last_seq = seq;
        self.got_sample_this_tick = true;
        self.silent_ticks = 0;
        if self.link_down {
            // P0-3: Require >= 3 consecutive received probes before clearing silent link_down.
            self.consecutive_rx_after_down = self.consecutive_rx_after_down.saturating_add(1);
            if self.consecutive_rx_after_down >= 3 {
                self.link_down = false;
                self.consecutive_rx_after_down = 0;
            }
        }
        true
    }

    /// T1-7: Upward-only RTT-gated fast attack over the last 8 probes.
    /// Snaps EWMA upward only when ALL 8 recent samples show a sustained upward OWD shift >= theta
    /// confirmed by an equivalent 4-TS RTT increase >= 0.8 * theta (blocks clock steps & spikes).
    pub fn check_fast_attack(&mut self) -> bool {
        if self.recent_attack_len < 8 {
            return false;
        }
        let (Some(anchor), Some(ewma_rel), Some(rtt_ewma)) =
            (self.anchor_ns, self.ewma_delta_ns, self.indep_rtt_ewma_ns)
        else {
            return false;
        };
        let mut min_owd = i64::MAX;
        let mut min_rtt = i64::MAX;
        for &(owd, rtt_opt) in &self.recent_attack {
            let Some(rtt) = rtt_opt else {
                return false;
            };
            if owd < min_owd {
                min_owd = owd;
            }
            if rtt < min_rtt {
                min_rtt = rtt;
            }
        }
        let cur_owd = anchor.saturating_add(ewma_rel.round() as i64);
        let spread = self.p95_offset_ns.saturating_sub(cur_owd).max(0);
        let theta = 20_000_000i64.max(spread.saturating_mul(4));
        if min_owd.saturating_sub(cur_owd) >= theta
            && min_rtt.saturating_sub(rtt_ewma.round() as i64) >= (theta * 4) / 5
        {
            self.ewma_delta_ns = Some(min_owd.saturating_sub(anchor) as f64);
            self.indep_rtt_ewma_ns = Some(min_rtt as f64);
            return true;
        }
        false
    }

    pub fn tick_1s(&mut self, now_ns: i64) {
        if !self.got_sample_this_tick || self.sec_samples.is_empty() {
            if self.rx_count > 0 {
                self.silent_ticks = self.silent_ticks.saturating_add(1);
                let eff_ms = self.effective_probe_interval_ms();
                if eff_ms < 500 {
                    self.loss.advance_missed(self.expected_pps);
                    self.consecutive_rx_after_down = 0;
                    if self.silent_ticks >= 3 {
                        self.link_down = true;
                    }
                } else {
                    // For slow or H17-adapted probe intervals (>= 500 ms, up to 5 s), a single
                    // phase-empty 1 s tick must not advance loss or spuriously trigger link_down (P2-18).
                    let period_ticks = eff_ms.div_ceil(1000).max(1) as u32;
                    let grace_ticks = period_ticks.saturating_add(1);
                    if self.silent_ticks >= grace_ticks {
                        self.consecutive_rx_after_down = 0;
                        if (self.silent_ticks - grace_ticks).is_multiple_of(period_ticks) {
                            self.loss.advance_missed(self.expected_pps.min(1));
                        }
                    }
                    let down_ticks = (eff_ms.saturating_mul(3) + eff_ms / 2)
                        .div_ceil(1000)
                        .max(3) as u32;
                    if self.silent_ticks >= down_ticks {
                        self.link_down = true;
                    }
                }
            }
            self.got_sample_this_tick = false;
            return;
        }
        self.got_sample_this_tick = false;
        self.sec_samples.sort_unstable();
        // H17: When peer adapts probe cadence (k > 0), take a trailing 5-sample minimum so
        // 400-800 ms cadence keeps baseline jitter immunity without changing k=0 / S0..S8 bit-identity.
        let min_rel = if self.adaptive_k > 0 && self.trailing_len > 0 {
            let mut m = self.sec_samples[0];
            for &sample in self
                .trailing_rel_samples
                .iter()
                .take(self.trailing_len as usize)
            {
                if sample < m {
                    m = sample;
                }
            }
            m
        } else {
            self.sec_samples[0]
        };
        let p95_idx = ((self.sec_samples.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(self.sec_samples.len() - 1);
        let p95_rel = self.sec_samples[p95_idx];
        let anchor = self.anchor_ns.unwrap_or(0);
        self.p95_offset_ns = anchor.saturating_add(p95_rel);

        // The probes that ended an outage may still have sat in a queue: do not average them in.
        if self.seed_ticks > 0 {
            self.seed_ticks -= 1;
            self.ewma_delta_ns = None;
            self.ewma_slow_delta_ns = None;
            self.prev_tick_ewma_ns = None;
        }

        let min_f = min_rel as f64;
        let new_ewma = match self.ewma_delta_ns {
            None => min_f,
            Some(prev) => self.alpha * min_f + (1.0 - self.alpha) * prev,
        };
        // H19: Additive slow EWMA (`alpha_slow = alpha / 8`); leaves `ewma_delta_ns` bit-identical.
        let alpha_slow = self.alpha * 0.125;
        let new_ewma_slow = match self.ewma_slow_delta_ns {
            None => min_f,
            Some(prev) => alpha_slow * min_f + (1.0 - alpha_slow) * prev,
        };
        if let Some(prev_tick) = self.prev_tick_ewma_ns {
            self.last_tick_delta_ns = Some((new_ewma - prev_tick).round() as i64);
        }
        self.prev_tick_ewma_ns = Some(new_ewma);
        self.ewma_delta_ns = Some(new_ewma);
        self.ewma_slow_delta_ns = Some(new_ewma_slow);
        let _ = self.check_fast_attack();
        self.sec_samples.clear();
        let _ = now_ns;
    }

    pub fn snapshot(&self, now_ns: i64) -> Option<EdgeSnapshot> {
        let anchor = self.anchor_ns?;
        let ewma_rel = self.ewma_delta_ns?;
        let raw_offset_ns = anchor.saturating_add(ewma_rel.round() as i64);
        let baseline_offset_ns = self.baseline.estimate_at(now_ns).unwrap_or(raw_offset_ns);
        Some(EdgeSnapshot {
            peer_epoch: self.peer_epoch,
            raw_offset_ns,
            baseline_offset_ns,
            p95_offset_ns: self.p95_offset_ns,
            jitter_ms: self.jitter_ns / 1_000_000.0,
            loss_short: self.loss.short_ratio(),
            loss_long: self.loss.long_ratio(),
            rx_count: self.rx_count,
            last_rx_ns: self.last_rx_ns,
            last_seq: self.last_seq,
            link_down: self.link_down,
            indep_rtt_ns: self.indep_rtt_ewma_ns.map(|v| v.round() as i64),
        })
    }

    #[allow(dead_code)]
    pub fn last_raw_ns(&self) -> Option<i64> {
        self.last_raw_offset_ns
    }

    #[inline]
    pub fn loss_short(&self) -> f64 {
        self.loss.short_ratio()
    }

    /// `true` when a peer that is still being heard has just started losing probes: a miss among its
    /// newest 10 (counting the ones overdue at `now_ns`) at 4 times or more the rate of the older
    /// part of the short window, so steady background loss does not count. Always `false` above a
    /// 200 ms probe interval, where 10 probes no longer describe the present.
    pub fn has_fresh_loss(&self, now_ns: i64) -> bool {
        const RECENT: usize = 10;
        let interval_ms = self.effective_probe_interval_ms();
        if self.rx_count == 0 || self.link_down || interval_ms > 200 {
            return false;
        }
        let interval_ns = (interval_ms as i64).max(1) * 1_000_000;
        let elapsed_ns = now_ns.saturating_sub(self.last_packet_rx_raw_ns).max(0);
        let overdue = (elapsed_ns.saturating_sub(interval_ns / 2) / interval_ns).max(0) as usize;
        let ring = &self.loss.short_ring;
        let in_ring = ring.lost_in_last(RECENT);
        let recent = in_ring + overdue;
        let older = ring.lost - in_ring;
        // Too little history (under about 5 s) never counts: the older part is then too short.
        recent > 0 && recent * ring.len.saturating_sub(RECENT) >= 4 * (older + 1) * RECENT
    }

    /// Local receive time of the newest probe (`CLOCK_MONOTONIC_RAW`), `0` if none was ever heard.
    #[inline]
    pub fn last_packet_rx_raw_ns(&self) -> i64 {
        self.last_packet_rx_raw_ns
    }

    /// Resets short-term EWMA state when a transport recovers from `link_down`, preventing
    /// stale pre-outage EWMA values from blending into post-recovery samples while keeping
    /// epoch/replay/baseline state intact. The filters restart from the 3 probes that ended the
    /// outage: without a value `snapshot()` is `None`, and an LSA or path computation before the
    /// next 1 s tick would treat the recovered edge as absent and move traffic off it. That value is
    /// provisional for two ticks with samples: the first may hold nothing but those 3 probes, or
    /// probes from before the outage.
    pub fn reset_ewma_for_recovery(&mut self) {
        let n = usize::from(self.trailing_len).min(3);
        let seed = (1..=n)
            .map(|back| self.trailing_rel_samples[(usize::from(self.trailing_head) + 5 - back) % 5])
            .min()
            .map(|v| v as f64);
        self.ewma_delta_ns = seed;
        self.ewma_slow_delta_ns = seed;
        self.seed_ticks = 2;
        self.prev_tick_ewma_ns = None;
        self.last_tick_delta_ns = None;
    }
}

/// Tracks interface RX byte counters from netlink IFLA_STATS64.
#[derive(Debug, Default, Clone)]
pub struct IfaceRateTracker {
    last_bytes: Option<u64>,
    last_ns: i64,
    pub util_mbps: f64,
}

impl IfaceRateTracker {
    /// Shortest window a rate is computed over. Snapshots can be much closer together than the
    /// 1 s tick, and a rate over a few milliseconds is noise.
    const MIN_WINDOW_NS: i64 = 500_000_000;

    pub fn update(&mut self, rx_bytes: u64, now_ns: i64) -> f64 {
        if let Some(prev) = self.last_bytes {
            let dt_ns = now_ns.saturating_sub(self.last_ns);
            if (0..Self::MIN_WINDOW_NS).contains(&dt_ns) && rx_bytes >= prev {
                return self.util_mbps;
            }
            if dt_ns > 0 && rx_bytes >= prev {
                let db = rx_bytes - prev;
                self.util_mbps = (db as f64 * 8.0) / (dt_ns as f64 / 1000.0);
            }
        }
        self.last_bytes = Some(rx_bytes);
        self.last_ns = now_ns;
        self.util_mbps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holding_at_base_keeps_the_recovery_hold_and_the_flap_backoff() {
        let mut ladder = AdaptiveProbeLadder::new(100);
        ladder.pin_after_recovery(1_000);
        ladder.update(61_000, true, false);
        assert_eq!((ladder.pin_flaps(), ladder.k()), (1, 0));
        ladder.pin_after_recovery(70_000);
        ladder.hold_at_base(80_000);
        // Still inside the 60 s recovery hold, and the earlier flap still counts.
        ladder.update(129_999, true, false);
        assert_eq!((ladder.pin_flaps(), ladder.pin_flaps_total()), (1, 1));
        ladder.update(130_000, true, false);
        assert_eq!((ladder.pin_flaps(), ladder.pin_flaps_total()), (2, 2));

        // It drops a stretched ladder to the base cadence at once and restarts the quiet time.
        let mut ladder = AdaptiveProbeLadder::new(100);
        ladder.update(1_000, true, false);
        ladder.update(61_000, true, false);
        assert_eq!(ladder.k(), 1);
        assert!(ladder.should_send(61_000));
        ladder.hold_at_base(61_010);
        assert_eq!((ladder.k(), ladder.pin_flaps()), (0, 0));
        assert!(ladder.should_send(61_020));
        ladder.update(121_009, true, false);
        assert_eq!(ladder.k(), 0);
        ladder.update(121_010, true, false);
        assert_eq!(ladder.k(), 1);
    }

    #[test]
    fn a_raised_boot_epoch_holds_every_ladder_at_the_base_cadence_once() {
        let mut stretched = AdaptiveProbeLadder::new(100);
        for now_ms in [1_000, 61_000, 181_000] {
            stretched.update(now_ms, true, false);
        }
        assert_eq!(stretched.k(), 2);
        let mut recovering = AdaptiveProbeLadder::new(100);
        recovering.pin_after_recovery(180_000);
        let mut ladders = [stretched, recovering];
        let mut seen = 7;

        hold_on_new_epoch(&mut ladders, &mut seen, 7, 190_000);
        assert_eq!((ladders[0].k(), seen), (2, 7), "same epoch");

        hold_on_new_epoch(&mut ladders, &mut seen, 9, 190_000);
        assert_eq!((ladders[0].k(), seen), (0, 9));
        assert!(ladders[0].should_send(190_000) && ladders[0].should_send(190_100));

        // It is no pin: the recovery hold ends when it would have, and counts as one flap.
        ladders[1].update(239_999, true, false);
        assert_eq!(ladders[1].pin_flaps(), 0);
        ladders[1].update(240_000, true, false);
        assert_eq!(ladders[1].pin_flaps(), 1);

        // Once per raise: the other ladder climbs from the hold as usual.
        hold_on_new_epoch(&mut ladders, &mut seen, 9, 240_000);
        ladders[0].update(250_000, true, false);
        assert_eq!(ladders[0].k(), 1);
    }

    #[test]
    fn replay_and_older_epoch_rejected() {
        let mut st = IncomingEdgeStats::new(0.2, 100);
        assert!(st.record_probe(200, 10, 0, 5_000_000, 1, 0, 0, 0));
        // Old epoch replay must be rejected WITHOUT resetting state!
        assert!(!st.record_probe(100, 1, 0, 999_000_000, 1, 0, 0, 0));
        assert_eq!(st.peer_epoch, 200);
        assert_eq!(st.stale_epoch_drops, 1);
        assert_eq!(st.epoch_resets, 0);
        // Higher epoch resets cleanly
        assert!(st.record_probe(300, 1, 0, 5_000_000, 1, 0, 0, 0));
        assert_eq!(st.epoch_resets, 1);
        assert_eq!(st.peer_epoch, 300);
    }

    #[test]
    fn independent_4ts_rtt_computed_locally() {
        let mut st = IncomingEdgeStats::new(1.0, 100);
        st.record_tx(7, 1_000_000_000); // sent at t=1000ms
                                        // Arrived back at t=1105ms with remote dwell 5ms => RTT = 100ms
        assert!(st.record_probe(1, 1, 0, 1_105_000_000, 55, 55, 7, 5_000_000));
        st.tick_1s(1_105_000_000);
        let sn = st.snapshot(1_105_000_000).unwrap();
        assert_eq!(sn.indep_rtt_ns, Some(100_000_000));
    }

    /// 100 probes at 100 ms, then 30 s in which nothing arrives.
    fn heard_then_silent() -> (IncomingEdgeStats, i64) {
        let mut st = IncomingEdgeStats::new(0.2, 100);
        let mut now = 0i64;
        for seq in 1..=100u64 {
            now = seq as i64 * 100_000_000;
            assert!(st.record_probe(1, seq, now - 1_000_000, now, 1, 0, 0, 0));
            if seq % 10 == 0 {
                st.tick_1s(now);
            }
        }
        for _ in 0..30 {
            now += 1_000_000_000;
            st.tick_1s(now);
        }
        assert_eq!(st.loss_short(), 1.0);
        (st, now)
    }

    #[test]
    fn sender_that_stopped_sending_clears_the_loss_window_on_resume() {
        let (mut st, mut now) = heard_then_silent();
        // The sender only counts probes it really sent, so it resumes right where it stopped,
        // far behind the slots the silent ticks filled in.
        for seq in 101..=110u64 {
            now += 100_000_000;
            assert!(st.record_probe(1, seq, now - 1_000_000, now, 1, 0, 0, 0));
        }
        assert_eq!(st.loss_short(), 0.0);
        assert_eq!(st.snapshot(now).unwrap().loss_long, 0.0);
        // Later losses are counted again.
        assert!(st.record_probe(1, 112, now, now + 200_000_000, 1, 0, 0, 0));
        assert!(st.loss_short() > 0.0);
    }

    #[test]
    fn blackhole_keeps_its_losses_when_the_sender_kept_sending() {
        let (mut st, now) = heard_then_silent();
        // 300 probes were sent into the blackhole.
        assert!(st.record_probe(1, 401, now, now + 100_000_000, 1, 0, 0, 0));
        assert_eq!(st.loss_short(), 0.99);
    }

    #[test]
    fn blackhole_keeps_its_losses_when_a_slower_sender_kept_sending() {
        let (mut st, mut now) = heard_then_silent();
        // The silent ticks assumed 300 probes, but this sender only sent 150.
        for seq in 251..=252u64 {
            now += 200_000_000;
            assert!(st.record_probe(1, seq, now - 1_000_000, now, 1, 0, 0, 0));
        }
        // The losses stay, and the probes after the outage count again.
        assert_eq!(st.loss_short(), 0.98);
    }

    #[test]
    fn late_probe_from_before_the_newest_received_keeps_the_loss_window() {
        let mut loss = LossWindow::default();
        loss.record_seq(1);
        loss.record_seq(200);
        let before = loss.short_ratio();
        // Older than the whole short window, but not newer than what was already received.
        loss.record_seq(50);
        assert_eq!(loss.short_ratio(), before);
        assert_eq!(loss.last_seq, Some(200));
    }

    #[test]
    fn out_of_order_recovers_and_blackhole_advances_loss() {
        let mut st = IncomingEdgeStats::new(0.2, 100);
        assert!(st.record_probe(1, 1, 1000, 10_001_000, 1, 0, 0, 0));
        assert!(st.record_probe(1, 3, 3000, 10_003_000, 1, 0, 0, 0)); // gap=2
        st.tick_1s(10_003_000);
        assert!(st.snapshot(10_003_000).unwrap().loss_short > 0.3);
        // Late packet 2 arrives -> flips loss back to 0!
        assert!(st.record_probe(1, 2, 2000, 10_004_000, 1, 0, 0, 0));
        st.tick_1s(10_004_000);
        assert_eq!(st.snapshot(10_004_000).unwrap().loss_short, 0.0);
        // 3 silent seconds -> link_down=true & loss jumps sharply
        for i in 1..=3 {
            st.tick_1s(10_004_000 + i * 1_000_000_000);
        }
        let sn = st.snapshot(13_004_000_000).unwrap();
        assert!(sn.link_down);
        assert!(sn.loss_short > 0.85);
    }

    #[test]
    fn sustained_congestion_and_negative_outlier_protected() {
        let mut st = IncomingEdgeStats::new(0.2, 100);
        let base = 10_000_000_000_000_000i64;
        // 20 minutes of clean baseline at +5ms
        for min in 0..20i64 {
            let t = min * 60_000_000_000;
            assert!(st.record_probe(1, (min + 1) as u64, t, t + base + 5_000_000, 1, 0, 0, 0));
            st.tick_1s(t);
        }
        // Single -200ms glitch must be ignored
        let t_g = 21 * 60_000_000_000;
        assert!(st.record_probe(1, 21, t_g, t_g + base - 200_000_000, 1, 0, 0, 0));
        st.tick_1s(t_g);
        let sn = st.snapshot(t_g).unwrap();
        assert!((sn.baseline_offset_ns - (base + 5_000_000)).abs() < 1_000_000);
    }

    #[test]
    fn cached_baseline_matches_full_recompute_and_loss_ring_is_compact() {
        let mut bw = BaselineWindow::new();
        let base = 5_000_000_000i64;
        for min in 0..80i64 {
            let t = min * 60_000_000_000;
            let sample = base + min * 10_000 + ((min % 5) * 100_000);
            bw.record(t, sample);
            // Mid-bucket update that does NOT lower min must preserve exact fit without recompute.
            bw.record(t + 10_000_000_000, sample + 5_000_000);
            let cached = bw.estimate_at_cached(t + 15_000_000_000);
            let full = bw
                .recompute_fit()
                .map(|f| BaselineWindow::eval_fit(f, t + 15_000_000_000));
            if min >= 3 {
                assert_eq!(cached, full);
            }
        }
        // Compact struct size verification (P2-8)
        assert!(
            std::mem::size_of::<IncomingEdgeStats>() < 6144,
            "IncomingEdgeStats too large: {}",
            std::mem::size_of::<IncomingEdgeStats>()
        );
    }

    #[test]
    fn sub_second_silent_timeout_and_three_probe_recovery() {
        let mut st = IncomingEdgeStats::new(0.2, 100);
        assert!(st.record_probe(1, 1, 0, 1_000_000_000, 1, 0, 0, 0));
        let thr = 300_000_000i64; // 300 ms
        assert_eq!(st.silent_deadline_ns(thr), Some(1_300_000_000));
        assert!(!st.check_silent_timeout(1_299_000_000, thr));
        assert!(st.check_silent_timeout(1_300_000_000, thr));
        assert!(!st.check_silent_timeout(1_400_000_000, thr)); // edge-triggered only once
        assert!(st.link_down);
        // Requires 3 consecutive probes to recover
        assert!(st.record_probe(1, 2, 0, 1_500_000_000, 1, 0, 0, 0));
        assert!(st.link_down);
        assert!(st.record_probe(1, 3, 0, 1_600_000_000, 1, 0, 0, 0));
        assert!(st.link_down);
        assert!(st.record_probe(1, 4, 0, 1_700_000_000, 1, 0, 0, 0));
        assert!(!st.link_down);
    }

    #[test]
    fn permanent_step_reconverges_baseline_after_24h_horizon() {
        let mut bw = BaselineWindow::new();
        let base_ms = 5_000_000i64;
        let step_ms = 15_000_000i64;
        // 30 minutes quiet baseline at +5 ms.
        for min in 0..30i64 {
            bw.record(min * 60_000_000_000, base_ms);
        }
        // Permanent +10 ms step (to +15 ms) for 25 hours (1500 minutes).
        for min in 30..(30 + 1500) {
            let t_ns = min * 60_000_000_000;
            bw.record(t_ns, step_ms);
            if min == 30 + 720 {
                // At +12 h, excursion gate keeps baseline near original +5 ms.
                let est = bw.estimate_at(t_ns).unwrap();
                assert!(
                    (est - base_ms).abs() < 1_000_000,
                    "expected ~5 ms at +12h, got {est}"
                );
            }
        }
        // Past 24 h horizon (+25 h), baseline must have re-anchored to +15 ms.
        let t_end = (30 + 1500) * 60_000_000_000;
        let est_end = bw.estimate_at(t_end).unwrap();
        assert!(
            (est_end - step_ms).abs() < 1_000_000,
            "expected ~15 ms at +25h, got {est_end}"
        );
    }

    #[test]
    fn slow_5s_probe_interval_never_false_triggers_link_down() {
        let mut st = IncomingEdgeStats::new(0.2, 5000);
        let mut seq = 0u64;
        // Run 60 seconds with 1 probe every 5 seconds and 0% loss.
        for sec in 0..60i64 {
            let t_ns = (sec + 1) * 1_000_000_000;
            if sec % 5 == 0 {
                seq += 1;
                assert!(st.record_probe(1, seq, t_ns, t_ns + 10_000_000, 1, 0, 0, 0));
            }
            st.tick_1s(t_ns);
            let sn = st.snapshot(t_ns).unwrap();
            assert!(!sn.link_down, "false link_down at sec={sec}");
            assert_eq!(sn.loss_short, 0.0, "false loss at sec={sec}");
        }
        // Genuine blackout (> 3 * 5 s + 1 s = 16 s) must mark link_down.
        for extra in 1..=17i64 {
            let t_ns = (60 + extra) * 1_000_000_000;
            st.tick_1s(t_ns);
        }
        assert!(st.link_down, "expected link_down after 17 silent seconds");
        // Resuming 3 probes spaced 5 s apart must recover link_down cleanly.
        for step in 0..15i64 {
            let t_ns = (78 + step) * 1_000_000_000;
            if step % 5 == 0 {
                seq += 1;
                assert!(st.record_probe(1, seq, t_ns, t_ns + 10_000_000, 1, 0, 0, 0));
            }
            st.tick_1s(t_ns);
        }
        assert!(
            !st.link_down,
            "expected recovery after 3 healthy 5 s probes"
        );
    }

    #[test]
    fn adaptive_probe_ladder_promotes_pins_and_demotes() {
        let mut l = AdaptiveProbeLadder::new(100);
        assert_eq!(l.max_k(), 3);
        assert_eq!(l.current_interval_ms(), 100);

        // Without peer capability, stays at k=0 forever.
        l.update(1_000, false, false);
        l.update(1_000_000, false, false);
        assert_eq!(l.k(), 0);

        // With peer capability: 60s -> k=1 (200ms), +120s -> k=2 (400ms), +600s -> k=3 (800ms).
        l.update(1_000_000, true, false);
        l.update(1_059_900, true, false);
        assert_eq!(l.k(), 0);
        l.update(1_060_000, true, false);
        assert_eq!(l.k(), 1);
        assert_eq!(l.current_interval_ms(), 200);
        l.update(1_179_900, true, false);
        assert_eq!(l.k(), 1);
        l.update(1_180_000, true, false);
        assert_eq!(l.k(), 2);
        assert_eq!(l.current_interval_ms(), 400);
        l.update(1_779_900, true, false);
        assert_eq!(l.k(), 2);
        l.update(1_780_000, true, false);
        assert_eq!(l.k(), 3);
        assert_eq!(l.current_interval_ms(), 800);

        // Immediate demotion on pin trigger.
        l.update(1_780_100, true, true);
        assert_eq!(l.k(), 0);
        assert_eq!(l.current_interval_ms(), 100);

        // 60s pin after recovery triggers 1 pin-to-unpin transition (pin_flaps=1 => 2^1 = 2x hold),
        // so promotion to k=1 waits 120s quiet after pin expiry (W5 #3), and decays back after 600s.
        l.pin_after_recovery(2_000_000);
        l.update(2_059_000, true, false);
        assert_eq!(l.k(), 0);
        l.update(2_060_000, true, false);
        assert_eq!(l.k(), 0);
        assert_eq!(l.pin_flaps(), 1);
        assert_eq!(l.pin_flaps_total(), 1);
        l.update(2_120_000, true, false);
        assert_eq!(l.k(), 0);
        l.update(2_180_000, true, false);
        assert_eq!(l.k(), 1);

        // Optional adaptive_active_max_k cap (cap_k=1) stops promotion at k=1 (200ms).
        let mut lcap = AdaptiveProbeLadder::new(100);
        lcap.update_with_max_k(1_000, true, false, 1);
        lcap.update_with_max_k(61_000, true, false, 1);
        assert_eq!(lcap.k(), 1);
        lcap.update_with_max_k(900_000, true, false, 1);
        assert_eq!(lcap.k(), 1);

        // 300ms base caps at k=1 (600ms <= 1000ms, since 1200ms > 1000ms).
        let l300 = AdaptiveProbeLadder::new(300);
        assert_eq!(l300.max_k(), 1);

        // Sub-ms timer jitter at k=0 (99 ms gaps) must NEVER skip a probe tick!
        let mut lj = AdaptiveProbeLadder::new(100);
        for &t in &[100u64, 199, 298, 397, 496] {
            assert!(lj.should_send(t), "k=0 skipped tick at t={t}");
        }
        // At k=3 (800 ms), 799 ms elapsed sends while 699 ms skips.
        lj.update(1_000, true, false);
        lj.update(61_000, true, false);
        lj.update(181_000, true, false);
        lj.update(781_000, true, false);
        assert_eq!(lj.k(), 3);
        // The first three probes that carry k=3 keep the k=2 spacing (400 ms).
        for t in [781_000u64, 781_400, 781_800] {
            assert!(lj.should_send(t), "announce probe missing at t={t}");
        }
        assert!(!lj.should_send(782_499));
        assert!(lj.should_send(782_599));
    }

    #[test]
    fn adaptive_probe_ladder_announces_a_new_level_before_stretching() {
        let mut l = AdaptiveProbeLadder::new(100);
        let mut now = 1_000u64;
        l.update(now, true, false);
        assert!(l.should_send(now));
        let mut last = now;
        // The quiet holds are 60 s, 120 s and 600 s, counted from the previous promotion.
        for (promote_at, level, old_ms, new_ms) in [
            (61_000u64, 1u8, 100u64, 200u64),
            (181_000, 2, 200, 400),
            (781_000, 3, 400, 800),
        ] {
            // Probe at the current level until the quiet hold ends.
            while now + 100 < promote_at {
                now += 100;
                l.update(now, true, false);
                if l.should_send(now) {
                    last = now;
                }
            }
            let mut gaps = Vec::new();
            while gaps.len() < 4 {
                now += 100;
                l.update(now, true, false);
                if l.should_send(now) {
                    assert_eq!(l.k(), level);
                    gaps.push(now - last);
                    last = now;
                }
            }
            assert_eq!(gaps, [old_ms, old_ms, old_ms, new_ms], "k={level}");
        }
    }

    #[test]
    fn adaptive_probe_ladder_drops_the_announcement_when_it_backs_off() {
        fn at_k2() -> AdaptiveProbeLadder {
            let mut l = AdaptiveProbeLadder::new(100);
            l.update(1_000, true, false);
            l.update(61_000, true, false);
            l.update(181_000, true, false);
            assert_eq!(l.k(), 2);
            assert!(l.should_send(181_000));
            l
        }
        // Pinned: k=0 at once, a probe on every tick.
        let mut pinned = at_k2();
        pinned.update(181_100, true, true);
        assert!(pinned.should_send(181_100));
        assert_eq!((pinned.k(), pinned.announce_left), (0, 0));

        let mut recovered = at_k2();
        recovered.pin_after_recovery(181_100);
        assert_eq!((recovered.k(), recovered.announce_left), (0, 0));

        // A lower cap leaves no announcement to send at the spacing below the new level.
        let mut capped = at_k2();
        capped.update_with_max_k(181_100, true, false, 1);
        assert_eq!((capped.k(), capped.announce_left), (1, 0));
        assert!(!capped.should_send(181_100));
        assert!(capped.should_send(181_200));

        let mut gone = at_k2();
        gone.update(181_100, false, false);
        assert_eq!((gone.k(), gone.announce_left), (0, 0));
    }

    #[test]
    fn a_local_filter_reset_keeps_the_cadence_the_peer_sends_at() {
        const MS: i64 = 1_000_000;
        let mut st = IncomingEdgeStats::new(0.2, 100);
        assert!(st.record_probe(1, 1, 1_000 * MS, 1_001 * MS, 1, 0, 0, 0));
        st.apply_peer_advertisement(1, 1, 3, false);
        // A local clock step resets the filters; the peer goes on sending every 800 ms.
        st.reset_filters();
        // veerd's silence threshold at this cadence: 3.5 intervals, above its 300 ms floor.
        let thr_ns = st.effective_probe_interval_ms() as i64 * 7 / 2 * MS;
        assert!(!st.check_silent_timeout(1_501 * MS, thr_ns));

        // A restarted peer's cadence is the one its first probe carries.
        assert!(st.record_probe(2, 1, 2_000 * MS, 2_001 * MS, 1, 0, 0, 0));
        st.apply_peer_advertisement(2, 1, 0, false);
        assert_eq!(st.effective_probe_interval_ms(), 100);
    }

    #[test]
    fn peer_advertisement_counts_only_from_the_newest_probe() {
        let mut st = IncomingEdgeStats::new(0.2, 100);
        let feed = |st: &mut IncomingEdgeStats, epoch: u64, seq: u64, k: u8, pin: bool| {
            let t = seq as i64 * 100_000_000;
            let ok = st.record_probe(epoch, seq, t, t + 1_000_000, 1, 0, 0, 0);
            if ok {
                st.apply_peer_advertisement(epoch, seq, k, pin);
            }
            ok
        };

        // The first probe ever heard counts.
        assert!(feed(&mut st, 5, 10, 1, true));
        assert_eq!(st.effective_probe_interval_ms(), 200);
        assert!(st.peer_pin_requested);

        // Sent before the promotion and delivered after it: the peer is on k=2 now.
        assert!(feed(&mut st, 5, 12, 2, false));
        assert!(feed(&mut st, 5, 11, 0, true), "a reordered probe is valid");
        assert_eq!(st.effective_probe_interval_ms(), 400);
        assert!(!st.peer_pin_requested);

        // A replay and a probe from an older boot say nothing.
        assert!(!feed(&mut st, 5, 11, 0, true));
        assert!(!feed(&mut st, 4, 99, 0, true));
        st.apply_peer_advertisement(4, 12, 0, true);
        assert_eq!(st.effective_probe_interval_ms(), 400);
        assert!(!st.peer_pin_requested);

        // A restarted peer begins a new sequence, and its first probe counts.
        assert!(feed(&mut st, 6, 1, 1, true));
        assert_eq!(st.effective_probe_interval_ms(), 200);
        assert!(st.peer_pin_requested);
    }

    #[test]
    fn recompute_fit_scratch_bit_identical() {
        fn ref_recompute_fit(bw: &BaselineWindow) -> Option<(i64, i64, f64, f64)> {
            if bw.buckets.len() < 4 {
                return None;
            }
            let t0 = bw.anchor_t_ns?;
            let v0 = bw.anchor_val;
            let pts: Vec<(f64, f64)> = bw
                .buckets
                .iter()
                .map(|b| ((b.sample_ns - t0) as f64 / 1e9, (b.min_val_ns - v0) as f64))
                .collect();
            let mean_x = pts.iter().map(|(x, _)| *x).sum::<f64>() / pts.len() as f64;
            let mean_y = pts.iter().map(|(_, y)| *y).sum::<f64>() / pts.len() as f64;
            let var_x = pts.iter().map(|(x, _)| (x - mean_x).powi(2)).sum::<f64>();
            let slope = if var_x > 1e-6 {
                let cov = pts
                    .iter()
                    .map(|(x, y)| (x - mean_x) * (y - mean_y))
                    .sum::<f64>();
                cov / var_x
            } else {
                0.0
            };
            let mut resids: Vec<(f64, f64, f64)> = pts
                .into_iter()
                .map(|(x, y)| (x, y, y - (mean_y + slope * (x - mean_x))))
                .collect();
            resids.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
            let keep = (resids.len() / 2).max(2);
            let lower = &resids[..keep];
            let lx = lower.iter().map(|(x, _, _)| *x).sum::<f64>() / lower.len() as f64;
            let ly = lower.iter().map(|(_, y, _)| *y).sum::<f64>() / lower.len() as f64;
            let lvar = lower.iter().map(|(x, _, _)| (x - lx).powi(2)).sum::<f64>();
            let lslope = if lvar > 1e-6 {
                let lcov = lower
                    .iter()
                    .map(|(x, y, _)| (x - lx) * (y - ly))
                    .sum::<f64>();
                (lcov / lvar).clamp(-MAX_CLOCK_DRIFT_NS_PER_S, MAX_CLOCK_DRIFT_NS_PER_S)
            } else {
                0.0
            };
            let min_intercept = lower
                .iter()
                .map(|(x, y, _)| y - lslope * x)
                .fold(f64::INFINITY, f64::min);
            Some((t0, v0, lslope, min_intercept))
        }

        let mut bw = BaselineWindow::new();
        let base = 9_000_000_000_000i64;
        for min in 0..1450i64 {
            let t = min * 60_000_000_000;
            let noise = (min.wrapping_mul(37) % 19) * 50_000;
            let sample = base + min * 12_500 + noise;
            bw.record(t, sample);
            if min == 3 || min == 15 || min == 120 || min == 1445 {
                let got = bw.recompute_fit().unwrap();
                let exp = ref_recompute_fit(&bw).unwrap();
                assert_eq!(got.0, exp.0);
                assert_eq!(got.1, exp.1);
                assert_eq!(
                    got.2.to_bits(),
                    exp.2.to_bits(),
                    "slope mismatch at min={min}"
                );
                assert_eq!(
                    got.3.to_bits(),
                    exp.3.to_bits(),
                    "intercept mismatch at min={min}"
                );
            }
        }
    }

    #[test]
    fn h19_detrended_divergence_immune_to_100ppm_drift() {
        // Gate W3 P2-9: 100 ppm relative crystal drift (100_000 ns/s) creates ~3.5 ms raw
        // `ewma_fast - ewma_slow` lag at alpha=0.2, which must NOT pin H17 once baseline slope fits.
        let mut st = IncomingEdgeStats::new(0.2, 200);
        let base_off = 50_000_000_000i64;
        let drift_ns_per_s = 100_000i64; // 100 ppm
        let mut seq = 0u64;
        for t_s in 1..=420i64 {
            let rx_ns = t_s * 1_000_000_000;
            let raw_off = base_off + t_s * drift_ns_per_s;
            let tx_ns = rx_ns - raw_off;
            seq += 1;
            assert!(st.record_probe(1, seq, tx_ns, rx_ns, 1, 0, 0, 0));
            st.tick_1s(rx_ns);
        }
        assert!(
            st.divergence_ns().abs() > 3_000_000.0,
            "raw divergence should exceed 3 ms at 100 ppm, got {}",
            st.divergence_ns()
        );
        assert!(
            !st.is_h17_excursion_pinned(420 * 1_000_000_000),
            "detrended H19 divergence must NOT pin H17 under pure 100 ppm crystal drift (detrended={})",
            st.detrended_divergence_ns()
        );

        // Real +6 ms one-way congestion step MUST still pin H17 promptly.
        for t_s in 421..=430i64 {
            let rx_ns = t_s * 1_000_000_000;
            let raw_off = base_off + t_s * drift_ns_per_s + 6_000_000;
            let tx_ns = rx_ns - raw_off;
            seq += 1;
            assert!(st.record_probe(1, seq, tx_ns, rx_ns, 1, 0, 0, 0));
            st.tick_1s(rx_ns);
        }
        assert!(st.is_h17_excursion_pinned(430 * 1_000_000_000));
    }

    #[test]
    fn a_recovered_peer_has_a_measurement_at_once_and_it_is_fresh() {
        const MS: i64 = 1_000_000;
        let mut st = IncomingEdgeStats::new(0.2, 100);
        let hear = |st: &mut IncomingEdgeStats, q: u64, owd: i64| {
            let tx = q as i64 * 100 * MS;
            st.record_probe(1, q, tx, tx + owd * MS, 1, 0, 0, 0);
        };
        for q in 1..=20 {
            hear(&mut st, q, 30);
            if q % 10 == 0 {
                st.tick_1s(q as i64 * 100 * MS + 50 * MS);
            }
        }
        assert!(st.check_silent_timeout(2_500 * MS, 350 * MS));
        for (q, owd) in [(26, 52), (27, 50), (28, 51)] {
            hear(&mut st, q, owd);
        }
        assert!(!st.link_down);
        st.reset_ewma_for_recovery();
        let sn = st
            .snapshot(2_860 * MS)
            .expect("the edge must not vanish until the next 1 s tick");
        assert_eq!(
            sn.raw_offset_ns,
            50 * MS,
            "minimum after the outage, not the old 30 ms"
        );
        st.tick_1s(3_000 * MS);
        assert_eq!(st.snapshot(3_000 * MS).unwrap().raw_offset_ns, 50 * MS);
    }

    #[test]
    fn delayed_recovery_probes_do_not_inflate_the_delay_for_long() {
        const MS: i64 = 1_000_000;
        // `phase`: which probe slot of the 1 s tick the outage starts in. The longer outage leaves
        // no earlier probe in the second of the recovery.
        for (phase, lost) in (0..10u64).flat_map(|p| [(p, 5), (p, 12)]) {
            let mut st = IncomingEdgeStats::new(0.2, 100);
            let (first_lost, first_back) = (101 + phase, 101 + phase + lost);
            let mut recovered = 0;
            let mut settled = None;
            for q in 1..=200u64 {
                let tx = q as i64 * 100 * MS;
                st.check_silent_timeout(tx, 350 * MS);
                if !(first_lost..first_back).contains(&q) {
                    // The first 3 probes after the outage still sat in the queue.
                    let owd = if (first_back..first_back + 3).contains(&q) {
                        330
                    } else {
                        30
                    };
                    let was_down = st.link_down;
                    st.record_probe(1, q, tx, tx + owd * MS, 1, 0, 0, 0);
                    if was_down && !st.link_down {
                        st.reset_ewma_for_recovery();
                        recovered = q;
                        assert_eq!(st.snapshot(tx).unwrap().raw_offset_ns, 330 * MS);
                    }
                }
                if q % 10 == 0 {
                    st.tick_1s(tx + 50 * MS);
                }
                let near = st.snapshot(tx).is_some_and(|s| s.raw_offset_ns < 32 * MS);
                if recovered > 0 && near && settled.is_none() {
                    settled = Some(q);
                } else if recovered > 0 && !near {
                    settled = None;
                }
            }
            assert_eq!(recovered, first_back + 2, "phase {phase}/{lost}");
            let took = settled.expect("back at 30 ms") - recovered;
            assert!(
                took <= 20,
                "phase {phase}/{lost}: {took} probes until back at 30 ms"
            );
            assert!(
                st.divergence_ns().abs() < MS as f64,
                "phase {phase}/{lost}: slow filter still off"
            );
        }
    }

    #[test]
    fn iface_rate_ignores_windows_under_half_a_second() {
        const MS: i64 = 1_000_000;
        let mut t = IfaceRateTracker::default();
        assert_eq!(t.update(0, 1_000 * MS), 0.0);
        assert_eq!(t.update(1_000_000, 2_000 * MS), 8.0);
        assert_eq!(
            t.update(1_900_000, 2_070 * MS),
            8.0,
            "kept, not 100 Mbps over 70 ms"
        );
        assert_eq!(
            t.update(3_000_000, 3_000 * MS),
            16.0,
            "the skipped sample is not lost"
        );
        assert_eq!(
            t.update(10, 3_010 * MS),
            16.0,
            "a recreated interface restarts the window"
        );
        assert_eq!(t.update(125_010, 4_010 * MS), 1.0);
    }

    #[test]
    fn fresh_loss_needs_a_live_fast_probed_peer_without_background_loss() {
        const MS: i64 = 1_000_000;
        let feed = |st: &mut IncomingEdgeStats, seqs: &[u64]| {
            for &q in seqs {
                let t = q as i64 * 100 * MS;
                st.record_probe(1, q, t, t + MS, 1, 0, 0, 0);
            }
        };
        let at = |q: i64| q * 100 * MS + MS;
        let mut st = IncomingEdgeStats::new(0.3, 100);
        assert!(!st.has_fresh_loss(at(50)), "never heard");
        feed(&mut st, &(1..=100).collect::<Vec<_>>());
        assert!(!st.has_fresh_loss(at(100) + 100 * MS));
        assert!(
            st.has_fresh_loss(at(100) + 150 * MS),
            "next probe is overdue"
        );
        feed(&mut st, &[102]);
        assert!(st.has_fresh_loss(at(102)));
        assert!(
            st.loss_short() < 0.05,
            "the 100-probe average has not caught up"
        );
        feed(&mut st, &(103..=112).collect::<Vec<_>>());
        assert!(!st.has_fresh_loss(at(112)), "ages out after 10 probes");
        assert!(st.check_silent_timeout(at(112) + 400 * MS, 350 * MS));
        assert!(
            !st.has_fresh_loss(at(112) + 400 * MS),
            "a silent peer is down, not lossy"
        );

        let mut young = IncomingEdgeStats::new(0.3, 100);
        feed(
            &mut young,
            &(1..=20).filter(|q| q % 4 != 0).collect::<Vec<_>>(),
        );
        assert!(
            !young.has_fresh_loss(at(19)),
            "no history to compare with yet"
        );

        let mut steady = IncomingEdgeStats::new(0.3, 100);
        feed(
            &mut steady,
            &(1..=200).filter(|q| q % 20 != 0).collect::<Vec<_>>(),
        );
        feed(&mut steady, &[201]);
        assert!(
            !steady.has_fresh_loss(at(201)),
            "steady 5% loss is not an onset"
        );

        let mut slow = IncomingEdgeStats::new(0.3, 1000);
        feed(&mut slow, &[1, 2, 5]);
        assert!(
            !slow.has_fresh_loss(at(5)),
            "too slow to describe the present"
        );
    }
}
