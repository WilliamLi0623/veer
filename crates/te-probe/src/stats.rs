use std::collections::VecDeque;

const SHORT_LOSS_WINDOW: usize = 100;
const LONG_LOSS_WINDOW: usize = 1000;
const BASELINE_BUCKET_NS: i64 = 60 * 1_000_000_000; // 60s buckets
const BASELINE_BUCKETS: usize = 10; // 10-minute rolling baseline minimum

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

/// Rolling minimum buckets in i64 nanoseconds so baseline anchors stay quasi-static
/// during transient one-way congestion or netem delay injection.
#[derive(Debug, Clone)]
struct BaselineWindow {
    buckets: VecDeque<(i64, i64)>, // (bucket_id, min_raw_offset_ns)
}

impl BaselineWindow {
    fn new() -> Self {
        Self {
            buckets: VecDeque::with_capacity(BASELINE_BUCKETS + 1),
        }
    }

    fn reset(&mut self) {
        self.buckets.clear();
    }

    fn record(&mut self, now_ns: i64, raw_offset_ns: i64) {
        let bucket = now_ns / BASELINE_BUCKET_NS;
        if let Some((last_b, min_v)) = self.buckets.back_mut() {
            if *last_b == bucket {
                if raw_offset_ns < *min_v {
                    *min_v = raw_offset_ns;
                }
                return;
            }
        }
        self.buckets.push_back((bucket, raw_offset_ns));
        while self.buckets.len() > BASELINE_BUCKETS {
            self.buckets.pop_front();
        }
        while let Some((b, _)) = self.buckets.front() {
            if bucket - *b >= BASELINE_BUCKETS as i64 {
                self.buckets.pop_front();
            } else {
                break;
            }
        }
    }

    fn min(&self) -> Option<i64> {
        self.buckets.iter().map(|(_, v)| *v).min()
    }
}

/// Incoming packet-loss tracker using sequence gaps over 100-pkt and 1000-pkt windows.
#[derive(Debug, Default, Clone)]
struct LossWindow {
    last_seq: Option<u64>,
    short_ring: VecDeque<bool>, // true = received, false = lost
    long_ring: VecDeque<bool>,
}

impl LossWindow {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn push(&mut self, received: bool) {
        self.short_ring.push_back(received);
        if self.short_ring.len() > SHORT_LOSS_WINDOW {
            self.short_ring.pop_front();
        }
        self.long_ring.push_back(received);
        if self.long_ring.len() > LONG_LOSS_WINDOW {
            self.long_ring.pop_front();
        }
    }

    fn record_seq(&mut self, seq: u64) {
        if let Some(prev) = self.last_seq {
            if seq > prev {
                let gap = (seq - prev - 1).min(LONG_LOSS_WINDOW as u64);
                for _ in 0..gap {
                    self.push(false);
                }
                self.push(true);
                self.last_seq = Some(seq);
            }
        } else {
            self.push(true);
            self.last_seq = Some(seq);
        }
    }

    fn ratio(ring: &VecDeque<bool>) -> f64 {
        if ring.is_empty() {
            return 0.0;
        }
        let lost = ring.iter().filter(|&&r| !r).count();
        lost as f64 / ring.len() as f64
    }

    fn short_ratio(&self) -> f64 {
        Self::ratio(&self.short_ring)
    }

    fn long_ratio(&self) -> f64 {
        Self::ratio(&self.long_ring)
    }
}

#[derive(Debug, Clone)]
pub struct EdgeSnapshot {
    pub peer_epoch: u16,
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    pub p95_offset_ns: i64,
    #[allow(dead_code)]
    pub ewma_delta_ms: f64,
    pub jitter_ms: f64,
    pub loss_short: f64,
    pub loss_long: f64,
    pub rx_count: u64,
    pub last_rx_ns: i64,
    pub last_seq: u64,
    pub last_raw_ns: i64,
    pub train_est_mbps: f64,
}

/// Per-incoming-directed-edge telemetry state using i64-anchored relative deltas
/// so EWMA arithmetic never loses precision on huge monotonic clock offsets.
#[derive(Debug, Clone)]
pub struct IncomingEdgeStats {
    pub peer_epoch: u16,
    pub replay: ReplayWindow,
    loss: LossWindow,
    baseline: BaselineWindow,
    anchor_ns: Option<i64>,
    ewma_delta_ns: Option<f64>,
    alpha: f64,
    sec_samples: Vec<i64>, // relative to anchor_ns
    last_raw_offset_ns: Option<i64>,
    prev_raw_offset_ns: Option<i64>,
    pub jitter_ns: f64,
    pub p95_offset_ns: i64,
    pub rx_count: u64,
    pub last_rx_ns: i64,
    pub last_seq: u64,
    pub replay_drops: u64,
    pub epoch_resets: u64,
    // Packet train state (20 x 1200 B)
    active_train_id: u32,
    train_rx_times: Vec<i64>,
    train_pkt_bytes: usize,
    pub train_est_mbps: f64,
    // Step detection helper: EWMA delta change over last tick
    pub last_tick_delta_ns: Option<i64>,
    prev_tick_ewma_ns: Option<f64>,
}

impl IncomingEdgeStats {
    pub fn new(alpha: f64) -> Self {
        Self {
            peer_epoch: 0,
            replay: ReplayWindow::default(),
            loss: LossWindow::default(),
            baseline: BaselineWindow::new(),
            anchor_ns: None,
            ewma_delta_ns: None,
            alpha,
            sec_samples: Vec::with_capacity(32),
            last_raw_offset_ns: None,
            prev_raw_offset_ns: None,
            jitter_ns: 0.0,
            p95_offset_ns: 0,
            rx_count: 0,
            last_rx_ns: 0,
            last_seq: 0,
            replay_drops: 0,
            epoch_resets: 0,
            active_train_id: 0,
            train_rx_times: Vec::with_capacity(24),
            train_pkt_bytes: 0,
            train_est_mbps: 0.0,
            last_tick_delta_ns: None,
            prev_tick_ewma_ns: None,
        }
    }

    pub fn reset_filters(&mut self) {
        self.loss.reset();
        self.baseline.reset();
        self.anchor_ns = None;
        self.ewma_delta_ns = None;
        self.sec_samples.clear();
        self.last_raw_offset_ns = None;
        self.prev_raw_offset_ns = None;
        self.jitter_ns = 0.0;
        self.p95_offset_ns = 0;
        self.last_tick_delta_ns = None;
        self.prev_tick_ewma_ns = None;
    }

    /// Returns Ok(true) if accepted, Ok(false) if replayed/dropped.
    pub fn record_probe(&mut self, epoch: u16, seq: u64, tx_raw_ns: i64, rx_raw_ns: i64) -> bool {
        if self.peer_epoch != 0 && epoch != self.peer_epoch {
            // Peer restarted: reset replay window and all filters immediately.
            self.replay.reset();
            self.reset_filters();
            self.epoch_resets += 1;
        }
        self.peer_epoch = epoch;

        if !self.replay.check_and_record(seq) {
            self.replay_drops += 1;
            return false;
        }

        let raw_offset_ns = rx_raw_ns.saturating_sub(tx_raw_ns);
        let anchor = *self.anchor_ns.get_or_insert(raw_offset_ns);
        let rel_ns = raw_offset_ns.saturating_sub(anchor);

        // RFC 3550 jitter: J += (|D| - J) / 16
        if let Some(prev) = self.prev_raw_offset_ns {
            let d = (raw_offset_ns as i128 - prev as i128).abs() as f64;
            self.jitter_ns += (d - self.jitter_ns) / 16.0;
        }
        self.prev_raw_offset_ns = Some(raw_offset_ns);
        self.last_raw_offset_ns = Some(raw_offset_ns);

        if self.sec_samples.len() < 256 {
            self.sec_samples.push(rel_ns);
        }
        self.loss.record_seq(seq);
        self.baseline.record(rx_raw_ns, raw_offset_ns);
        self.rx_count += 1;
        self.last_rx_ns = rx_raw_ns;
        self.last_seq = seq;
        true
    }

    pub fn record_train_pkt(&mut self, train_id: u32, pkt_len: usize, rx_raw_ns: i64) {
        if train_id != self.active_train_id {
            self.finalize_train();
            self.active_train_id = train_id;
            self.train_rx_times.clear();
            self.train_pkt_bytes = pkt_len;
        }
        if self.train_rx_times.len() < 64 {
            self.train_rx_times.push(rx_raw_ns);
        }
        if self.train_rx_times.len() >= 20 {
            self.finalize_train();
        }
    }

    pub fn finalize_train(&mut self) {
        if self.train_rx_times.len() >= 5 {
            self.train_rx_times.sort_unstable();
            let first = *self.train_rx_times.first().unwrap();
            let last = *self.train_rx_times.last().unwrap();
            let span_ns = last.saturating_sub(first);
            if span_ns > 0 {
                let bytes = (self.train_rx_times.len() - 1) * self.train_pkt_bytes;
                let mbps = (bytes as f64 * 8.0) / (span_ns as f64 / 1000.0);
                if mbps.is_finite() && mbps > 0.0 {
                    self.train_est_mbps = mbps;
                }
            }
        }
        self.train_rx_times.clear();
    }

    /// 1-second linear EWMA update over the 1-second window minimum (preserves gauge cancellation).
    pub fn tick_1s(&mut self) {
        if self.sec_samples.is_empty() {
            return;
        }
        self.sec_samples.sort_unstable();
        let min_rel = self.sec_samples[0];
        let p95_idx = ((self.sec_samples.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(self.sec_samples.len() - 1);
        let p95_rel = self.sec_samples[p95_idx];
        let anchor = self.anchor_ns.unwrap_or(0);
        self.p95_offset_ns = anchor.saturating_add(p95_rel);

        let min_f = min_rel as f64;
        let new_ewma = match self.ewma_delta_ns {
            None => min_f,
            Some(prev) => self.alpha * min_f + (1.0 - self.alpha) * prev,
        };
        if let Some(prev_tick) = self.prev_tick_ewma_ns {
            self.last_tick_delta_ns = Some((new_ewma - prev_tick).round() as i64);
        }
        self.prev_tick_ewma_ns = Some(new_ewma);
        self.ewma_delta_ns = Some(new_ewma);
        self.sec_samples.clear();
    }

    pub fn snapshot(&self) -> Option<EdgeSnapshot> {
        let anchor = self.anchor_ns?;
        let ewma_rel = self.ewma_delta_ns?;
        let raw_offset_ns = anchor.saturating_add(ewma_rel.round() as i64);
        let baseline_offset_ns = self.baseline.min().unwrap_or(raw_offset_ns);
        Some(EdgeSnapshot {
            peer_epoch: self.peer_epoch,
            raw_offset_ns,
            baseline_offset_ns,
            p95_offset_ns: self.p95_offset_ns,
            ewma_delta_ms: ewma_rel / 1_000_000.0,
            jitter_ms: self.jitter_ns / 1_000_000.0,
            loss_short: self.loss.short_ratio(),
            loss_long: self.loss.long_ratio(),
            rx_count: self.rx_count,
            last_rx_ns: self.last_rx_ns,
            last_seq: self.last_seq,
            last_raw_ns: self.last_raw_offset_ns.unwrap_or(raw_offset_ns),
            train_est_mbps: self.train_est_mbps,
        })
    }
}

/// Tracks interface byte counters from /sys/class/net/<iface>/statistics/{rx,tx}_bytes.
#[derive(Debug, Default, Clone)]
pub struct IfaceRateTracker {
    last_bytes: Option<u64>,
    last_ns: i64,
    pub util_mbps: f64,
}

impl IfaceRateTracker {
    pub fn update(&mut self, bytes: u64, now_ns: i64) -> f64 {
        if let Some(prev) = self.last_bytes {
            let dt_ns = now_ns.saturating_sub(self.last_ns);
            if dt_ns > 0 && bytes >= prev {
                let db = bytes - prev;
                self.util_mbps = (db as f64 * 8.0) / (dt_ns as f64 / 1000.0);
            }
        }
        self.last_bytes = Some(bytes);
        self.last_ns = now_ns;
        self.util_mbps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_basics() {
        let mut w = ReplayWindow::default();
        assert!(!w.check_and_record(0));
        assert!(w.check_and_record(10));
        assert!(!w.check_and_record(10));
        assert!(w.check_and_record(8));
        assert!(!w.check_and_record(8));
        assert!(w.check_and_record(100));
        assert!(!w.check_and_record(35)); // too old (100-35=65>=64)
        assert!(w.check_and_record(37)); // within 64
    }

    #[test]
    fn anchored_ewma_preserves_precision_on_huge_offset() {
        let mut st = IncomingEdgeStats::new(0.2);
        let huge_offset: i64 = 10_000_000_000_000_000; // ~115 days in ns (> f64 53-bit exact range!)
        for i in 1..=10u64 {
            let tx = (i as i64) * 100_000_000;
            let rx = tx + huge_offset + 5_000_000; // +5 ms
            assert!(st.record_probe(1, i, tx, rx));
        }
        st.tick_1s();
        let s1 = st.snapshot().unwrap();
        assert_eq!(s1.raw_offset_ns, huge_offset + 5_000_000);

        // Inject +20 ms one-way step
        for i in 11..=20u64 {
            let tx = (i as i64) * 100_000_000;
            let rx = tx + huge_offset + 25_000_000;
            assert!(st.record_probe(1, i, tx, rx));
        }
        st.tick_1s();
        let s2 = st.snapshot().unwrap();
        // 0.2 * 20ms + 0.8 * 0ms = 4.0 ms
        assert_eq!(s2.raw_offset_ns - s1.raw_offset_ns, 4_000_000);
        // Baseline stays locked at original minimum!
        assert_eq!(s2.baseline_offset_ns, huge_offset + 5_000_000);
    }

    #[test]
    fn epoch_change_resets_window_and_filters() {
        let mut st = IncomingEdgeStats::new(0.2);
        assert!(st.record_probe(1, 500, 1000, 5_001_000));
        st.tick_1s();
        assert!(st.record_probe(2, 1, 2000, 5_002_000));
        st.tick_1s();
        assert_eq!(st.epoch_resets, 1);
        assert_eq!(st.peer_epoch, 2);
        assert_eq!(st.last_seq, 1);
    }

    #[test]
    fn loss_window_counts_gaps() {
        let mut st = IncomingEdgeStats::new(0.2);
        let mut seq = 0u64;
        for i in 0..1000u64 {
            seq += if i % 100 == 50 { 2 } else { 1 }; // ~1% loss
            assert!(st.record_probe(1, seq, (seq as i64) * 1_000_000, (seq as i64) * 1_000_000 + 10_000_000));
        }
        st.tick_1s();
        let snap = st.snapshot().unwrap();
        assert!(snap.loss_long > 0.007 && snap.loss_long < 0.013, "loss={}", snap.loss_long);
    }
}
