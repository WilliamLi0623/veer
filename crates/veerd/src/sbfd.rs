// SPDX-License-Identifier: MIT OR Apache-2.0
//! Authenticated S-BFD-style 20 ms end-to-end keepalive probe for Color 30.
//! Hardened per Mythos Stage 3 review (closes C2, M1, M2, M3, M4):
//!   - Derived `SbfdKey` computed ONCE at startup (never per-packet).
//!   - Explicit `fast_probe_src` overlay bind (never `0.0.0.0:0`).
//!   - Strict anti-replay (`seq > last_seq`), `src == expected_dst`, and freshness check.
//!   - Re-arm zeroes timestamps and requires >= 3 replies before failover is armed.
//!   - Continuous probing while on backup + 10 s uninterrupted primary hold before recovery.

use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use veer_common::NodeId;

pub const SBFD_MAGIC: &[u8; 4] = b"SBFD";
pub const SBFD_WIRE_LEN: usize = 48;
pub const SBFD_FLAG_REPLY: u8 = 0x01;
/// Set on `v0.7.0+` S-BFD probes to opt in to multi-path slot-1 reflector replies (`PR 3b` R1).
/// `v0.6.0` reflectors read only bit 0 (`SBFD_FLAG_REPLY`) and answer with one legacy reply.
pub const SBFD_FLAG_MULTI_OK: u8 = 0x02;
pub const SBFD_LEG_LEGACY: u8 = 0;
pub const SBFD_LEG_PRIMARY: u8 = 1;
pub const SBFD_LEG_BACKUP: u8 = 2;
pub const SBFD_MIN_ARM_REPLIES: u64 = 3;
pub const SBFD_MAX_FRESHNESS_NS: u64 = 1_000_000_000; // 1 s
pub const SBFD_RECOVERY_HOLD_NS: u64 = 10_000_000_000; // 10 s
/// Failed paths remembered at most; the oldest is evicted.
pub const SBFD_FAILED_PATHS_MAX: usize = 4;
/// How long slot 0 waits on a silent remembered path before the next one gets its turn.
pub const SBFD_ROTATE_NS: u64 = 30_000_000_000; // 30 s
/// Time without any reply after which a probe's silence is evidence about its path (the backup
/// timeout if that is longer).
pub const SBFD_SILENT_AFTER_NS: u64 = 2_000_000_000; // 2 s
/// Shortest window over which a slot 0 that never armed is judged (ten primary timeouts if longer).
pub const SBFD_NEVER_ARMED_WINDOW_NS: u64 = 2_000_000_000; // 2 s
/// Slot-0 probes that must have gone out inside that window.
pub const SBFD_NEVER_ARMED_MIN_SENDS: u32 = 20;
/// How long a path slot 1 found silent still counts as silent after the slot has left it.
pub const SBFD_UNANSWERED_HOLD_NS: u64 = 30_000_000_000; // 30 s
/// Probe ticks remembered for the verdict's evidence, at least (5.12 s at 20 ms).
pub const SBFD_TICKS: usize = 256;
/// Time the remembered ticks span at least: a round trip within the freshness bound and the pending
/// limit fit, however short the probe interval.
pub const SBFD_TICK_SPAN_NS: u64 = 4_000_000_000; // 4 s
/// How long after slot 0's first answer older probes are still awaited, at least: replies released
/// together reach the headend in any order.
pub const SBFD_REORDER_GRACE_NS: u64 = 30_000_000; // 30 ms
/// A verdict still undecided this long after it fell due, plus slot 1's round trip, is dropped.
pub const SBFD_PENDING_NS: u64 = 2_000_000_000; // 2 s

/// One probe tick: the two slots' probes carry the same sequence number.
#[derive(Debug, Clone, Copy, Default)]
struct Tick {
    seq: u64,
    tx_ns: u64,
    bk_sent: bool,
    /// A fresh reply to this slot's probe has come back.
    answered: [bool; 2],
    /// Arrival of the first reply to slot 0's probe.
    pri_rx_ns: u64,
    /// Arrival of the first copy of slot 1's reply.
    bk_rx_ns: u64,
    lag_sampled: bool,
    /// The primary- and backup-marked copies whose lag has been sampled.
    marked_sampled: [bool; 2],
}

/// Whether a failover verdict can be acted on at present.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SbfdGate {
    #[default]
    Open,
    /// The plan is about other paths, or a probe table is dirty: the late-arm window restarts.
    Stale,
    /// Route writes are frozen.
    Frozen,
}

/// A verdict that has fallen due and waits for slot 1's evidence, or to be acted on.
#[derive(Debug, Clone, Copy, Default)]
struct Pending {
    since_ns: u64,
    /// When the primary's timeout ran out.
    expiry_ns: u64,
    /// Sequence number of slot 0's last accepted reply when it fell due.
    after_seq: u64,
    /// Last accepted primary reply before this evidence episode began.
    last_pri_rx_ns: u64,
    /// Accepted primary replies received while evidence was being collected.
    primary_replies: u64,
    late: bool,
    /// Decided for failover.
    go: bool,
    go_ns: u64,
    /// What was left of the late-arm window when the verdict fell due.
    budget_ns: u64,
    /// Acting on it was refused or failed at least once.
    refused: bool,
    /// An install of it failed: not tried again once slot 0 has answered, as `main` would not.
    install_failed: bool,
    /// The gate was open at a time the verdict would have been offered without the wait: only
    /// then is it given.
    open_seen: bool,
    /// The next such time.
    next_try_ns: u64,
}

/// Longest back-off after a failed install, unless twice the primary timeout is longer still.
const SBFD_INSTALL_BACKOFF_CAP_NS: u64 = 1_000_000_000;
/// Failed installs of one session are logged no more often than this.
const SBFD_INSTALL_WARN_NS: u64 = 10_000_000_000;
/// Slot-1 replies this many probe intervals apart end a silence of slot 1. Its sparsest steady
/// probes are five apart.
const SBFD_BK_SILENCE_TICKS: u64 = 10;

/// How long the worker leaves a session alone after its `failures`th consecutive failed install:
/// twice the primary timeout, doubled for each further failure, up to the cap.
pub fn sbfd_install_backoff_ns(failures: u32, pri_timeout_ns: u64) -> u64 {
    let base = pri_timeout_ns.saturating_mul(2);
    let doubled = 1u64 << failures.saturating_sub(1).min(32);
    base.saturating_mul(doubled)
        .min(base.max(SBFD_INSTALL_BACKOFF_CAP_NS))
}

/// One session's run of failed installs.
#[derive(Debug, Clone, Copy, Default)]
pub struct SbfdInstallRetry {
    failures: u32,
    /// The path generations they were counted on.
    gens: (u64, u64),
    /// The slot-0 sequence number past which the verdict that last failed is given up.
    after_seq: u64,
    warned_ns: Option<u64>,
}

impl SbfdInstallRetry {
    /// Counts a failed install on the paths of `gens`, of a verdict that is given up once slot 0
    /// answers past `after_seq`: the back-off to leave, and whether to log.
    pub fn failed(
        &mut self,
        gens: (u64, u64),
        after_seq: u64,
        now_ns: u64,
        pri_timeout_ns: u64,
    ) -> (u64, bool) {
        self.rebound(gens);
        (self.gens, self.after_seq) = (gens, after_seq);
        self.failures = self.failures.saturating_add(1);
        let warn = self
            .warned_ns
            .is_none_or(|t| now_ns.saturating_sub(t) >= SBFD_INSTALL_WARN_NS);
        if warn {
            self.warned_ns = Some(now_ns);
        }
        (sbfd_install_backoff_ns(self.failures, pri_timeout_ns), warn)
    }

    /// Ends the run if a slot has been bound to a new path since, and says whether it did: what
    /// failed for the old paths is no reason to wait before trying the new ones.
    pub fn rebound(&mut self, gens: (u64, u64)) -> bool {
        let rebound = self.failures > 0 && self.gens != gens;
        if rebound {
            self.failures = 0;
        }
        rebound
    }

    /// Whether the worker still leaves the session alone at `now_ns`, under the back-off that ends
    /// at `until_ns`. A run of failed installs ends, and its back-off with it, once a slot has
    /// been bound to a new path or slot 0, last accepted at `pri_seq`, has answered past the
    /// verdict that failed: nothing is left to try again, and a later outage owes it no wait.
    pub fn backing_off(
        &mut self,
        until_ns: &mut u64,
        gens: (u64, u64),
        pri_seq: u64,
        now_ns: u64,
    ) -> bool {
        if self.rebound(gens) || self.answered(pri_seq) {
            *until_ns = 0;
        }
        now_ns < *until_ns
    }

    /// Ends the run once slot 0 has answered past the verdict that last failed, and says whether it
    /// did.
    fn answered(&mut self, pri_seq: u64) -> bool {
        let answered = self.failures > 0 && pri_seq > self.after_seq;
        if answered {
            self.failures = 0;
        }
        answered
    }

    /// After an evaluation of `st`: a failed verdict that is neither on offer any more nor due
    /// again was given up without an install.
    pub fn lapse_if_given_up(&mut self, st: &SbfdSessionState, due: bool) {
        if !due && !st.failed_verdict_pending() {
            self.lapsed();
        }
    }

    /// An install succeeded: the next failure is a first one again.
    pub fn succeeded(&mut self) {
        *self = Self::default();
    }

    /// The failed verdict was given up without an install: the next failure is a first one again,
    /// without logging any faster.
    pub fn lapsed(&mut self) {
        self.failures = 0;
    }
}

/// What the gap is judged with.
#[derive(Debug, Clone, Copy)]
struct GapInput {
    after_seq: u64,
    /// Sequence floor of slot 1's path.
    bk_floor: u64,
    now_ns: u64,
    tick_ns: u64,
    /// `(min, max)` of each slot's recent round trips.
    rtt: [(u64, u64); 2],
    /// How much later than its first copy a legacy slot-1 reply has been arriving.
    lag_ns: u64,
    /// The same for the slowest copy of any leg: until then a reply can still arrive.
    late_ns: u64,
    /// The last time a reply arrived after its probe was already overdue, as replies came back
    /// from a silence: they were held.
    held_rx_ns: u64,
}

/// The slot-1 probes sent in one hypothesis's window.
#[derive(Debug, Clone, Copy, Default)]
struct Window {
    from_ns: i64,
    to_ns: i64,
    sent: u32,
    answered: u32,
    /// Neither answered nor overdue.
    pending: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judgement {
    Go,
    Wait,
    /// Slot 1 lost every probe of one window. Final once slot 0 has answered again.
    Block,
    /// Slot 0 answered every probe after all: there is no gap.
    Answered,
}

#[derive(Debug, Clone, Copy)]
struct GapView {
    judgement: Judgement,
    /// Slot 0 has answered again and no probe before that answer is still awaited.
    closed: bool,
    /// Older probes are still awaited because slot 0 has only just answered.
    settling: bool,
    /// Hypothesis A, the headend's egress; hypothesis B, the peer, a shared return or the
    /// headend's ingress.
    #[cfg_attr(not(test), allow(dead_code))]
    windows: [Window; 2],
}

/// Judges the slot-0 probes lost after `after_seq` against the slot-1 probes that would have met
/// the same event. A probe counts as lost only once it is overdue.
fn judge_gap(ticks: &[Tick], g: &GapInput) -> GapView {
    let view = |judgement, closed, windows| GapView {
        judgement,
        closed,
        settling: false,
        windows,
    };
    let overdue = |t: &Tick, slot: usize| {
        let lag = if slot == 1 { g.late_ns } else { 0 };
        g.now_ns
            >= t.tx_ns
                .saturating_add(g.rtt[slot].1)
                .saturating_add(lag)
                .saturating_add(g.tick_ns)
    };
    let after = || ticks.iter().filter(|t| t.seq > g.after_seq);
    let mut windows = [Window::default(); 2];
    // Nothing sent since: no evidence either way.
    if after().next().is_none() {
        return view(Judgement::Go, false, windows);
    }
    let back = after().filter(|t| t.answered[0]).map(|t| t.seq).min();
    // A probe older than an answered one is not lost until the replies sent with it are in.
    let first_rx = after().filter(|t| t.answered[0]).map(|t| t.pri_rx_ns).min();
    let grace = (g.tick_ns + g.tick_ns / 2).max(SBFD_REORDER_GRACE_NS);
    let older_awaited = first_rx.is_some_and(|rx| g.now_ns < rx.saturating_add(grace))
        && after().any(|t| !t.answered[0] && back.is_some_and(|b| t.seq < b));
    // While slot 0 is silent, held replies that have just begun to arrive may include its own.
    // Released together, they arrive apart by the difference of the return delays, which round
    // trips bound only by slot 0's.
    let slower = g.rtt[0].1;
    let released = back.is_none()
        && g.held_rx_ns != 0
        && g.now_ns < g.held_rx_ns.saturating_add(grace).saturating_add(slower);
    if older_awaited || released {
        return GapView {
            judgement: Judgement::Wait,
            closed: false,
            settling: true,
            windows,
        };
    }
    let (mut lo, mut hi, mut awaited) = (u64::MAX, 0, false);
    for t in after().filter(|t| !t.answered[0] && back.is_none_or(|b| t.seq < b)) {
        if overdue(t, 0) {
            lo = lo.min(t.tx_ns);
            hi = hi.max(t.tx_ns);
        } else {
            awaited = true;
        }
    }
    let closed = back.is_some() && !awaited;
    if lo > hi {
        return view(
            if closed {
                Judgement::Answered
            } else {
                Judgement::Wait
            },
            closed,
            windows,
        );
    }
    // Membership is uncertain at the edges.
    let trim = (g.tick_ns + g.tick_ns / 2) as i64;
    // Slot 1's probe met an event at the far end this much earlier than slot 0's.
    let d_lo = g.rtt[1].0 as i64 - g.rtt[0].1 as i64;
    let d_hi = g.rtt[1].1 as i64 - g.rtt[0].0 as i64 + g.lag_ns as i64;
    (windows[0].from_ns, windows[0].to_ns) = (lo as i64 + trim, hi as i64 - trim);
    (windows[1].from_ns, windows[1].to_ns) = (lo as i64 - d_lo + trim, hi as i64 - d_hi - trim);
    for t in ticks.iter().filter(|t| t.bk_sent && t.seq > g.bk_floor) {
        let tx = t.tx_ns as i64;
        for w in windows
            .iter_mut()
            .filter(|w| (w.from_ns..=w.to_ns).contains(&tx))
        {
            w.sent += 1;
            if t.answered[1] {
                w.answered += 1;
            } else if !overdue(t, 1) {
                w.pending += 1;
            }
        }
    }
    let confirmed = |w: &Window| w.sent > 0 && w.answered == 0 && w.pending == 0;
    let refuted = |w: &Window| w.answered > 0;
    let judgement = if windows.iter().any(confirmed) {
        Judgement::Block
    } else if windows
        .iter()
        .any(|w| !refuted(w) && (!closed || w.pending > 0))
    {
        Judgement::Wait
    } else {
        Judgement::Go
    };
    view(judgement, closed, windows)
}

/// The window of the never-armed verdict at this primary timeout.
pub fn sbfd_never_armed_window_ns(pri_timeout_ns: u64) -> u64 {
    SBFD_NEVER_ARMED_WINDOW_NS.max(pri_timeout_ns.saturating_mul(10))
}

/// The failed-path memory and what the two slots currently probe, as one snapshot.
#[derive(Debug, Clone, Default)]
pub struct PathMemory {
    /// Hop lists declared dead and not yet recovered, newest last. Never empty.
    pub failed: Vec<Vec<NodeId>>,
    /// Path slot 0 is bound to.
    pub probing: Vec<NodeId>,
    /// `probing` is a remembered path that has answered since its last gap.
    pub pri_healthy: bool,
    /// Slot 0 armed on `probing` and has heard it within the silence bound.
    pub pri_answering: bool,
    /// Slot 0 has been probing for the silence bound without any reply.
    pub pri_silent: bool,
    /// Path slot 1 is bound to.
    pub bk_hops: Vec<NodeId>,
    pub bk_alive: bool,
    /// Slot 1 has been probing for the silence bound without any reply.
    pub bk_silent: bool,
    /// Paths slot 1 was found silent on within [`SBFD_UNANSWERED_HOLD_NS`] that no probe has heard
    /// since.
    pub unanswered: Vec<Vec<NodeId>>,
}

#[derive(Clone, Copy)]
pub struct SbfdKey([u8; 32]);

impl SbfdKey {
    pub fn from_psk(psk: &[u8; 32]) -> Self {
        Self(blake3::derive_key("veer sbfd v1", psk))
    }

    fn mac(&self, body: &[u8]) -> [u8; 16] {
        let hash = blake3::keyed_hash(&self.0, body);
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.as_bytes()[..16]);
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbfdPacket {
    pub is_reply: bool,
    /// Probe opt-in flag (`SBFD_FLAG_MULTI_OK` in byte 5 bit 1; `false` on `v0.6.0` headends).
    pub multi_ok: bool,
    pub path_slot: u8,
    /// Return leg tag in byte 7 (`0` legacy, `1` primary probe table, `2` backup probe table).
    /// Always `0` on probes and on replies to `v0.6.0` headends (`multi_ok == false`).
    pub return_leg: u8,
    pub src: NodeId,
    pub dst: NodeId,
    pub seq: u64,
    pub tx_mono_raw_ns: i64,
}

pub fn encode_sbfd(pkt: &SbfdPacket, key: &SbfdKey) -> [u8; SBFD_WIRE_LEN] {
    let mut buf = [0u8; SBFD_WIRE_LEN];
    buf[0..4].copy_from_slice(SBFD_MAGIC);
    buf[4] = 1;
    let mut flags = 0u8;
    if pkt.is_reply {
        flags |= SBFD_FLAG_REPLY;
    }
    if pkt.multi_ok {
        flags |= SBFD_FLAG_MULTI_OK;
    }
    buf[5] = flags;
    buf[6] = pkt.path_slot;
    buf[7] = pkt.return_leg;
    buf[8..10].copy_from_slice(&pkt.src.get().to_be_bytes());
    buf[10..12].copy_from_slice(&pkt.dst.get().to_be_bytes());
    buf[12..20].copy_from_slice(&pkt.seq.to_be_bytes());
    buf[20..28].copy_from_slice(&pkt.tx_mono_raw_ns.to_be_bytes());
    let mac = key.mac(&buf[..32]);
    buf[32..48].copy_from_slice(&mac);
    buf
}

pub fn decode_sbfd(buf: &[u8], key: &SbfdKey) -> Option<SbfdPacket> {
    if buf.len() != SBFD_WIRE_LEN || &buf[0..4] != SBFD_MAGIC || buf[4] != 1 {
        return None;
    }
    let expected = key.mac(&buf[..32]);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ buf[32 + i];
    }
    if diff != 0 {
        return None;
    }
    let src = NodeId::new(u16::from_be_bytes([buf[8], buf[9]])).ok()?;
    let dst = NodeId::new(u16::from_be_bytes([buf[10], buf[11]])).ok()?;
    Some(SbfdPacket {
        is_reply: (buf[5] & SBFD_FLAG_REPLY) != 0,
        multi_ok: (buf[5] & SBFD_FLAG_MULTI_OK) != 0,
        path_slot: buf[6],
        return_leg: buf[7],
        src,
        dst,
        seq: u64::from_be_bytes(buf[12..20].try_into().ok()?),
        tx_mono_raw_ns: i64::from_be_bytes(buf[20..28].try_into().ok()?),
    })
}

/// Immutable reciprocal Color 30 return-table mapping passed into `veer-sbfd-refl` (`PR 3b` R1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReflReturn {
    pub peer: NodeId,
    pub net: u32,
    pub mask: u32,
    pub pri_mark: u32,
    pub bk_mark: u32,
}

impl ReflReturn {
    pub fn from_cidr(
        peer: NodeId,
        dst: Ipv4Addr,
        prefix_len: u8,
        pri_mark: u32,
        bk_mark: u32,
    ) -> Self {
        let mask = if prefix_len == 0 {
            0u32
        } else if prefix_len >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let net = u32::from(dst) & mask;
        Self {
            peer,
            net,
            mask,
            pri_mark,
            bk_mark,
        }
    }
}

/// Longest-prefix match of `(peer, probe_src_ip)` against reciprocal Color 30 `ReflReturn` rules.
pub fn match_refl_return(
    entries: &[ReflReturn],
    peer: NodeId,
    src_ip: Ipv4Addr,
) -> Option<(usize, &ReflReturn)> {
    let ip_u = u32::from(src_ip);
    let mut best: Option<(usize, u32, &ReflReturn)> = None;
    for (idx, e) in entries.iter().enumerate() {
        if e.peer == peer && (ip_u & e.mask) == e.net {
            let plen = e.mask.count_ones();
            if best.is_none_or(|(_, bp, _)| plen > bp) {
                best = Some((idx, plen, e));
            }
        }
    }
    best.map(|(idx, _, e)| (idx, e))
}

/// Per-entry abuse rate limiter for reflector multi-copy replies (`PR 3b` R1).
/// Allows a burst of 6 probes (covering 3-probe R3 fast re-arm) and refills at `2x` the
/// configured steady backup probe rate (`2 / (5 * fast_probe_interval_ms)`).
#[derive(Debug, Clone)]
pub struct ReflMultiLimiter {
    buckets: Vec<(u128, u64)>,
    refill_per_ns_scaled: u128,
}

impl ReflMultiLimiter {
    const SCALE: u128 = 1_000_000_000;
    const BURST: u128 = 6;

    pub fn new(entry_count: usize, fast_probe_interval_ms: u64) -> Self {
        let iv_ms = fast_probe_interval_ms.max(1) as u128;
        let refill_per_ns_scaled = (2 * Self::SCALE) / (5 * iv_ms * 1_000_000);
        Self {
            buckets: vec![(Self::BURST * Self::SCALE, 0); entry_count],
            refill_per_ns_scaled: refill_per_ns_scaled.max(1),
        }
    }

    pub fn allow(&mut self, idx: usize, now_ns: u64) -> bool {
        let Some((tokens, last_ns)) = self.buckets.get_mut(idx) else {
            return false;
        };
        let max_scaled = Self::BURST * Self::SCALE;
        if *last_ns == 0 {
            *last_ns = now_ns;
        } else {
            let dt = now_ns.saturating_sub(*last_ns) as u128;
            *tokens = tokens
                .saturating_add(dt.saturating_mul(self.refill_per_ns_scaled))
                .min(max_scaled);
            *last_ns = now_ns;
        }
        if *tokens >= Self::SCALE {
            *tokens -= Self::SCALE;
            true
        } else {
            false
        }
    }
}

/// Pure, virtual-clock-testable S-BFD session state machine (Mythos M1/M2/M3 + PR 3b R1/R2/R3).
#[derive(Debug, Clone)]
pub struct SbfdSlotState {
    pub rx_count: u64,
    pub last_rx_ns: u64,
    pub last_seq: u64,
    /// Transmit timestamp (`tx_mono_raw_ns`) of `last_seq` for strict out-of-order validation.
    last_tx_ns: i64,
    /// 64-bit sliding anti-replay bitmap anchored at `last_seq` (bit 0 = `last_seq`, bit `d` = `last_seq - d`).
    seen_bitmap: u64,
    /// Highest probe sequence already sent when this slot last changed path (0 if never reset
    /// with a monotonic sequence floor). Replies with `seq <= reset_prev_seq` and
    /// `tx_mono_raw_ns <= reset_ns` are pre-change in-flight probes from the old path: they must
    /// neither falsely arm the new path nor increment `replay_drops` on out-of-order arrival.
    reset_prev_seq: u64,
    reset_ns: u64,
    /// Last authenticated reply to a probe sent since the reset, whether or not it was accepted.
    last_heard_ns: u64,
    /// 32-slot ring of `(seq, tx_mono_raw_ns, copies_seen)` for pre-reset in-flight drain
    /// (covers up to 640 ms of in-flight probes at 20 ms cadence).
    pre_reset_copies: [(u64, i64, u8); 32],
    pre_reset_copies_head: u8,
    /// 64-slot ring of `(seq, tx_mono_raw_ns, dup_copies_seen)` for slot-1 multi-path
    /// duplicate suppression even across wide WAN RTT spreads (up to 1,280 ms at 20 ms cadence)
    /// during R3 fast re-arm (`PR 3b` R1 + Gate W1 S4 fix).
    recent_copies: [(u64, i64, u8); 64],
    recent_copies_head: u8,
    pub rtt_ms: f64,
    /// Round trips of the last 8 accepted replies.
    rtt_ns: [u64; 8],
    pub replay_drops: u64,
    pub stale_drops: u64,
}

impl Default for SbfdSlotState {
    fn default() -> Self {
        Self {
            rx_count: 0,
            last_rx_ns: 0,
            last_seq: 0,
            last_tx_ns: 0,
            seen_bitmap: 0,
            reset_prev_seq: 0,
            reset_ns: 0,
            last_heard_ns: 0,
            pre_reset_copies: [(0, 0, 0); 32],
            pre_reset_copies_head: 0,
            recent_copies: [(0, 0, 0); 64],
            recent_copies_head: 0,
            rtt_ms: 0.0,
            rtt_ns: [0; 8],
            replay_drops: 0,
            stale_drops: 0,
        }
    }
}

impl SbfdSlotState {
    pub fn reset_at(&mut self, now_ns: u64, prev_sent_seq: u64) {
        self.rx_count = 0;
        self.last_rx_ns = 0;
        self.last_seq = prev_sent_seq;
        self.last_tx_ns = 0;
        self.seen_bitmap = 0;
        self.reset_prev_seq = prev_sent_seq;
        self.reset_ns = now_ns;
        self.last_heard_ns = 0;
        self.pre_reset_copies = [(0, 0, 0); 32];
        self.pre_reset_copies_head = 0;
        self.recent_copies = [(0, 0, 0); 64];
        self.recent_copies_head = 0;
        self.rtt_ms = 0.0;
    }

    /// `(min, max)` of the last 8 round trips.
    fn rtt_range(&self) -> (u64, u64) {
        let recent = &self.rtt_ns[..self.rx_count.min(8) as usize];
        (
            recent.iter().min().copied().unwrap_or(0),
            recent.iter().max().copied().unwrap_or(0),
        )
    }

    pub fn is_alive(&self, now_ns: u64, timeout_ns: u64) -> bool {
        self.rx_count >= SBFD_MIN_ARM_REPLIES
            && self.last_rx_ns > 0
            && now_ns.saturating_sub(self.last_rx_ns) <= timeout_ns
    }

    pub fn is_dead(&self, now_ns: u64, armed_ns: u64, timeout_ns: u64) -> bool {
        self.rx_count >= SBFD_MIN_ARM_REPLIES
            && self.last_rx_ns > 0
            && now_ns.saturating_sub(self.last_rx_ns) > timeout_ns
            && now_ns.saturating_sub(armed_ns) > timeout_ns
    }
}

#[derive(Debug, Clone)]
pub struct SbfdSessionState {
    pub my_id: NodeId,
    pub peer_id: NodeId,
    pub armed_ns: u64,
    pub pri: SbfdSlotState,
    pub bk: SbfdSlotState,
    /// Paths declared dead and not yet proven healthy again, newest last.
    pub failed: Vec<Vec<NodeId>>,
    /// Hop list each slot is bound to, as published with the path generation it was reset for.
    pub pri_hops: Vec<NodeId>,
    pub bk_hops: Vec<NodeId>,
    /// Paths slot 1 was found silent on while a failed path was remembered, with when it last was:
    /// rebinding the slot loses its silence.
    unanswered: Vec<(Vec<NodeId>, u64)>,
    /// When slot 0 was first bound to a path; the restart hold is timed from it.
    pub first_bound_ns: Option<u64>,
    pub pri_healthy_since_ns: Option<u64>,
    pub pri_dead_since_ns: Option<u64>,
    pri_dead_bk_was_unarmed: bool,
    /// At most one late-arm window re-opens per primary-death episode.
    late_reopen_used: bool,
    /// Baseline for the replies that re-open the window: `bk.rx_count` when the backup was last
    /// seen silent with the primary dead, or 0 if it was only still arming. Cleared once a failover
    /// verdict is returned, so install failures alone never earn a re-open.
    bk_down_rx_mark: Option<u64>,
    pub failover_count: u64,
    pub late_arm_failover_count: u64,
    pub both_slots_dead_count: u64,
    /// Silence is not counted from before this instant (a scheduler stall of the worker).
    quiet_floor_ns: u64,
    /// Latest instant the worker drained the sockets for: silence is known only up to it. `None`
    /// until the worker reports, `Some(0)` while the session is not probed.
    observed_ns: Option<u64>,
    /// Failover installs the worker started whose notice the main loop has not handled.
    installs_unacked: u32,
    /// Never-armed evidence: the last fresh slot-1 copy that came over the peer's ordinary route,
    /// and the running window with the slot-0 probes sent inside it.
    bk_legacy_rx_ns: u64,
    na_since_ns: Option<u64>,
    na_sent: u32,
    /// An install of the never-armed verdict failed, and its window still stands.
    na_install_failed: bool,
    pub reply_first_leg_legacy: u64,
    pub reply_first_leg_primary: u64,
    pub reply_first_leg_backup: u64,
    both_dead_active: bool,
    /// The probe interval.
    tick_ns: u64,
    /// The last probe ticks, at `seq % len`.
    ticks: Vec<Tick>,
    /// The last 8 lags of a legacy slot-1 reply behind its first copy.
    lag_ns: [u64; 8],
    lag_count: u64,
    /// The same for the primary- and backup-marked copies.
    marked_lag_ns: [[u64; 8]; 2],
    marked_lag_count: [u64; 2],
    /// See [`GapInput::held_rx_ns`].
    held_rx_ns: u64,
    /// The last first reply to a probe on either slot, and the last one that ended a silence of
    /// more than five intervals.
    reply_rx_ns: u64,
    resumed_ns: u64,
    resumed_log_pending: bool,
    peer_was_silent: bool,
    /// The last slot-1 reply that ended a silence of slot 1, see [`SBFD_BK_SILENCE_TICKS`].
    bk_back_ns: u64,
    /// The gate as the worker found it for this evaluation.
    gate: SbfdGate,
    pending: Option<Pending>,
    /// A verdict that could be given but whose slot 1 then fell silent for good, so far: judged
    /// again if slot 1 comes back while slot 0 is still silent.
    parked: Option<Pending>,
    /// Verdicts dropped because slot 1 had lost its probes in the matching window too.
    pub shared_silence_count: u64,
}

impl SbfdSessionState {
    pub fn new(my_id: NodeId, peer_id: NodeId, now_ns: u64) -> Self {
        Self {
            my_id,
            peer_id,
            armed_ns: now_ns,
            pri: SbfdSlotState::default(),
            bk: SbfdSlotState::default(),
            failed: Vec::new(),
            pri_hops: Vec::new(),
            bk_hops: Vec::new(),
            unanswered: Vec::new(),
            first_bound_ns: None,
            pri_healthy_since_ns: None,
            pri_dead_since_ns: None,
            pri_dead_bk_was_unarmed: false,
            late_reopen_used: false,
            bk_down_rx_mark: None,
            failover_count: 0,
            late_arm_failover_count: 0,
            both_slots_dead_count: 0,
            quiet_floor_ns: 0,
            observed_ns: None,
            installs_unacked: 0,
            bk_legacy_rx_ns: 0,
            na_since_ns: None,
            na_sent: 0,
            na_install_failed: false,
            reply_first_leg_legacy: 0,
            reply_first_leg_primary: 0,
            reply_first_leg_backup: 0,
            both_dead_active: false,
            tick_ns: 20_000_000,
            ticks: vec![Tick::default(); SBFD_TICKS],
            lag_ns: [0; 8],
            lag_count: 0,
            marked_lag_ns: [[0; 8]; 2],
            marked_lag_count: [0; 2],
            held_rx_ns: 0,
            reply_rx_ns: 0,
            resumed_ns: 0,
            resumed_log_pending: false,
            peer_was_silent: false,
            bk_back_ns: 0,
            gate: SbfdGate::Open,
            pending: None,
            parked: None,
            shared_silence_count: 0,
        }
    }

    /// Sets the interval the session is probed at, and remembers enough ticks to span
    /// [`SBFD_TICK_SPAN_NS`] of them.
    pub fn with_probe_interval(mut self, interval_ms: u64) -> Self {
        self.tick_ns = interval_ms.max(1).saturating_mul(1_000_000);
        let span = SBFD_TICK_SPAN_NS.div_ceil(self.tick_ns) as usize;
        self.ticks = vec![Tick::default(); span.max(SBFD_TICKS)];
        self
    }

    /// Clears stale timestamps and counters when the primary slot path changes (Mythos M1).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn on_primary_path_changed(&mut self, now_ns: u64) {
        self.on_primary_path_changed_at(now_ns, 0);
    }

    /// Clears stale timestamps and sets a monotonic sequence floor `prev_sent_seq` so in-flight
    /// probes from the old primary path cannot falsely arm the new path or trigger false replays.
    pub fn on_primary_path_changed_at(&mut self, now_ns: u64, prev_sent_seq: u64) {
        self.first_bound_ns.get_or_insert(now_ns);
        self.pri.reset_at(now_ns, prev_sent_seq);
        self.held_rx_ns = 0;
        self.armed_ns = now_ns;
        self.pri_healthy_since_ns = None;
        self.clear_pri_dead_episode();
        (self.pending, self.parked) = (None, None);
        self.both_dead_active = false;
        self.reset_never_armed();
        self.peer_was_silent = false;
    }

    /// Some path is remembered as failed (`te_sbfd_primary_failed`).
    pub fn primary_failed(&self) -> bool {
        !self.failed.is_empty()
    }

    /// Slot 0 is probing a path already declared dead: it can only show that the path recovered,
    /// so no failover verdict is taken from it.
    pub fn suspended(&self) -> bool {
        self.failed.contains(&self.pri_hops)
    }

    /// Records slot 0's path as the newest failed one, without counting a failover.
    pub fn remember(&mut self) {
        self.failed.retain(|f| *f != self.pri_hops);
        if self.failed.len() >= SBFD_FAILED_PATHS_MAX {
            self.failed.remove(0);
        }
        self.failed.push(self.pri_hops.clone());
        self.pri_healthy_since_ns = None;
        self.clear_pri_dead_episode();
        self.end_verdicts();
    }

    /// No verdict stays on offer. Also for a session that is no longer probed: none would be tried
    /// again, and both slots are bound anew before the next evaluation.
    pub fn end_verdicts(&mut self) {
        (self.pending, self.parked) = (None, None);
        self.reset_never_armed();
        self.peer_was_silent = false;
    }

    /// Slot 0 probes one remembered path at a time: one that goes 30 s without a reply goes to the
    /// front, so the next gets the slot. A single gap on a path that is healing does not.
    pub fn rotate_stale(&mut self, now_ns: u64) {
        let quiet_since = self.armed_ns.max(self.pri.last_rx_ns);
        if self.failed.len() < 2
            || self.pri_healthy_since_ns.is_some()
            || now_ns.saturating_sub(quiet_since) < SBFD_ROTATE_NS
        {
            return;
        }
        // Not necessarily the newest: a newer one with a link down is not probed.
        if let Some(i) = self.failed.iter().position(|f| *f == self.pri_hops) {
            self.failed[..=i].rotate_right(1);
        }
    }

    /// `None` while no path is remembered. Notes a silent slot-1 path, so that what the caller was
    /// told still holds once it has moved the slot.
    pub fn path_memory(&mut self, now_ns: u64, bk_timeout_ns: u64) -> Option<PathMemory> {
        if self.failed.is_empty() {
            self.unanswered.clear();
            return None;
        }
        let pri_silent = self.slot_silent(&self.pri, now_ns, bk_timeout_ns);
        let pri_answering = self.pri.rx_count >= SBFD_MIN_ARM_REPLIES && !pri_silent;
        let bk_alive = self.bk.is_alive(now_ns, bk_timeout_ns);
        let bk_silent = self.bk_silent(now_ns, bk_timeout_ns);
        let (pri_hops, bk_hops) = (&self.pri_hops, &self.bk_hops);
        self.unanswered.retain(|(hops, at)| {
            now_ns.saturating_sub(*at) < SBFD_UNANSWERED_HOLD_NS
                && !(bk_alive && hops == bk_hops)
                && !(pri_answering && hops == pri_hops)
        });
        if bk_silent && !bk_hops.is_empty() {
            self.unanswered.retain(|(hops, _)| hops != bk_hops);
            self.unanswered.push((bk_hops.clone(), now_ns));
        }
        Some(PathMemory {
            failed: self.failed.clone(),
            probing: self.pri_hops.clone(),
            pri_healthy: self.pri_healthy_since_ns.is_some(),
            pri_answering,
            pri_silent,
            bk_hops: self.bk_hops.clone(),
            bk_alive,
            bk_silent,
            unanswered: self
                .unanswered
                .iter()
                .map(|(hops, _)| hops.clone())
                .collect(),
        })
    }

    /// `slot` has gone without any reply, late and duplicate ones included, for the whole silence
    /// bound, as far as the worker has looked and not counting a stall of its own.
    fn slot_silent(&self, slot: &SbfdSlotState, now_ns: u64, bk_timeout_ns: u64) -> bool {
        let seen = self.observed_ns.map_or(now_ns, |t| t.min(now_ns));
        let since = slot
            .reset_ns
            .max(slot.last_heard_ns)
            .max(self.quiet_floor_ns);
        seen.saturating_sub(since) >= SBFD_SILENT_AFTER_NS.max(bk_timeout_ns)
    }

    /// Slot 1 is silent: evidence that its path does not deliver.
    pub fn bk_silent(&self, now_ns: u64, bk_timeout_ns: u64) -> bool {
        !self.bk.is_alive(now_ns, bk_timeout_ns)
            && self.slot_silent(&self.bk, now_ns, bk_timeout_ns)
    }

    /// The worker has drained the sockets of a probed session up to `now_ns`; 0 for a session it
    /// does not probe, whose silence means nothing.
    pub fn observe(&mut self, now_ns: u64) {
        self.observed_ns = Some(now_ns);
    }

    /// The worker was stalled: what went unheard meanwhile says nothing about a path. The
    /// never-armed window starts over, but a verdict whose install failed stays on offer.
    pub fn on_stall(&mut self, now_ns: u64) {
        self.quiet_floor_ns = now_ns;
        (self.na_since_ns, self.na_sent) = (None, 0);
        self.peer_was_silent = false;
    }

    /// The worker is about to install a failover: the main loop holds its own Color 30 steering
    /// until it has handled the notice.
    pub fn begin_install(&mut self) {
        self.installs_unacked += 1;
    }

    /// The main loop has handled the notice of one install.
    pub fn ack_install(&mut self) {
        self.installs_unacked = self.installs_unacked.saturating_sub(1);
    }

    pub fn install_pending(&self) -> bool {
        self.installs_unacked > 0
    }

    /// Slot 0 has been quiet long enough that a verdict may be near: slot 1 is then probed every
    /// tick, so that a reply from after the primary timeout is at hand when it runs out. Bounded to
    /// the late-arm window.
    pub fn pri_overdue(
        &self,
        now_ns: u64,
        interval_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
    ) -> bool {
        let quiet = now_ns.saturating_sub(self.pri.last_rx_ns);
        !self.suspended()
            && self.pri.rx_count >= SBFD_MIN_ARM_REPLIES
            && quiet > interval_ns.saturating_mul(2).max(pri_timeout_ns / 4)
            && quiet <= pri_timeout_ns.saturating_add(bk_timeout_ns)
    }

    /// Nothing at all has come back on `slot` for [`SBFD_SILENT_AFTER_NS`] of its binding, not
    /// counting a stall of the worker: probing it densely buys nothing until something does.
    fn unanswered_long(&self, slot: &SbfdSlotState, now_ns: u64) -> bool {
        let since = slot
            .reset_ns
            .max(slot.last_heard_ns)
            .max(self.quiet_floor_ns);
        now_ns.saturating_sub(since) >= SBFD_SILENT_AFTER_NS
    }

    /// Whether this tick probes slot 0: every tick, except on a remembered path that has gone
    /// unanswered, which is then probed on slot 1's periodic turns only. Any reply restores every
    /// tick. `legacy` is the fault-injection v0.6.0 cadence.
    pub fn primary_due(&self, periodic: bool, now_ns: u64, legacy: bool) -> bool {
        periodic || legacy || !self.suspended() || !self.unanswered_long(&self.pri, now_ns)
    }

    /// Whether this tick probes slot 1: every fifth tick, and every tick while it is re-arming
    /// (PR 3b R3) and not long unanswered, or a verdict may be near. `legacy` is the
    /// fault-injection v0.6.0 cadence.
    pub fn backup_due(
        &self,
        periodic: bool,
        now_ns: u64,
        interval_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        legacy: bool,
    ) -> bool {
        periodic
            || (!legacy
                && ((self.bk.rx_count < SBFD_MIN_ARM_REPLIES
                    && !self.unanswered_long(&self.bk, now_ns))
                    || self.pri_overdue(now_ns, interval_ns, pri_timeout_ns, bk_timeout_ns)))
    }

    /// One evaluation by the worker: recovery, rotation of the remembered paths, the both-dead
    /// counter and the verdict. Returns the primary deadline it was made at and a due verdict as
    /// `(late arm, never armed)`. `legacy` and `need_return_proof == false` are fault injection.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        last_eval_deadline_ns: &mut u64,
        legacy: bool,
        need_return_proof: bool,
        gate: SbfdGate,
    ) -> (u64, Option<(bool, bool)>) {
        self.gate = gate;
        self.observe(now_ns);
        let _ = self.check_recovery(now_ns, pri_timeout_ns, SBFD_RECOVERY_HOLD_NS);
        self.rotate_stale(now_ns);
        let _ = self.check_both_slots_dead(now_ns, pri_timeout_ns, bk_timeout_ns);
        let dl = self.next_failover_deadline_ns(pri_timeout_ns).unwrap_or(0);
        // PR 3b R2: Bounded late-arm window replaces single-shot deadline latch.
        let failover = if legacy {
            if dl == 0 || dl <= *last_eval_deadline_ns {
                None
            } else if self.should_failover(now_ns, pri_timeout_ns, bk_timeout_ns) {
                Some(false)
            } else {
                if dl <= now_ns {
                    *last_eval_deadline_ns = dl;
                }
                None
            }
        } else {
            self.eval_failover_and_latch(
                now_ns,
                pri_timeout_ns,
                bk_timeout_ns,
                last_eval_deadline_ns,
            )
        };
        let due = match failover {
            Some(late) => Some((late, false)),
            None => self
                .never_armed_due(now_ns, pri_timeout_ns, bk_timeout_ns, need_return_proof)
                .then_some((false, true)),
        };
        (dl, due)
    }

    fn clear_pri_dead_episode(&mut self) {
        self.pri_dead_since_ns = None;
        self.pri_dead_bk_was_unarmed = false;
        self.late_reopen_used = false;
        self.bk_down_rx_mark = None;
    }

    /// Keeps a verdict that cannot be acted on yet: restarts the late-arm window and gives back its
    /// one re-open, so backup outages during the hold cannot use it up.
    pub fn hold_verdict(&mut self, now_ns: u64) {
        self.pri_dead_since_ns = Some(now_ns);
        self.late_reopen_used = false;
    }

    /// Clears stale timestamps and sets a monotonic sequence floor `prev_sent_seq` so in-flight
    /// probes from the old backup path cannot falsely arm the new path or trigger false replays.
    pub fn on_backup_path_changed_at(&mut self, now_ns: u64, prev_sent_seq: u64) {
        self.bk.reset_at(now_ns, prev_sent_seq);
        // `reset_at` zeroed `rx_count`, so rebase the mark with it.
        self.bk_down_rx_mark = self.bk_down_rx_mark.map(|_| 0);
        self.both_dead_active = false;
        self.bk_legacy_rx_ns = 0;
        self.lag_ns = [0; 8];
        self.marked_lag_ns = [[0; 8]; 2];
        (self.held_rx_ns, self.resumed_ns, self.bk_back_ns) = (0, 0, 0);
        self.resumed_log_pending = false;
        self.peer_was_silent = false;
        if self
            .pending
            .take()
            .is_some_and(|p| self.pri.last_seq == p.after_seq)
        {
            // The verdict falls with the evidence of the old path, but the primary is still silent:
            // the new path gets a window of its own, and its one re-open.
            (self.pri_dead_since_ns, self.late_reopen_used) = (None, false);
        }
        self.parked = None;
        self.reset_never_armed();
    }

    /// The worker's bookkeeping for one probe tick: slot 0 was probed with `seq`, to the outcome
    /// `pri_sent`, and slot 1 too if `bk_sent`.
    pub fn record_tick<T>(
        &mut self,
        seq: u64,
        now_ns: u64,
        bk_sent: bool,
        pri_sent: &std::io::Result<T>,
    ) {
        self.note_probe_sent(pri_sent);
        self.note_tick(seq, now_ns, bk_sent);
    }

    /// [`Self::record_tick`] for a tick that did not probe slot 0.
    pub fn note_tick(&mut self, seq: u64, now_ns: u64, bk_sent: bool) {
        let i = seq as usize % self.ticks.len();
        self.ticks[i] = Tick {
            seq,
            tx_ns: now_ns,
            bk_sent,
            ..Tick::default()
        };
    }

    /// Validates source node, strict sequence monotonicity (tolerating up to 2 extra multi-path
    /// copies with identical `(seq, tx_mono_raw_ns)` on slot 1 without counting `replay_drops`,
    /// `PR 3b` R1), and echo freshness (Mythos M3).
    pub fn on_reply(&mut self, pkt: &SbfdPacket, now_ns: u64) -> bool {
        if !pkt.is_reply || pkt.dst != self.my_id || pkt.src != self.peer_id {
            return false;
        }
        let is_bk = pkt.path_slot == 1;
        let release = SBFD_REORDER_GRACE_NS.saturating_add(self.pri.rtt_range().1);
        let slot = match pkt.path_slot {
            0 => &mut self.pri,
            1 => &mut self.bk,
            _ => return false,
        };
        // Never-armed evidence is taken before the filters below: a stale, reordered or duplicate
        // copy still shows that a probe of this binding came back.
        if pkt.seq > slot.reset_prev_seq {
            slot.last_heard_ns = slot.last_heard_ns.max(now_ns);
            let fresh = u64::try_from(pkt.tx_mono_raw_ns)
                .is_ok_and(|tx| tx > 0 && tx <= now_ns && now_ns - tx <= SBFD_MAX_FRESHNESS_NS);
            if is_bk && pkt.return_leg == SBFD_LEG_LEGACY && fresh {
                self.bk_legacy_rx_ns = self.bk_legacy_rx_ns.max(now_ns);
            }
            // A probe is answered by any copy, in whatever order it arrives.
            let i = pkt.seq as usize % self.ticks.len();
            // Judged before this reply's round trip joins the estimates. A first copy this late
            // was held on the way.
            let usual = slot.rtt_range().1;
            let due = usual.saturating_add(self.tick_ns);
            let tick = &mut self.ticks[i];
            if fresh && tick.seq == pkt.seq {
                // The first reply to a probe after longer without any such than slot 1's steady
                // probes are apart (five intervals): what was held is being let go.
                if !tick.answered[usize::from(is_bk)] {
                    if self.reply_rx_ns != 0
                        && now_ns.saturating_sub(self.reply_rx_ns) > self.tick_ns.saturating_mul(5)
                    {
                        self.resumed_ns = now_ns;
                    }
                    self.reply_rx_ns = self.reply_rx_ns.max(now_ns);
                }
                let resuming =
                    self.resumed_ns != 0 && now_ns.saturating_sub(self.resumed_ns) <= release;
                if resuming
                    && !tick.answered[usize::from(is_bk)]
                    && usual > 0
                    && now_ns > tick.tx_ns.saturating_add(due)
                {
                    self.held_rx_ns = self.held_rx_ns.max(now_ns);
                }
                tick.answered[usize::from(is_bk)] = true;
                if !is_bk {
                    if tick.pri_rx_ns == 0 {
                        tick.pri_rx_ns = now_ns;
                    }
                } else {
                    if tick.bk_rx_ns == 0 {
                        tick.bk_rx_ns = now_ns;
                    }
                    let lag = now_ns.saturating_sub(tick.bk_rx_ns);
                    let marked = match pkt.return_leg {
                        SBFD_LEG_PRIMARY => Some(0),
                        SBFD_LEG_BACKUP => Some(1),
                        _ => None,
                    };
                    if pkt.return_leg == SBFD_LEG_LEGACY && !tick.lag_sampled {
                        tick.lag_sampled = true;
                        self.lag_ns[(self.lag_count % 8) as usize] = lag;
                        self.lag_count += 1;
                    } else if let Some(m) = marked.filter(|&m| !tick.marked_sampled[m]) {
                        tick.marked_sampled[m] = true;
                        self.marked_lag_ns[m][(self.marked_lag_count[m] % 8) as usize] = lag;
                        self.marked_lag_count[m] += 1;
                    }
                }
            }
        }
        if pkt.seq > 0 && pkt.seq <= slot.reset_prev_seq {
            if pkt.tx_mono_raw_ns <= 0 {
                slot.stale_drops += 1;
                return false;
            }
            let tx = pkt.tx_mono_raw_ns as u64;
            if tx > now_ns || now_ns.saturating_sub(tx) > SBFD_MAX_FRESHNESS_NS {
                slot.stale_drops += 1;
                return false;
            }
            if tx <= slot.reset_ns {
                let max_copies: u8 = if is_bk { 3 } else { 1 };
                if let Some(entry) = slot
                    .pre_reset_copies
                    .iter_mut()
                    .find(|e| e.0 == pkt.seq && e.1 == pkt.tx_mono_raw_ns)
                {
                    if entry.2 < max_copies {
                        entry.2 += 1;
                        return false;
                    }
                } else {
                    let idx = (slot.pre_reset_copies_head as usize) & 31;
                    slot.pre_reset_copies[idx] = (pkt.seq, pkt.tx_mono_raw_ns, 1);
                    slot.pre_reset_copies_head = slot.pre_reset_copies_head.wrapping_add(1);
                    return false;
                }
            }
        }
        if is_bk && pkt.seq > slot.reset_prev_seq && pkt.seq <= slot.last_seq {
            if let Some(entry) = slot
                .recent_copies
                .iter_mut()
                .find(|e| e.0 == pkt.seq && e.1 == pkt.tx_mono_raw_ns && e.2 < 2)
            {
                if pkt.tx_mono_raw_ns <= 0 {
                    slot.stale_drops += 1;
                    return false;
                }
                let tx = pkt.tx_mono_raw_ns as u64;
                if tx > now_ns || now_ns.saturating_sub(tx) > SBFD_MAX_FRESHNESS_NS {
                    slot.stale_drops += 1;
                    return false;
                }
                entry.2 += 1;
                return false;
            }
        }
        if pkt.seq <= slot.last_seq {
            let delta = slot.last_seq - pkt.seq;
            if pkt.seq > slot.reset_prev_seq
                && delta > 0
                && delta < 64
                && (slot.seen_bitmap & (1u64 << delta)) == 0
                && pkt.tx_mono_raw_ns > 0
                && pkt.tx_mono_raw_ns < slot.last_tx_ns
            {
                let tx = pkt.tx_mono_raw_ns as u64;
                if tx > now_ns || now_ns.saturating_sub(tx) > SBFD_MAX_FRESHNESS_NS {
                    slot.stale_drops += 1;
                    return false;
                }
                slot.seen_bitmap |= 1u64 << delta;
                if is_bk {
                    let idx = (slot.recent_copies_head as usize) & 63;
                    slot.recent_copies[idx] = (pkt.seq, pkt.tx_mono_raw_ns, 0);
                    slot.recent_copies_head = slot.recent_copies_head.wrapping_add(1);
                }
                return false;
            }
            slot.replay_drops += 1;
            return false;
        }
        if pkt.tx_mono_raw_ns <= 0 {
            slot.stale_drops += 1;
            return false;
        }
        let tx = pkt.tx_mono_raw_ns as u64;
        if tx > now_ns || now_ns.saturating_sub(tx) > SBFD_MAX_FRESHNESS_NS {
            slot.stale_drops += 1;
            return false;
        }
        let advance = pkt.seq.saturating_sub(slot.last_seq);
        slot.seen_bitmap = if slot.last_seq == 0 || advance >= 64 {
            1u64
        } else {
            (slot.seen_bitmap << advance) | 1u64
        };
        slot.last_seq = pkt.seq;
        slot.last_tx_ns = pkt.tx_mono_raw_ns;
        if is_bk {
            let idx = (slot.recent_copies_head as usize) & 63;
            slot.recent_copies[idx] = (pkt.seq, pkt.tx_mono_raw_ns, 0);
            slot.recent_copies_head = slot.recent_copies_head.wrapping_add(1);
        }
        if is_bk
            && slot.last_rx_ns != 0
            && now_ns.saturating_sub(slot.last_rx_ns)
                > self.tick_ns.saturating_mul(SBFD_BK_SILENCE_TICKS)
        {
            self.bk_back_ns = now_ns;
        }
        slot.last_rx_ns = slot.last_rx_ns.max(now_ns);
        slot.rtt_ns[(slot.rx_count % 8) as usize] = now_ns - tx;
        slot.rx_count += 1;
        // Guard against backward clamp underflow (Mythos 6.2 P2-2).
        slot.rtt_ms = now_ns.saturating_sub(tx) as f64 / 1_000_000.0;
        if pkt.path_slot == 0 {
            if let Some(pending) = self.pending.as_mut() {
                if !pending.go && pkt.seq > pending.after_seq {
                    pending.primary_replies = pending.primary_replies.saturating_add(1);
                }
            }
            self.clear_pri_dead_episode();
        } else {
            // Gate W1 P2-13: track first-arriving return leg on backup slot (slot 1) only so
            // 5x-higher slot-0 legacy traffic does not skew the multi-path leg ratio.
            match pkt.return_leg {
                SBFD_LEG_PRIMARY => self.reply_first_leg_primary += 1,
                SBFD_LEG_BACKUP => self.reply_first_leg_backup += 1,
                _ => self.reply_first_leg_legacy += 1,
            }
        }
        if self.peer_was_silent {
            self.resumed_log_pending = true;
            self.peer_was_silent = false;
        }
        true
    }

    /// Takes the one-shot log marker set when a reply resumes a previously silent peer.
    pub fn take_peer_resumed_log(&mut self) -> bool {
        let pending = self.resumed_log_pending;
        self.resumed_log_pending = false;
        pending
    }

    /// Counts accepted slot-0 replies received during the current evidence wait.
    pub fn primary_replies_during_evidence_wait(&self) -> Option<u64> {
        self.pending.map(|pending| pending.primary_replies)
    }

    /// The timestamp from which this evidence episode's detection elapsed time is measured.
    pub fn detection_origin_ns(&self) -> Option<u64> {
        self.pending
            .map(|pending| pending.last_pri_rx_ns)
            .filter(|&ns| ns > 0)
            .or_else(|| (self.pri.last_rx_ns > 0).then_some(self.pri.last_rx_ns))
    }

    /// Returns true strictly once on primary death while backup is confirmed alive.
    /// P0-5: Supports independent primary and backup timeouts (e.g., 60 ms / 300 ms).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn should_failover(&self, now_ns: u64, pri_timeout_ns: u64, bk_timeout_ns: u64) -> bool {
        !self.suspended()
            && self.pri.is_dead(now_ns, self.armed_ns, pri_timeout_ns)
            && self.bk.is_alive(now_ns, bk_timeout_ns)
    }

    /// The failover verdict: [`Self::failover_condition`]'s, held until slot 1 has shown whether it
    /// lost its own probes to the same event, and dropped if it did. Returns `Some(is_late_arm)`.
    ///
    /// While slot 0 stays silent a held verdict outlasts the late-arm window. It is given, then and
    /// after slot 0 has answered again, only if the gate was open at a time it would have been
    /// offered without the wait, and it stays on offer until [`Self::remember`] takes it or its
    /// retries run out. One whose install failed does not run out while slot 0 stays silent, but
    /// after a silence of slot 1 it waits a primary timeout of slot-1 replies again.
    pub fn eval_failover_window(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
    ) -> Option<bool> {
        if self.suspended() {
            self.pending = None;
            return None;
        }
        let limit = self.pending_limit_ns();
        // Decided and not yet acted on, and slot 0 is back: retried for as long as the limit.
        let retrying = |p: &Pending| {
            p.open_seen
                && now_ns.saturating_sub(p.go_ns) <= if p.refused { limit } else { p.budget_ns }
        };
        let given_up = |p: &Pending| p.install_failed || !retrying(p);
        if self
            .pending
            .is_some_and(|p| p.go && self.pri.last_seq > p.after_seq && given_up(&p))
        {
            self.pending = None;
        }
        let vouched = self.bk.is_alive(now_ns, bk_timeout_ns)
            && self.bk.last_rx_ns >= self.pri.last_rx_ns.saturating_add(pri_timeout_ns);
        if let Some(p) = self
            .parked
            .filter(|p| self.pri.last_seq > p.after_seq || self.pending.is_none() && vouched)
        {
            self.parked = None;
            if self.pri.last_seq == p.after_seq {
                self.pending = Some(Pending {
                    since_ns: now_ns,
                    ..p
                });
            }
        }
        let due = self.failover_condition(now_ns, pri_timeout_ns, bk_timeout_ns);
        let mut p = match self.pending {
            Some(p) => p,
            None => Pending {
                since_ns: now_ns,
                expiry_ns: self.pri.last_rx_ns.saturating_add(pri_timeout_ns),
                after_seq: self.pri.last_seq,
                last_pri_rx_ns: self.pri.last_rx_ns,
                late: due?,
                budget_ns: self.pri_dead_since_ns.map_or(0, |t| {
                    t.saturating_add(bk_timeout_ns).saturating_sub(now_ns)
                }),
                ..Pending::default()
            },
        };
        let answered = self.pri.last_seq > p.after_seq;
        // What would have become of the verdict had it been offered when it fell due: tried again
        // every primary timeout while it stands, as the worker does.
        if !answered && due.is_some() && !p.open_seen && now_ns >= p.next_try_ns {
            match self.gate {
                SbfdGate::Open => p.open_seen = true,
                SbfdGate::Stale | SbfdGate::Frozen => {
                    p.next_try_ns = now_ns.saturating_add(pri_timeout_ns);
                    // A freeze moves no route either: the window stays open until it ends.
                    self.hold_verdict(now_ns);
                }
            }
        }
        self.pending = Some(p);
        let bk_alive = self.bk.is_alive(now_ns, bk_timeout_ns);
        if p.go {
            // While slot 0 is silent: as long as the condition stands as well. A failed install
            // keeps it on offer past both, as nothing would arm it again on a primary that stays
            // dead.
            if !answered && due.is_none() && !p.install_failed && !retrying(&p) {
                self.pending = None;
                return None;
            }
            // Slot 1 was silent since a failed install: slot 0 may have been cut off with it and
            // have healed meanwhile, so it gets a primary timeout of probes to say so.
            let slot0_heard_out = !p.install_failed
                || self.bk_back_ns <= p.go_ns
                || self.bk.last_rx_ns >= self.bk_back_ns.saturating_add(pri_timeout_ns);
            return (p.open_seen && bk_alive && slot0_heard_out).then_some(p.late);
        }
        let view = self.gap_view(p.after_seq, now_ns);
        match view.judgement {
            Judgement::Go if bk_alive => {
                // Refused for as long as it stood, and slot 0 is back: no failover either way.
                if answered && !p.open_seen {
                    self.drop_pending();
                    return None;
                }
                (p.go, p.go_ns) = (true, now_ns);
                self.pending = Some(p);
                p.open_seen.then_some(p.late)
            }
            Judgement::Block if view.closed => {
                self.shared_silence_count += 1;
                self.drop_pending();
                None
            }
            Judgement::Answered => {
                self.drop_pending();
                None
            }
            Judgement::Go | Judgement::Wait | Judgement::Block => {
                if now_ns.saturating_sub(p.since_ns) > limit {
                    if answered {
                        if !view.settling {
                            self.drop_pending();
                        }
                    } else if self.bk_silent(now_ns, bk_timeout_ns) {
                        // A slot 0 still silent is not given up on: judged again once slot 1 is
                        // back.
                        self.parked = self.pending.filter(|p| p.open_seen);
                        self.drop_pending();
                    }
                }
                None
            }
        }
    }

    /// The gate refused the verdict. A decided one then stays on offer for the pending limit.
    pub fn note_refused(&mut self) {
        if let Some(p) = self.pending.as_mut() {
            p.refused = true;
        }
    }

    /// The verdict's install failed. A decided one stays on offer only while slot 0 is silent: a
    /// primary that answers again is left where it is. Returns the slot-0 sequence number past
    /// which the verdict is given up.
    pub fn note_install_failed(&mut self) -> u64 {
        let Some(p) = self.pending.as_mut() else {
            // A never-armed verdict is not held: any later answer ends it.
            self.na_install_failed = self.na_since_ns.is_some();
            return self.pri.last_seq;
        };
        (p.refused, p.install_failed) = (true, true);
        p.after_seq
    }

    /// Whether a verdict whose install failed is still on offer: a held one until it is dropped, a
    /// never-armed one until [`Self::reset_never_armed`]. A stall of the worker ends neither.
    pub fn failed_verdict_pending(&self) -> bool {
        self.na_install_failed || self.pending.is_some_and(|p| p.install_failed)
    }

    /// For the failover event: from the primary's timeout to the backup reply that made the held
    /// verdict fall due, and from there to now.
    pub fn evidence_timing_ns(&self, now_ns: u64) -> Option<(u64, u64)> {
        let p = self.pending?;
        Some((
            p.since_ns.saturating_sub(p.expiry_ns),
            now_ns.saturating_sub(p.since_ns),
        ))
    }

    /// How long a verdict waits for evidence, and, refused, to be acted on.
    fn pending_limit_ns(&self) -> u64 {
        SBFD_PENDING_NS.saturating_add(self.bk.rtt_range().1)
    }

    /// Ends a held verdict without a failover. A silence of slot 0 that began after it is judged
    /// from now.
    fn drop_pending(&mut self) {
        if self
            .pending
            .take()
            .is_some_and(|p| self.pri.last_seq > p.after_seq)
        {
            self.pri_dead_since_ns = None;
        }
    }

    fn gap_view(&self, after_seq: u64, now_ns: u64) -> GapView {
        let max = |lags: &[u64; 8]| lags.iter().max().copied().unwrap_or(0);
        let lag = max(&self.lag_ns);
        let rtt = [self.pri.rtt_range(), self.bk.rtt_range()];
        // A round trip that already is a legacy copy's does not take the lag a second time.
        let lag_ns = rtt[1].0.saturating_add(lag).saturating_sub(rtt[1].1);
        judge_gap(
            &self.ticks,
            &GapInput {
                after_seq,
                bk_floor: self.bk.reset_prev_seq,
                now_ns,
                tick_ns: self.tick_ns,
                rtt,
                lag_ns,
                late_ns: self.marked_lag_ns.iter().map(max).fold(lag, u64::max),
                held_rx_ns: self.held_rx_ns,
            },
        )
    }

    /// Bounded late-arm failover evaluation (`PR 3b` R2).
    /// Slot 1 vouches only with a reply received a primary timeout or more after slot 0's last one:
    /// replies that stop together with slot 0's are a stopped peer or a dead return, not a dead path.
    /// While primary is dead-armed and not [`Self::suspended`], evaluates `should_failover` across
    /// `[pri_dead_since_ns, pri_dead_since_ns + bk_timeout_ns]`. Returns `Some(is_late_arm)` when
    /// failover should trigger (`is_late_arm == true` when backup finished arming after primary died).
    /// After that window closes, a backup that went down and then collects `SBFD_MIN_ARM_REPLIES`
    /// further replies re-opens one more window of the same length.
    fn failover_condition(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
    ) -> Option<bool> {
        if self.suspended() {
            return None;
        }
        // Both slots on one path: slot 1 cannot vouch against it. A silence seen meanwhile is
        // judged anew once the slots differ.
        if !self.pri_hops.is_empty() && self.pri_hops == self.bk_hops {
            self.clear_pri_dead_episode();
            self.pending = None;
            return None;
        }
        if !self.pri.is_dead(now_ns, self.armed_ns, pri_timeout_ns) {
            self.clear_pri_dead_episode();
            return None;
        }
        let bk_alive = self.bk.is_alive(now_ns, bk_timeout_ns);
        let dead_since = match self.pri_dead_since_ns {
            Some(t) => t,
            None => {
                self.pri_dead_since_ns = Some(now_ns);
                self.pri_dead_bk_was_unarmed = !bk_alive;
                now_ns
            }
        };
        if !bk_alive {
            // A mark that followed `rx_count` while arming would demand extra replies.
            if self.bk.last_rx_ns == 0 || now_ns.saturating_sub(self.bk.last_rx_ns) > bk_timeout_ns
            {
                self.bk_down_rx_mark = Some(self.bk.rx_count);
            } else {
                self.bk_down_rx_mark.get_or_insert(0);
            }
        }
        if now_ns.saturating_sub(dead_since) > bk_timeout_ns {
            let rearmed = bk_alive
                && !self.late_reopen_used
                && self
                    .bk_down_rx_mark
                    .is_some_and(|m| self.bk.rx_count >= m.saturating_add(SBFD_MIN_ARM_REPLIES));
            if !rearmed {
                return None;
            }
            self.late_reopen_used = true;
            self.pri_dead_since_ns = Some(now_ns);
            self.pri_dead_bk_was_unarmed = true;
        }
        if !bk_alive || self.bk.last_rx_ns < self.pri.last_rx_ns.saturating_add(pri_timeout_ns) {
            return None;
        }
        self.bk_down_rx_mark = None;
        Some(self.pri_dead_bk_was_unarmed)
    }

    /// Returns true when primary is dead and we are still within the bounded late-arm window.
    #[inline]
    pub fn in_late_arm_window(&self, now_ns: u64, bk_timeout_ns: u64) -> bool {
        !self.suspended()
            && self
                .pri_dead_since_ns
                .is_some_and(|t0| now_ns.saturating_sub(t0) <= bk_timeout_ns)
    }

    /// Edge-triggered counter for simultaneous primary+backup slot timeouts (e.g. broken return path).
    pub fn check_both_slots_dead(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
    ) -> bool {
        let pri_dead = self.pri.is_dead(now_ns, self.armed_ns, pri_timeout_ns);
        let bk_dead = self.bk.is_dead(now_ns, self.armed_ns, bk_timeout_ns);
        if pri_dead && bk_dead && !self.bk.is_alive(now_ns, bk_timeout_ns) {
            if !self.both_dead_active {
                self.both_dead_active = true;
                self.both_slots_dead_count += 1;
                self.peer_was_silent = true;
                return true;
            }
        } else if self.pri.is_alive(now_ns, pri_timeout_ns)
            || self.bk.is_alive(now_ns, bk_timeout_ns)
        {
            self.both_dead_active = false;
        }
        false
    }

    /// P0-5: Returns the exact monotonic nanosecond deadline when the primary slot expires,
    /// allowing the worker `poll()` to wake immediately instead of waiting for a 20 ms tick.
    pub fn next_failover_deadline_ns(&self, pri_timeout_ns: u64) -> Option<u64> {
        if self.suspended() || self.pri.rx_count < SBFD_MIN_ARM_REPLIES || self.pri.last_rx_ns == 0
        {
            return None;
        }
        let d_rx = self.pri.last_rx_ns.saturating_add(pri_timeout_ns);
        let d_arm = self.armed_ns.saturating_add(pri_timeout_ns);
        Some(d_rx.max(d_arm).saturating_add(1))
    }

    /// Earliest time the worker must wake to evaluate this session, or `None` when nothing is
    /// pending beyond the regular probe tick.
    ///
    /// `last_eval_deadline_ns` is the newest primary deadline already evaluated to a final verdict;
    /// a deadline at or before it must not wake the worker again, because it stays in the past until
    /// the primary replies and would turn the worker's `poll()` timeout into a permanent 0 ms.
    pub fn next_eval_wake_ns(
        &self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        last_eval_deadline_ns: u64,
        not_before_ns: u64,
        backoff_until_ns: u64,
    ) -> Option<u64> {
        let undecided =
            |p: Pending| !p.go && now_ns.saturating_sub(p.since_ns) <= self.pending_limit_ns();
        if self.pending.is_some_and(undecided) {
            return Some(now_ns.saturating_add(5_000_000).max(backoff_until_ns));
        }
        if self.in_late_arm_window(now_ns, bk_timeout_ns) {
            // Only a reply can give the verdict now, and it wakes the worker by itself.
            let floor = not_before_ns.max(backoff_until_ns);
            return (floor > now_ns).then_some(floor);
        }
        self.next_failover_deadline_ns(pri_timeout_ns)
            .filter(|&d| d > last_eval_deadline_ns)
            .map(|d| d.max(not_before_ns).max(backoff_until_ns))
    }

    /// Runs [`Self::eval_failover_window`] for the worker and records in `last_eval_deadline_ns`
    /// when the current primary deadline has reached its final "no failover" verdict.
    pub fn eval_failover_and_latch(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        last_eval_deadline_ns: &mut u64,
    ) -> Option<bool> {
        let fo = self.eval_failover_window(now_ns, pri_timeout_ns, bk_timeout_ns);
        if fo.is_none() && !self.in_late_arm_window(now_ns, bk_timeout_ns) {
            if let Some(d) = self
                .next_failover_deadline_ns(pri_timeout_ns)
                .filter(|&d| d <= now_ns)
            {
                *last_eval_deadline_ns = d;
            }
        }
        fo
    }

    /// Starts the never-armed window over: it counts only if it holds without a break.
    pub fn reset_never_armed(&mut self) {
        self.na_since_ns = None;
        self.na_sent = 0;
        self.na_install_failed = false;
    }

    /// Counts a slot-0 probe toward the never-armed verdict if it went into its path
    /// ([`sbfd_probe_offered`]).
    pub fn note_probe_sent<T>(&mut self, res: &std::io::Result<T>) {
        if sbfd_probe_offered(res) {
            self.na_sent = self.na_sent.saturating_add(1);
        }
    }

    /// The verdict for a primary that never armed, which [`Self::eval_failover_window`] cannot
    /// judge. It is due once all of this has held without a break for a window, with
    /// [`SBFD_NEVER_ARMED_MIN_SENDS`] probes sent inside it: slot 0 has been bound for a window and
    /// nothing came back for that long, while slot 1 is alive and is answered on the legacy leg.
    /// That leg is the only return slot 0 has, so the two slots differ in their forward path alone.
    /// `need_return_proof` is false only in the fault-injection red control.
    pub fn never_armed_due(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        need_return_proof: bool,
    ) -> bool {
        let window = sbfd_never_armed_window_ns(pri_timeout_ns);
        let age = |t: u64| now_ns.saturating_sub(t);
        let holds = !self.suspended()
            && !self.pri_hops.is_empty()
            && self.pri_hops != self.bk_hops
            && self.pri.rx_count < SBFD_MIN_ARM_REPLIES
            && (self.pri.last_heard_ns == 0 || age(self.pri.last_heard_ns) > window)
            && age(self.pri.reset_ns) >= window
            && self.bk.is_alive(now_ns, bk_timeout_ns)
            && (!need_return_proof
                || (self.bk_legacy_rx_ns != 0 && age(self.bk_legacy_rx_ns) <= bk_timeout_ns));
        if !holds {
            self.reset_never_armed();
            return false;
        }
        let Some(since) = self.na_since_ns else {
            self.na_since_ns = Some(now_ns);
            self.na_sent = 0;
            return false;
        };
        age(since) >= window && self.na_sent >= SBFD_NEVER_ARMED_MIN_SENDS
    }

    /// Remembers slot 0's path as failed and counts a failover.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn mark_failed_over(&mut self) {
        self.mark_failed_over_with_late(false);
    }

    /// As [`Self::mark_failed_over`], optionally recording a late-arm failover (`PR 3b` R2).
    pub fn mark_failed_over_with_late(&mut self, is_late_arm: bool) {
        self.remember();
        self.failover_count += 1;
        if is_late_arm {
            self.late_arm_failover_count += 1;
        }
    }

    /// Forgets the remembered path slot 0 is probing once it has answered without a gap for
    /// `hold_ns`. Another path answering on slot 0 proves nothing about it.
    pub fn check_recovery(&mut self, now_ns: u64, timeout_ns: u64, hold_ns: u64) -> bool {
        if !self.suspended() || !self.pri.is_alive(now_ns, timeout_ns) {
            self.pri_healthy_since_ns = None;
            return false;
        }
        let since = *self.pri_healthy_since_ns.get_or_insert(now_ns);
        if now_ns.saturating_sub(since) < hold_ns {
            return false;
        }
        self.failed.retain(|f| *f != self.pri_hops);
        self.pri_healthy_since_ns = None;
        true
    }
}

/// Whether a probe went into its path: the stack took it, or refused it with the error of a route
/// the path leads into (none, unreachable, blackhole, prohibit), as it refuses data sent the same
/// way. A seg6 probe route returns that error from the send itself. Any other failure is local
/// trouble (a filter, a full queue) and says nothing about the path.
pub fn sbfd_probe_offered<T>(res: &std::io::Result<T>) -> bool {
    match res {
        Ok(_) => true,
        #[cfg(unix)]
        Err(e) => matches!(
            e.raw_os_error(),
            Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EINVAL | libc::EACCES)
        ),
        #[cfg(not(unix))]
        Err(_) => false,
    }
}

/// P1-1: Enables kernel `SO_TIMESTAMPNS` on a UDP socket so RX timestamps exclude userspace scheduling jitter.
#[cfg(target_os = "linux")]
pub fn enable_so_timestampns(fd: std::os::unix::io::RawFd) -> bool {
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            &one as *const _ as *const _,
            std::mem::size_of::<libc::c_int>() as _,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct AlignedCmsg([u8; 256]);

/// P1-1: Non-blocking `recvmsg` extracting `SCM_TIMESTAMPNS` converted to `CLOCK_MONOTONIC_RAW`.
#[cfg(target_os = "linux")]
pub fn try_recv_udp_with_kernel_ts(
    sock: &std::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, i64)> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let mut addr_storage: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsg([0u8; 256]);
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = &mut addr_storage as *mut _ as *mut _;
    hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = cmsg_buf.0.as_mut_ptr() as *mut _;
    hdr.msg_controllen = cmsg_buf.0.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut hdr, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut rx_ns = veer_probe::clock::mono_raw_ns();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPNS
            {
                let min_len = libc::CMSG_LEN(std::mem::size_of::<libc::timespec>() as u32) as usize;
                if (*cmsg).cmsg_len as usize >= min_len {
                    let ts_ptr = libc::CMSG_DATA(cmsg) as *const libc::timespec;
                    let tv: libc::timespec = std::ptr::read_unaligned(ts_ptr);
                    if tv.tv_sec != 0 || tv.tv_nsec != 0 {
                        let rt_ns = (tv.tv_sec as i64)
                            .saturating_mul(1_000_000_000)
                            .saturating_add(tv.tv_nsec as i64);
                        rx_ns = veer_probe::clock::realtime_to_mono_raw_ns(rt_ns);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
        }
    }
    let ip = Ipv4Addr::from(u32::from_be(addr_storage.sin_addr.s_addr));
    let port = u16::from_be(addr_storage.sin_port);
    Ok((
        n as usize,
        SocketAddr::V4(SocketAddrV4::new(ip, port)),
        rx_ns,
    ))
}

/// P1-1: Async receive with kernel `SO_TIMESTAMPNS` (falls back to `mono_raw_ns` if unavailable).
#[cfg(target_os = "linux")]
pub async fn recv_udp_with_kernel_ts(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, i64)> {
    loop {
        sock.readable().await?;
        match sock.try_io(tokio::io::Interest::READABLE, || {
            use std::os::unix::io::AsRawFd;
            let fd = sock.as_raw_fd();
            let mut addr_storage: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut _,
                iov_len: buf.len(),
            };
            let mut cmsg_buf = AlignedCmsg([0u8; 256]);
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            hdr.msg_name = &mut addr_storage as *mut _ as *mut _;
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            hdr.msg_control = cmsg_buf.0.as_mut_ptr() as *mut _;
            hdr.msg_controllen = cmsg_buf.0.len() as _;

            let n = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut rx_ns = veer_probe::clock::mono_raw_ns();
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPNS
                    {
                        let min_len =
                            libc::CMSG_LEN(std::mem::size_of::<libc::timespec>() as u32) as usize;
                        if (*cmsg).cmsg_len as usize >= min_len {
                            let ts_ptr = libc::CMSG_DATA(cmsg) as *const libc::timespec;
                            let tv: libc::timespec = std::ptr::read_unaligned(ts_ptr);
                            if tv.tv_sec != 0 || tv.tv_nsec != 0 {
                                let rt_ns = (tv.tv_sec as i64)
                                    .saturating_mul(1_000_000_000)
                                    .saturating_add(tv.tv_nsec as i64);
                                rx_ns = veer_probe::clock::realtime_to_mono_raw_ns(rt_ns);
                            }
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
                }
            }
            let ip = Ipv4Addr::from(u32::from_be(addr_storage.sin_addr.s_addr));
            let port = u16::from_be(addr_storage.sin_port);
            Ok((
                n as usize,
                SocketAddr::V4(SocketAddrV4::new(ip, port)),
                rx_ns,
            ))
        }) {
            Ok(v) => return Ok(v),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

/// P2-4: Opens a single shared S-BFD TX socket (for `SO_MARK` cmsg + `sendmmsg`, Linux 5.17+).
#[cfg(target_os = "linux")]
pub fn open_sbfd_shared_tx_in_netns(
    ns: &veer_common::NetnsHandle,
    vrf_name: &str,
    src_ip: Ipv4Addr,
    probe_dscp: u8,
) -> Result<std::net::UdpSocket, String> {
    let vrf = vrf_name.to_string();
    ns.run(move || -> Result<std::net::UdpSocket, String> {
        use std::os::unix::io::AsRawFd;
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("sbfd shared tx socket failed: {e}"))?;
        s.set_nonblocking(true).map_err(|e| e.to_string())?;
        let ifb = vrf.as_bytes();
        if unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                ifb.as_ptr() as *const _,
                ifb.len() as _,
            )
        } != 0
        {
            return Err(format!(
                "SO_BINDTODEVICE({vrf}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _ = enable_so_timestampns(s.as_raw_fd());
        veer_common::apply_control_qos(s.as_raw_fd(), probe_dscp);
        s.bind(&SocketAddr::V4(SocketAddrV4::new(src_ip, 0)).into())
            .map_err(|e| format!("sbfd shared tx bind({src_ip}:0) failed: {e}"))?;
        Ok(s.into())
    })
}

/// P2-4 + PR 3b: Sends a batch of S-BFD probes with per-packet aligned `SO_MARK` cmsg via
/// `sendmmsg(2)`, skipping any individual failing index so a dead primary leg cannot abort
/// the backup probe in the same batch. Returns how item 0 (the slot-0 probe) fared.
#[cfg(target_os = "linux")]
pub fn send_sbfd_batch_marked(
    fd: std::os::unix::io::RawFd,
    items: &[([u8; SBFD_WIRE_LEN], SocketAddrV4, u32)],
) -> std::io::Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let n = items.len();
    let mut addrs: Vec<libc::sockaddr_in> = Vec::with_capacity(n);
    let mut iovs: Vec<libc::iovec> = Vec::with_capacity(n);
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u32>() as u32) as usize };
    let mut cmsgs: Vec<AlignedCmsg> = (0..n).map(|_| AlignedCmsg([0u8; 256])).collect();
    let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(n);

    for (i, (wire, addr, mark)) in items.iter().enumerate() {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as _;
        sa.sin_port = addr.port().to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
        addrs.push(sa);
        iovs.push(libc::iovec {
            iov_base: wire.as_ptr() as *mut _,
            iov_len: SBFD_WIRE_LEN,
        });
        let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
        m.msg_hdr.msg_control = cmsgs[i].0.as_mut_ptr() as *mut _;
        m.msg_hdr.msg_controllen = cmsg_space as _;
        unsafe {
            let cm = libc::CMSG_FIRSTHDR(&m.msg_hdr);
            if !cm.is_null() {
                (*cm).cmsg_level = libc::SOL_SOCKET;
                (*cm).cmsg_type = libc::SO_MARK;
                (*cm).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u32>() as u32) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(cm) as *mut u32, *mark);
            }
        }
        msgs.push(m);
    }
    for i in 0..n {
        msgs[i].msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut _;
        msgs[i].msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
        msgs[i].msg_hdr.msg_iov = &mut iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
    sbfd_send_batch(n, |off| {
        // Gate W1 P2-11: invoke SYS_sendmmsg directly so 64-bit musl issues a true single syscall
        // instead of its userspace sendmsg() compatibility loop.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_sendmmsg,
                fd,
                msgs.as_mut_ptr().add(off),
                (n - off) as libc::c_uint,
                0 as libc::c_int,
            )
        };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    })
}

/// Drives a batch send of `n` datagrams: `send_from(off)` hands the stack those from `off` on and
/// returns how many it took. One it refuses is skipped. Returns how datagram 0 fared.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn sbfd_send_batch(
    n: usize,
    mut send_from: impl FnMut(usize) -> std::io::Result<usize>,
) -> std::io::Result<()> {
    let mut first: std::io::Result<()> = Ok(());
    let mut off = 0usize;
    while off < n {
        match send_from(off) {
            Ok(sent) if sent > 0 => off += sent,
            res => {
                // With `off == 0` nothing went out and the error is datagram 0's own.
                if off == 0 {
                    first = Err(res
                        .err()
                        .unwrap_or_else(|| std::io::ErrorKind::WriteZero.into()));
                }
                off += 1;
            }
        }
    }
    first
}

/// PR 3b (R1): Receives a single S-BFD probe on the reflector socket, capturing the probed local
/// destination IP via `IP_PKTINFO` (even when bound to `0.0.0.0`).
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn recv_sbfd_with_pktinfo(
    sock: &std::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddrV4, Option<Ipv4Addr>)> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let mut addr_storage: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsg([0u8; 256]);
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = &mut addr_storage as *mut _ as *mut _;
    hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = cmsg_buf.0.as_mut_ptr() as *mut _;
    hdr.msg_controllen = cmsg_buf.0.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut local_ip: Option<Ipv4Addr> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_PKTINFO {
                let min_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize;
                if (*cmsg).cmsg_len as usize >= min_len {
                    let pi: libc::in_pktinfo =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo);
                    let spec = Ipv4Addr::from(u32::from_be(pi.ipi_spec_dst.s_addr));
                    let dst = Ipv4Addr::from(u32::from_be(pi.ipi_addr.s_addr));
                    local_ip = if !spec.is_unspecified() {
                        Some(spec)
                    } else if !dst.is_unspecified() {
                        Some(dst)
                    } else {
                        None
                    };
                }
            }
            cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
        }
    }
    let ip = Ipv4Addr::from(u32::from_be(addr_storage.sin_addr.s_addr));
    let port = u16::from_be(addr_storage.sin_port);
    Ok((n as usize, SocketAddrV4::new(ip, port), local_ip))
}

/// PR 3b (R1): Transmits 1 to 3 S-BFD reflector reply copies in one `sendmmsg(2)` call using
/// aligned cmsg buffers (`IP_PKTINFO` + optional `SO_MARK`). Index 0 MUST be the legacy unmarked
/// copy (Invariant SB1). Returns `(sent_count, saw_eperm)`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn send_sbfd_reflector_replies(
    sock: &std::net::UdpSocket,
    dst: SocketAddrV4,
    local_ip: Option<Ipv4Addr>,
    replies: &[([u8; SBFD_WIRE_LEN], Option<u32>)],
) -> (usize, bool) {
    use std::os::unix::io::AsRawFd;
    if replies.is_empty() {
        return (0, false);
    }
    let fd = sock.as_raw_fd();
    let n = replies.len().min(3);
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as _;
    sa.sin_port = dst.port().to_be();
    sa.sin_addr.s_addr = u32::from_ne_bytes(dst.ip().octets());

    let mut iovs: [libc::iovec; 3] = unsafe { std::mem::zeroed() };
    let mut cmsgs: [AlignedCmsg; 3] = [
        AlignedCmsg([0u8; 256]),
        AlignedCmsg([0u8; 256]),
        AlignedCmsg([0u8; 256]),
    ];
    let mut msgs: [libc::mmsghdr; 3] = unsafe { std::mem::zeroed() };
    let pktinfo_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize };
    let mark_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u32>() as u32) as usize };

    for i in 0..n {
        let (wire, mark_opt) = &replies[i];
        iovs[i] = libc::iovec {
            iov_base: wire.as_ptr() as *mut _,
            iov_len: SBFD_WIRE_LEN,
        };
        let mut total_cmsg = 0usize;
        if local_ip.is_some() {
            total_cmsg += pktinfo_space;
        }
        if mark_opt.is_some() {
            total_cmsg += mark_space;
        }
        if total_cmsg > 0 {
            msgs[i].msg_hdr.msg_control = cmsgs[i].0.as_mut_ptr() as *mut _;
            msgs[i].msg_hdr.msg_controllen = total_cmsg as _;
            unsafe {
                let mut cm = libc::CMSG_FIRSTHDR(&msgs[i].msg_hdr);
                if let Some(lip) = local_ip {
                    if !cm.is_null() {
                        (*cm).cmsg_level = libc::IPPROTO_IP;
                        (*cm).cmsg_type = libc::IP_PKTINFO;
                        (*cm).cmsg_len =
                            libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
                        let mut pi: libc::in_pktinfo = std::mem::zeroed();
                        pi.ipi_ifindex = 0;
                        pi.ipi_spec_dst.s_addr = u32::from_ne_bytes(lip.octets());
                        std::ptr::write_unaligned(libc::CMSG_DATA(cm) as *mut libc::in_pktinfo, pi);
                        cm = libc::CMSG_NXTHDR(&msgs[i].msg_hdr, cm);
                    }
                }
                if let Some(mark) = *mark_opt {
                    if !cm.is_null() {
                        (*cm).cmsg_level = libc::SOL_SOCKET;
                        (*cm).cmsg_type = libc::SO_MARK;
                        (*cm).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u32>() as u32) as _;
                        std::ptr::write_unaligned(libc::CMSG_DATA(cm) as *mut u32, mark);
                    }
                }
            }
        }
    }
    for i in 0..n {
        msgs[i].msg_hdr.msg_name = &mut sa as *mut _ as *mut _;
        msgs[i].msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
        msgs[i].msg_hdr.msg_iov = &mut iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    let mut total_sent = 0usize;
    let mut saw_eperm = false;
    let mut off = 0usize;
    while off < n {
        // Gate W1 P2-11: invoke SYS_sendmmsg directly so 64-bit musl issues a true single syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_sendmmsg,
                fd,
                msgs.as_mut_ptr().add(off),
                (n - off) as libc::c_uint,
                0 as libc::c_int,
            )
        };
        if rc > 0 {
            let sent = rc as usize;
            total_sent += sent;
            off += sent;
        } else {
            let err = std::io::Error::last_os_error();
            // Gate W1 P2-1: only latch SO_MARK off when a marked copy (index >= 1) hits EPERM,
            // never when unmarked legacy copy 0 fails (e.g. local firewall rule).
            if off >= 1 && replies[off].1.is_some() && err.raw_os_error() == Some(libc::EPERM) {
                saw_eperm = true;
            }
            off += 1;
        }
    }
    (total_sent, saw_eperm)
}

/// H16 (`v0.7.0` PR 8b): Maximum S-BFD probes drained per `recvmmsg(MSG_WAITFORONE)` call.
#[cfg(target_os = "linux")]
pub const SBFD_REFL_BATCH: usize = 32;
/// H16: Maximum reply datagrams queued per batch (`32` probes x up to `3` multi-copy replies).
#[cfg(target_os = "linux")]
pub const SBFD_REFL_MAX_TX: usize = SBFD_REFL_BATCH * 3;

/// H16: Heap-allocated `recvmmsg`/`sendmmsg` batching state for the 64 KiB-stack
/// `veer-sbfd-refl` thread. Allocates all packet, sockaddr, iovec, and cmsg buffers ONCE on the
/// heap via `Vec::into_boxed_slice` (never on the thread stack) and resets value-result
/// `msg_namelen` / `msg_controllen` before every `recvmmsg`.
#[cfg(target_os = "linux")]
pub struct SbfdReflectorBatcher {
    rx_bufs: Box<[[u8; 128]]>,
    rx_addrs: Box<[libc::sockaddr_in]>,
    rx_iovs: Box<[libc::iovec]>,
    rx_cmsgs: Box<[AlignedCmsg]>,
    rx_msgs: Box<[libc::mmsghdr]>,
    tx_wires: Box<[[u8; SBFD_WIRE_LEN]]>,
    tx_addrs: Box<[libc::sockaddr_in]>,
    tx_iovs: Box<[libc::iovec]>,
    tx_cmsgs: Box<[AlignedCmsg]>,
    tx_msgs: Box<[libc::mmsghdr]>,
    tx_is_marked: Box<[bool]>,
    tx_probe_idx: Box<[u16]>,
    tx_len: usize,
}

#[cfg(target_os = "linux")]
impl SbfdReflectorBatcher {
    pub fn new() -> Self {
        let zero_sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let zero_iov: libc::iovec = unsafe { std::mem::zeroed() };
        let zero_mmsg: libc::mmsghdr = unsafe { std::mem::zeroed() };
        Self {
            rx_bufs: vec![[0u8; 128]; SBFD_REFL_BATCH].into_boxed_slice(),
            rx_addrs: vec![zero_sa; SBFD_REFL_BATCH].into_boxed_slice(),
            rx_iovs: vec![zero_iov; SBFD_REFL_BATCH].into_boxed_slice(),
            rx_cmsgs: vec![AlignedCmsg([0u8; 256]); SBFD_REFL_BATCH].into_boxed_slice(),
            rx_msgs: vec![zero_mmsg; SBFD_REFL_BATCH].into_boxed_slice(),
            tx_wires: vec![[0u8; SBFD_WIRE_LEN]; SBFD_REFL_MAX_TX].into_boxed_slice(),
            tx_addrs: vec![zero_sa; SBFD_REFL_MAX_TX].into_boxed_slice(),
            tx_iovs: vec![zero_iov; SBFD_REFL_MAX_TX].into_boxed_slice(),
            tx_cmsgs: vec![AlignedCmsg([0u8; 256]); SBFD_REFL_MAX_TX].into_boxed_slice(),
            tx_msgs: vec![zero_mmsg; SBFD_REFL_MAX_TX].into_boxed_slice(),
            tx_is_marked: vec![false; SBFD_REFL_MAX_TX].into_boxed_slice(),
            tx_probe_idx: vec![0u16; SBFD_REFL_MAX_TX].into_boxed_slice(),
            tx_len: 0,
        }
    }

    /// Blocks for the first datagram (bounded by socket `SO_RCVTIMEO = 250 ms`) and drains up to
    /// `SBFD_REFL_BATCH` (32) queued datagrams in a single `SYS_recvmmsg(..., MSG_WAITFORONE)` call.
    pub fn recv_batch(&mut self, sock: &std::net::UdpSocket) -> std::io::Result<usize> {
        use std::os::unix::io::AsRawFd;
        let fd = sock.as_raw_fd();
        for i in 0..SBFD_REFL_BATCH {
            self.rx_iovs[i] = libc::iovec {
                iov_base: self.rx_bufs[i].as_mut_ptr() as *mut _,
                iov_len: self.rx_bufs[i].len(),
            };
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_name = &mut self.rx_addrs[i] as *mut _ as *mut _;
            m.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
            m.msg_hdr.msg_iov = &mut self.rx_iovs[i];
            m.msg_hdr.msg_iovlen = 1;
            m.msg_hdr.msg_control = self.rx_cmsgs[i].0.as_mut_ptr() as *mut _;
            m.msg_hdr.msg_controllen = self.rx_cmsgs[i].0.len() as _;
            self.rx_msgs[i] = m;
        }
        // Invoke SYS_recvmmsg directly so 64-bit musl issues a true single syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_recvmmsg,
                fd,
                self.rx_msgs.as_mut_ptr(),
                SBFD_REFL_BATCH as libc::c_uint,
                libc::MSG_WAITFORONE as libc::c_int,
                std::ptr::null_mut::<libc::timespec>(),
            )
        };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok((rc as usize).min(SBFD_REFL_BATCH))
        }
    }

    /// Extracts `(payload_slice, peer_addr, local_pktinfo_ip)` for received batch index `i`.
    pub fn rx_item(&self, i: usize) -> (&[u8], SocketAddrV4, Option<Ipv4Addr>) {
        let len = (self.rx_msgs[i].msg_len as usize).min(self.rx_bufs[i].len());
        let mut local_ip: Option<Ipv4Addr> = None;
        unsafe {
            let hdr = &self.rx_msgs[i].msg_hdr;
            let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_PKTINFO {
                    let min_len =
                        libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize;
                    if (*cmsg).cmsg_len as usize >= min_len {
                        let pi: libc::in_pktinfo = std::ptr::read_unaligned(
                            libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo
                        );
                        let spec = Ipv4Addr::from(u32::from_be(pi.ipi_spec_dst.s_addr));
                        let dst = Ipv4Addr::from(u32::from_be(pi.ipi_addr.s_addr));
                        local_ip = if !spec.is_unspecified() {
                            Some(spec)
                        } else if !dst.is_unspecified() {
                            Some(dst)
                        } else {
                            None
                        };
                    }
                }
                cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
            }
        }
        let sa = self.rx_addrs[i];
        let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
        let port = u16::from_be(sa.sin_port);
        (
            &self.rx_bufs[i][..len],
            SocketAddrV4::new(ip, port),
            local_ip,
        )
    }

    pub fn clear_tx(&mut self) {
        self.tx_len = 0;
    }

    /// Appends 1..=3 reply copies for `probe_idx` into the batch TX queue (index 0 of each probe
    /// MUST be the unmarked legacy reply per Invariant SB1).
    pub fn push_tx_replies(
        &mut self,
        probe_idx: u16,
        dst: SocketAddrV4,
        local_ip: Option<Ipv4Addr>,
        replies: &[([u8; SBFD_WIRE_LEN], Option<u32>)],
    ) {
        let pktinfo_space =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize };
        let mark_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u32>() as u32) as usize };
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as _;
        sa.sin_port = dst.port().to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes(dst.ip().octets());

        for &(wire, mark_opt) in replies {
            if self.tx_len >= SBFD_REFL_MAX_TX {
                break;
            }
            let idx = self.tx_len;
            self.tx_len += 1;
            self.tx_wires[idx] = wire;
            self.tx_addrs[idx] = sa;
            self.tx_is_marked[idx] = mark_opt.is_some();
            self.tx_probe_idx[idx] = probe_idx;
            self.tx_iovs[idx] = libc::iovec {
                iov_base: self.tx_wires[idx].as_ptr() as *mut _,
                iov_len: SBFD_WIRE_LEN,
            };
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_name = &mut self.tx_addrs[idx] as *mut _ as *mut _;
            m.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
            m.msg_hdr.msg_iov = &mut self.tx_iovs[idx];
            m.msg_hdr.msg_iovlen = 1;

            let mut total_cmsg = 0usize;
            if local_ip.is_some() {
                total_cmsg += pktinfo_space;
            }
            if mark_opt.is_some() {
                total_cmsg += mark_space;
            }
            if total_cmsg > 0 {
                self.tx_cmsgs[idx].0[..total_cmsg].fill(0);
                m.msg_hdr.msg_control = self.tx_cmsgs[idx].0.as_mut_ptr() as *mut _;
                m.msg_hdr.msg_controllen = total_cmsg as _;
                unsafe {
                    let mut cm = libc::CMSG_FIRSTHDR(&m.msg_hdr);
                    if let Some(lip) = local_ip {
                        if !cm.is_null() {
                            (*cm).cmsg_level = libc::IPPROTO_IP;
                            (*cm).cmsg_type = libc::IP_PKTINFO;
                            (*cm).cmsg_len =
                                libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
                            let mut pi: libc::in_pktinfo = std::mem::zeroed();
                            pi.ipi_ifindex = 0;
                            pi.ipi_spec_dst.s_addr = u32::from_ne_bytes(lip.octets());
                            std::ptr::write_unaligned(
                                libc::CMSG_DATA(cm) as *mut libc::in_pktinfo,
                                pi,
                            );
                            cm = libc::CMSG_NXTHDR(&m.msg_hdr, cm);
                        }
                    }
                    if let Some(mark) = mark_opt {
                        if !cm.is_null() {
                            (*cm).cmsg_level = libc::SOL_SOCKET;
                            (*cm).cmsg_type = libc::SO_MARK;
                            (*cm).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u32>() as u32) as _;
                            std::ptr::write_unaligned(libc::CMSG_DATA(cm) as *mut u32, mark);
                        }
                    }
                }
            }
            self.tx_msgs[idx] = m;
        }
    }

    /// Flushes all queued replies via `SYS_sendmmsg(2)` (one syscall in the common case).
    /// Returns `(total_sent, multi_probes_sent, saw_eperm)`.
    pub fn flush_tx(&mut self, sock: &std::net::UdpSocket) -> (usize, usize, bool) {
        use std::os::unix::io::AsRawFd;
        let n = self.tx_len;
        if n == 0 {
            return (0, 0, false);
        }
        let fd = sock.as_raw_fd();
        let mut total_sent = 0usize;
        let mut saw_eperm = false;
        let mut per_probe_sent = [0u8; SBFD_REFL_BATCH];
        let mut off = 0usize;
        while off < n {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_sendmmsg,
                    fd,
                    self.tx_msgs.as_mut_ptr().add(off),
                    (n - off) as libc::c_uint,
                    0 as libc::c_int,
                )
            };
            if rc > 0 {
                let sent = (rc as usize).min(n - off);
                for i in off..(off + sent) {
                    let pidx = self.tx_probe_idx[i] as usize;
                    if pidx < SBFD_REFL_BATCH {
                        per_probe_sent[pidx] = per_probe_sent[pidx].saturating_add(1);
                    }
                }
                total_sent += sent;
                off += sent;
            } else {
                let err = std::io::Error::last_os_error();
                if self.tx_is_marked[off] && err.raw_os_error() == Some(libc::EPERM) {
                    saw_eperm = true;
                }
                off += 1;
            }
        }
        let multi_probes_sent = per_probe_sent.iter().filter(|&&c| c > 1).count();
        self.tx_len = 0;
        (total_sent, multi_probes_sent, saw_eperm)
    }
}

/// Opens the VRF-bound S-BFD reflector socket inside `netns` with `IP_PKTINFO` enabled (`PR 3b` R1).
#[cfg(target_os = "linux")]
pub fn open_sbfd_reflector_in_netns(
    ns: &veer_common::NetnsHandle,
    vrf_name: &str,
    bind_ip: Ipv4Addr,
    port: u16,
    probe_dscp: u8,
) -> Result<std::net::UdpSocket, String> {
    let vrf = vrf_name.to_string();
    ns.run(move || -> Result<std::net::UdpSocket, String> {
        use std::os::unix::io::AsRawFd;
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("sbfd reflector socket failed: {e}"))?;
        s.set_reuse_address(true).map_err(|e| e.to_string())?;
        s.set_nonblocking(true).map_err(|e| e.to_string())?;
        let ifb = vrf.as_bytes();
        if unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                ifb.as_ptr() as *const _,
                ifb.len() as _,
            )
        } != 0
        {
            return Err(format!(
                "sbfd SO_BINDTODEVICE({vrf}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let one: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                s.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                &one as *const _ as *const _,
                std::mem::size_of::<libc::c_int>() as _,
            );
        }
        veer_common::apply_control_qos(s.as_raw_fd(), probe_dscp);
        s.bind(&SocketAddr::V4(SocketAddrV4::new(bind_ip, port)).into())
            .map_err(|e| format!("sbfd bind({bind_ip}:{port}) failed: {e}"))?;
        Ok(s.into())
    })
}

/// Opens a pair of `SO_MARK`-tagged S-BFD TX sockets explicitly bound to `src_ip` (Mythos C2!).
#[cfg(target_os = "linux")]
pub fn open_sbfd_tx_pair_in_netns(
    ns: &veer_common::NetnsHandle,
    vrf_name: &str,
    src_ip: Ipv4Addr,
    primary_mark: u32,
    backup_mark: u32,
    probe_dscp: u8,
) -> Result<(std::net::UdpSocket, std::net::UdpSocket), String> {
    let vrf = vrf_name.to_string();
    ns.run(move || -> Result<_, String> {
        use std::os::unix::io::AsRawFd;
        let make = |mark: u32| -> Result<std::net::UdpSocket, String> {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                .map_err(|e| format!("sbfd tx socket failed: {e}"))?;
            s.set_nonblocking(true).map_err(|e| e.to_string())?;
            let ifb = vrf.as_bytes();
            if unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    ifb.as_ptr() as *const _,
                    ifb.len() as _,
                )
            } != 0
            {
                return Err(format!(
                    "sbfd tx SO_BINDTODEVICE({vrf}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mv: libc::c_uint = mark;
            if unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &mv as *const _ as *const _,
                    std::mem::size_of::<libc::c_uint>() as _,
                )
            } != 0
            {
                return Err(format!(
                    "sbfd tx SO_MARK({mark}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _ = enable_so_timestampns(s.as_raw_fd());
            veer_common::apply_control_qos(s.as_raw_fd(), probe_dscp);
            // CRITICAL (Mythos C2): bind explicitly to overlay source IP inside VRF!
            s.bind(&SocketAddr::V4(SocketAddrV4::new(src_ip, 0)).into())
                .map_err(|e| format!("sbfd tx bind({src_ip}:0) failed: {e}"))?;
            Ok(s.into())
        };
        Ok((make(primary_mark)?, make(backup_mark)?))
    })
}

#[allow(dead_code)]
#[cfg(not(target_os = "linux"))]
pub fn enable_so_timestampns(_fd: i32) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn try_recv_udp_with_kernel_ts(
    sock: &std::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, i64)> {
    let (n, src) = sock.recv_from(buf)?;
    Ok((n, src, veer_probe::clock::mono_raw_ns()))
}

#[cfg(not(target_os = "linux"))]
pub async fn recv_udp_with_kernel_ts(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, i64)> {
    let (n, src) = sock.recv_from(buf).await?;
    Ok((n, src, veer_probe::clock::mono_raw_ns()))
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_shared_tx_in_netns(
    _ns: &veer_common::NetnsHandle,
    _vrf_name: &str,
    _src_ip: Ipv4Addr,
    _probe_dscp: u8,
) -> Result<std::net::UdpSocket, String> {
    let s =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    Ok(s.into())
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_reflector_in_netns(
    _ns: &veer_common::NetnsHandle,
    _vrf_name: &str,
    _bind_ip: Ipv4Addr,
    _port: u16,
    _probe_dscp: u8,
) -> Result<std::net::UdpSocket, String> {
    let s =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    s.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    Ok(s.into())
}

#[cfg(not(target_os = "linux"))]
pub fn open_sbfd_tx_pair_in_netns(
    _ns: &veer_common::NetnsHandle,
    _vrf_name: &str,
    _src_ip: Ipv4Addr,
    _primary_mark: u32,
    _backup_mark: u32,
    _probe_dscp: u8,
) -> Result<(std::net::UdpSocket, std::net::UdpSocket), String> {
    let s1 =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s1.set_nonblocking(true).map_err(|e| e.to_string())?;
    s1.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    let s2 =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s2.set_nonblocking(true).map_err(|e| e.to_string())?;
    s2.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    Ok((s1.into(), s2.into()))
}

#[cfg(not(target_os = "linux"))]
pub fn recv_sbfd_with_pktinfo(
    sock: &std::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddrV4, Option<Ipv4Addr>)> {
    let (n, src) = sock.recv_from(buf)?;
    match src {
        SocketAddr::V4(v4) => Ok((n, v4, None)),
        SocketAddr::V6(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unexpected ipv6 source on ipv4 sbfd socket",
        )),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn send_sbfd_reflector_replies(
    sock: &std::net::UdpSocket,
    dst: SocketAddrV4,
    _local_ip: Option<Ipv4Addr>,
    replies: &[([u8; SBFD_WIRE_LEN], Option<u32>)],
) -> (usize, bool) {
    if let Some((wire, _)) = replies.first() {
        if sock.send_to(wire, dst).is_ok() {
            return (1, false);
        }
    }
    (0, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_reply(src: u16, dst: u16, slot: u8, seq: u64, tx_ns: i64) -> SbfdPacket {
        SbfdPacket {
            is_reply: true,
            multi_ok: false,
            path_slot: slot,
            return_leg: SBFD_LEG_LEGACY,
            src: NodeId::new(src).unwrap(),
            dst: NodeId::new(dst).unwrap(),
            seq,
            tx_mono_raw_ns: tx_ns,
        }
    }

    #[test]
    fn sbfd_roundtrip_and_mac_reject() {
        let key = SbfdKey::from_psk(&[0x42u8; 32]);
        let p = mk_reply(4, 1, 1, 99, 123_456_789);
        let mut wire = encode_sbfd(&p, &key);
        assert_eq!(decode_sbfd(&wire, &key), Some(p));
        wire[15] ^= 0xff;
        assert_eq!(decode_sbfd(&wire, &key), None);
    }

    #[test]
    fn sbfd_rearm_zeroes_state_and_requires_3_replies() {
        let ms = 1_000_000u64;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1080 + seq * 20) * ms
            ));
            assert!(sm.on_reply(
                &mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1080 + seq * 20) * ms
            ));
        }
        sm.on_primary_path_changed(2000 * ms);
        assert!(!sm.should_failover(2200 * ms, 80 * ms, 300 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 1, 2100 * ms as i64), 2200 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 2, 2120 * ms as i64), 2220 * ms));
        assert!(!sm.should_failover(2400 * ms, 80 * ms, 300 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 3, 2300 * ms as i64), 2400 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 1, 4, 2400 * ms as i64), 2490 * ms));
        assert_eq!(sm.next_failover_deadline_ns(60 * ms), Some(2460 * ms + 1));
        assert!(sm.should_failover(2500 * ms, 60 * ms, 300 * ms));
        // Backup at 2490ms is still alive under 300ms timeout at 2700ms!
        assert!(sm.should_failover(2700 * ms, 60 * ms, 300 * ms));
        // Backup at 2490ms is dead under 80ms timeout at 2700ms!
        assert!(!sm.should_failover(2700 * ms, 60 * ms, 80 * ms));
    }

    #[test]
    fn sbfd_rejects_replay_stale_and_wrong_src() {
        let ms = 1_000_000u64;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 1, 1000 * ms as i64), 1080 * ms));
        assert!(sm.on_reply(&mk_reply(4, 1, 0, 10, 2000 * ms as i64), 2080 * ms));
        assert!(!sm.on_reply(&mk_reply(4, 1, 0, 10, 2050 * ms as i64), 2100 * ms));
        assert!(!sm.on_reply(&mk_reply(4, 1, 0, 9, 2050 * ms as i64), 2100 * ms));
        assert_eq!(sm.pri.replay_drops, 2);
        assert!(!sm.on_reply(&mk_reply(4, 1, 0, 11, 500 * ms as i64), 2200 * ms));
        assert_eq!(sm.pri.stale_drops, 1);
    }

    #[test]
    fn sbfd_recovery_requires_uninterrupted_hold() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 0);
        sm.mark_failed_over();
        for seq in 1..=3 {
            sm.on_reply(
                &mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1050 + seq * 20) * ms,
            );
        }
        assert!(!sm.check_recovery(1110 * ms, 80 * ms, 10_000 * ms));
        assert!(!sm.check_recovery(5000 * ms, 80 * ms, 10_000 * ms));
        assert_eq!(sm.pri_healthy_since_ns, None);
        let mut t = 6_000u64;
        let mut seq = 100u64;
        let mut recovered = false;
        while t <= 17_000 {
            sm.on_reply(&mk_reply(4, 1, 0, seq, (t - 20) as i64 * ms as i64), t * ms);
            if sm.check_recovery(t * ms, 80 * ms, 10_000 * ms) {
                recovered = true;
                break;
            }
            t += 20;
            seq += 1;
        }
        assert!(recovered);
        assert!(!sm.primary_failed());
    }

    #[test]
    fn sbfd_double_failure_does_not_trigger_failover() {
        let ms = 1_000_000u64;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            sm.on_reply(
                &mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1050 + seq * 20) * ms,
            );
            sm.on_reply(
                &mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1050 + seq * 20) * ms,
            );
        }
        // Both primary (60ms) and backup (300ms) have expired at 2000ms.
        assert!(!sm.should_failover(2000 * ms, 60 * ms, 300 * ms));
        // Deadline is in the past; next_wake_ns suppresses spinning once pri_dead_since_ns is latched.
        assert_eq!(sm.next_failover_deadline_ns(60 * ms), Some(1170 * ms + 1));
    }

    /// Gate W1 P1-1: after `pri_dead_since_ns` is latched and the bounded late-arm window closes,
    /// `eval_failover_and_latch` latches the expired deadline so `next_eval_wake_ns` returns `None`.
    #[test]
    fn sbfd_wake_does_not_spin_after_late_arm_window_closes() {
        let ms = 1_000_000u64;
        let pri_to = 200 * ms;
        let bk_to = 600 * ms;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(2, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1040 + seq * 20) * ms,
            ));
        }
        let mut last_eval = 0u64;
        assert_eq!(
            sm.eval_failover_and_latch(1320 * ms, pri_to, bk_to, &mut last_eval),
            None
        );
        assert_eq!(
            sm.next_eval_wake_ns(1400 * ms, pri_to, bk_to, last_eval, 0, 0),
            None
        );
        assert_eq!(
            sm.eval_failover_and_latch(2000 * ms, pri_to, bk_to, &mut last_eval),
            None
        );
        assert_eq!(
            sm.next_eval_wake_ns(2000 * ms, pri_to, bk_to, last_eval, 0, 0),
            None
        );
    }

    #[test]
    fn sbfd_both_slots_dead_counter_edge_triggers_without_false_failover() {
        let ms = 1_000_000u64;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1050 + seq * 20) * ms
            ));
            assert!(sm.on_reply(
                &mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1050 + seq * 20) * ms
            ));
        }
        // Dual timeout must not trigger failover and increments counter exactly once.
        assert!(!sm.should_failover(2000 * ms, 60 * ms, 300 * ms));
        assert!(sm.check_both_slots_dead(2000 * ms, 60 * ms, 300 * ms));
        assert_eq!(sm.both_slots_dead_count, 1);
        assert!(!sm.check_both_slots_dead(2100 * ms, 60 * ms, 300 * ms));
        assert_eq!(sm.both_slots_dead_count, 1);

        // Recovery on either slot clears the latched state so a later dual timeout increments again.
        assert!(sm.on_reply(&mk_reply(4, 1, 1, 4, 2200 * ms as i64), 2220 * ms));
        assert!(!sm.check_both_slots_dead(2230 * ms, 60 * ms, 300 * ms));
        assert!(sm.check_both_slots_dead(3000 * ms, 60 * ms, 300 * ms));
        assert_eq!(sm.both_slots_dead_count, 2);
    }

    /// PR 3b R1 KAT: Verbatim `v0.6.0` decoder ignores `SBFD_FLAG_MULTI_OK` (bit 1 of byte 5)
    /// and byte 7 (`return_leg`) while verifying the exact same 16 B MAC over bytes 0..32.
    #[test]
    fn sbfd_v06_decoder_ignores_multi_ok_flag() {
        let key = SbfdKey::from_psk(&[0x77u8; 32]);
        let probe = SbfdPacket {
            is_reply: false,
            multi_ok: true,
            path_slot: 1,
            return_leg: SBFD_LEG_LEGACY,
            src: NodeId::new(1).unwrap(),
            dst: NodeId::new(2).unwrap(),
            seq: 42,
            tx_mono_raw_ns: 9_000_000_000,
        };
        let wire = encode_sbfd(&probe, &key);
        assert_eq!(wire.len(), SBFD_WIRE_LEN);
        assert_eq!(wire[5], SBFD_FLAG_MULTI_OK);
        assert_eq!(wire[7], 0);
        // Simulate verbatim v0.6.0 decoder (checks magic/ver/MAC, reads only bit 0 of byte 5).
        assert_eq!(&wire[0..4], SBFD_MAGIC);
        assert_eq!(wire[4], 1);
        assert_eq!(key.mac(&wire[..32]), &wire[32..48]);
        assert_eq!(wire[5] & SBFD_FLAG_REPLY, 0);
        assert_eq!(wire[6], 1);
        assert_eq!(decode_sbfd(&wire, &key), Some(probe));
    }

    /// PR 3b R1 KAT: Reply without `multi_ok` flag (e.g. to a `v0.6.0` headend) is byte-identical
    /// to `v0.6.0` (`buf[5] == SBFD_FLAG_REPLY`, `buf[7] == 0`).
    #[test]
    fn sbfd_reply_without_flag_byte_identical_to_v06() {
        let key = SbfdKey::from_psk(&[0x55u8; 32]);
        let reply = SbfdPacket {
            is_reply: true,
            multi_ok: false,
            path_slot: 1,
            return_leg: SBFD_LEG_LEGACY,
            src: NodeId::new(2).unwrap(),
            dst: NodeId::new(1).unwrap(),
            seq: 99,
            tx_mono_raw_ns: 12_345_678_900,
        };
        let wire = encode_sbfd(&reply, &key);
        let mut expected = [0u8; SBFD_WIRE_LEN];
        expected[0..4].copy_from_slice(SBFD_MAGIC);
        expected[4] = 1;
        expected[5] = SBFD_FLAG_REPLY;
        expected[6] = 1;
        expected[7] = 0;
        expected[8..10].copy_from_slice(&2u16.to_be_bytes());
        expected[10..12].copy_from_slice(&1u16.to_be_bytes());
        expected[12..20].copy_from_slice(&99u64.to_be_bytes());
        expected[20..28].copy_from_slice(&12_345_678_900i64.to_be_bytes());
        let mac = key.mac(&expected[..32]);
        expected[32..48].copy_from_slice(&mac);
        assert_eq!(wire, expected);
    }

    /// PR 3b R1: Up to 2 duplicate slot-1 reply copies with identical `(seq, tx_mono_raw_ns)` are
    /// ignored without incrementing `replay_drops`; a 4th copy or older seq IS counted.
    #[test]
    fn sbfd_duplicate_copy_not_counted_as_replay() {
        let ms = 1_000_000u64;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 100 * ms);
        let mk_leg = |leg: u8, seq: u64, tx: i64| SbfdPacket {
            is_reply: true,
            multi_ok: false,
            path_slot: 1,
            return_leg: leg,
            src: NodeId::new(2).unwrap(),
            dst: NodeId::new(1).unwrap(),
            seq,
            tx_mono_raw_ns: tx,
        };
        // Establish seq 9 first so replaying seq 9 after seq 10 is a true replay (not first-time reordering).
        assert!(sm.on_reply(&mk_leg(SBFD_LEG_LEGACY, 9, 480 * ms as i64), 520 * ms));
        assert!(sm.on_reply(&mk_leg(SBFD_LEG_BACKUP, 10, 500 * ms as i64), 560 * ms));
        assert_eq!(sm.reply_first_leg_backup, 1);
        assert_eq!(sm.bk.replay_drops, 0);
        assert!(!sm.on_reply(&mk_leg(SBFD_LEG_PRIMARY, 10, 500 * ms as i64), 565 * ms));
        assert!(!sm.on_reply(&mk_leg(SBFD_LEG_LEGACY, 10, 500 * ms as i64), 570 * ms));
        assert_eq!(sm.bk.replay_drops, 0);
        assert!(!sm.on_reply(&mk_leg(SBFD_LEG_LEGACY, 10, 500 * ms as i64), 575 * ms));
        assert_eq!(sm.bk.replay_drops, 1);
        assert!(!sm.on_reply(&mk_leg(SBFD_LEG_LEGACY, 9, 490 * ms as i64), 580 * ms));
        assert_eq!(sm.bk.replay_drops, 2);

        // Out-of-order slower-leg copy for seq 11 arriving AFTER faster-leg seq 12 -> 0 replay_drops!
        assert!(sm.on_reply(&mk_leg(SBFD_LEG_LEGACY, 11, 600 * ms as i64), 630 * ms));
        assert!(sm.on_reply(&mk_leg(SBFD_LEG_LEGACY, 12, 620 * ms as i64), 650 * ms));
        assert!(!sm.on_reply(&mk_leg(SBFD_LEG_BACKUP, 11, 600 * ms as i64), 660 * ms));
        assert_eq!(sm.bk.replay_drops, 2);
    }

    /// PR 3b R2: If backup is still re-arming when primary hits its deadline, late-arm failover
    /// fires as soon as backup receives its 3rd reply inside `[dead_since, dead_since + bk_timeout]`.
    #[test]
    fn sbfd_late_arm_fires_when_backup_arms_after_deadline() {
        let ms = 1_000_000u64;
        let pri_to = 200 * ms;
        let bk_to = 600 * ms;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(2, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1040 + seq * 20) * ms
            ));
        }
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 1, 1060 * ms as i64), 1100 * ms));

        assert_eq!(sm.eval_failover_window(1320 * ms, pri_to, bk_to), None);
        assert!(sm.in_late_arm_window(1320 * ms, bk_to));

        assert!(sm.on_reply(&mk_reply(2, 1, 1, 2, 1300 * ms as i64), 1360 * ms));
        assert_eq!(sm.eval_failover_window(1360 * ms, pri_to, bk_to), None);
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 3, 1320 * ms as i64), 1380 * ms));

        assert_eq!(
            sm.eval_failover_window(1380 * ms, pri_to, bk_to),
            Some(true)
        );
        sm.mark_failed_over_with_late(true);
        assert_eq!(sm.failover_count, 1);
        assert_eq!(sm.late_arm_failover_count, 1);
        assert_eq!(sm.eval_failover_window(1390 * ms, pri_to, bk_to), None);
    }

    /// PR 3b R2: Late-arm window closes after `pri_dead_since_ns + bk_timeout_ns`.
    #[test]
    fn sbfd_late_arm_window_bounded() {
        let ms = 1_000_000u64;
        let pri_to = 200 * ms;
        let bk_to = 600 * ms;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(2, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1040 + seq * 20) * ms
            ));
        }
        assert_eq!(sm.eval_failover_window(1320 * ms, pri_to, bk_to), None);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(2, 1, 1, seq, (1940 + seq * 10) as i64 * ms as i64),
                (1970 + seq * 10) * ms
            ));
        }
        assert!(!sm.in_late_arm_window(2000 * ms, bk_to));
        // The backup arming after the window closed re-opens exactly one more bounded window.
        assert_eq!(
            sm.eval_failover_window(2000 * ms, pri_to, bk_to),
            Some(true)
        );
        assert!(sm.in_late_arm_window(2600 * ms, bk_to));
        assert_eq!(
            sm.eval_failover_window(2600 * ms, pri_to, bk_to),
            Some(true)
        );
        assert!(!sm.in_late_arm_window(2601 * ms, bk_to));
        assert_eq!(sm.eval_failover_window(2601 * ms, pri_to, bk_to), None);
    }

    const MS: u64 = 1_000_000;
    const PRI_TO: u64 = 200 * MS;
    const BK_TO: u64 = 600 * MS;

    /// Feeds one in-order reply per `seq` on `slot`, 10 ms apart, the first received at `rx_ms`.
    fn feed(sm: &mut SbfdSessionState, slot: u8, seqs: std::ops::RangeInclusive<u64>, rx_ms: u64) {
        for (i, seq) in seqs.enumerate() {
            let rx = (rx_ms + i as u64 * 10) * MS;
            assert!(sm.on_reply(&mk_reply(2, 1, slot, seq, (rx - 5 * MS) as i64), rx));
        }
    }

    /// Feeds replies one at a time and evaluates after each, as the worker does after every drain.
    fn feed_eval(
        sm: &mut SbfdSessionState,
        seqs: std::ops::RangeInclusive<u64>,
        rx_ms: u64,
    ) -> Vec<Option<bool>> {
        seqs.enumerate()
            .map(|(i, seq)| {
                let rx = rx_ms + i as u64 * 10;
                feed(sm, 1, seq..=seq, rx);
                sm.eval_failover_window((rx + 1) * MS, PRI_TO, BK_TO)
            })
            .collect()
    }

    /// Backup arms (last reply 1030 ms) and then goes silent; primary dies after 1920 ms. Returns
    /// the session with the first late-arm window (1945..2545 ms) already closed.
    fn closed_window_with_dead_backup() -> SbfdSessionState {
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
        feed(&mut sm, 1, 1..=3, 1010);
        feed(&mut sm, 0, 1..=3, 1700);
        assert_eq!(sm.eval_failover_window(1945 * MS, PRI_TO, BK_TO), None);
        assert_eq!(sm.eval_failover_window(2600 * MS, PRI_TO, BK_TO), None);
        sm
    }

    #[test]
    fn sbfd_late_reopen_after_backup_revives() {
        let mut sm = closed_window_with_dead_backup();
        // A single stray reply already makes a previously armed slot `is_alive`; it must not count.
        assert_eq!(feed_eval(&mut sm, 4..=6, 2700), [None, None, Some(true)]);
        sm.mark_failed_over_with_late(true);
        assert_eq!(sm.late_arm_failover_count, 1);
    }

    #[test]
    fn sbfd_late_reopen_once_per_episode() {
        let mut sm = closed_window_with_dead_backup();
        feed(&mut sm, 1, 4..=6, 2700);
        assert_eq!(
            sm.eval_failover_window(2721 * MS, PRI_TO, BK_TO),
            Some(true)
        );
        // Backup dies and revives again in the same episode: no third window.
        assert_eq!(sm.eval_failover_window(3400 * MS, PRI_TO, BK_TO), None);
        feed(&mut sm, 1, 7..=9, 3500);
        assert_eq!(sm.eval_failover_window(3521 * MS, PRI_TO, BK_TO), None);
        // A primary reply ends the episode, so the next death gets its own re-open.
        feed(&mut sm, 0, 4..=4, 3600);
        assert_eq!(sm.eval_failover_window(3601 * MS, PRI_TO, BK_TO), None);
        assert_eq!(sm.eval_failover_window(4200 * MS, PRI_TO, BK_TO), None);
        assert_eq!(sm.eval_failover_window(4900 * MS, PRI_TO, BK_TO), None);
        feed(&mut sm, 1, 10..=12, 5000);
        assert_eq!(
            sm.eval_failover_window(5021 * MS, PRI_TO, BK_TO),
            Some(true)
        );
    }

    /// The caller keeps receiving `Some` without marking failover (install failure): a backup that
    /// never goes down again must not earn a second window.
    #[test]
    fn sbfd_late_reopen_not_granted_if_backup_never_down() {
        for unarmed_at_death in [false, true] {
            let mut sm =
                SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
            feed(&mut sm, 0, 1..=3, 1060);
            feed(&mut sm, 1, 1..=if unarmed_at_death { 1 } else { 3 }, 1285);
            let first = sm.eval_failover_window(1320 * MS, PRI_TO, BK_TO);
            assert_eq!(first, if unarmed_at_death { None } else { Some(false) });
            feed(&mut sm, 1, 4..=9, 1330);
            assert_eq!(
                sm.eval_failover_window(1400 * MS, PRI_TO, BK_TO),
                Some(unarmed_at_death)
            );
            feed(&mut sm, 1, 10..=12, 1900);
            assert_eq!(
                sm.eval_failover_window(1921 * MS, PRI_TO, BK_TO),
                None,
                "{unarmed_at_death}"
            );
        }
    }

    #[test]
    fn sbfd_late_reopen_survives_backup_path_change() {
        let mut sm = closed_window_with_dead_backup();
        sm.on_backup_path_changed_at(2650 * MS, 3);
        assert_eq!(feed_eval(&mut sm, 4..=6, 2700), [None, None, Some(true)]);
    }

    #[test]
    fn sbfd_late_reopen_never_armed_backup_needs_three_replies() {
        for path_changed in [false, true] {
            let mut sm =
                SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
            feed(&mut sm, 0, 1..=3, 1700);
            assert_eq!(sm.eval_failover_window(1945 * MS, PRI_TO, BK_TO), None);
            assert_eq!(sm.eval_failover_window(2600 * MS, PRI_TO, BK_TO), None);
            if path_changed {
                sm.on_backup_path_changed_at(2650 * MS, 3);
            }
            assert_eq!(
                feed_eval(&mut sm, 4..=6, 2700),
                [None, None, Some(true)],
                "{path_changed}"
            );
        }
    }

    /// A loss gap longer than the backup timeout while arming restarts the count.
    #[test]
    fn sbfd_late_reopen_gap_while_arming_restarts_count() {
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
        feed(&mut sm, 0, 1..=3, 1700);
        assert_eq!(sm.eval_failover_window(1945 * MS, PRI_TO, BK_TO), None);
        assert_eq!(feed_eval(&mut sm, 1..=2, 2700), [None, None]);
        assert_eq!(sm.eval_failover_window(3400 * MS, PRI_TO, BK_TO), None);
        assert_eq!(feed_eval(&mut sm, 3..=5, 3500), [None, None, Some(true)]);
    }

    #[test]
    fn sbfd_worker_does_not_spin_after_reopened_window_closes() {
        let mut sm = closed_window_with_dead_backup();
        feed(&mut sm, 1, 4..=6, 2700);
        let mut last_eval = 0u64;
        assert_eq!(
            sm.eval_failover_and_latch(2721 * MS, PRI_TO, BK_TO, &mut last_eval),
            Some(true)
        );
        let loops = count_worker_wakeups(
            &mut sm,
            &mut last_eval,
            (3400 * MS, 8400 * MS, 20 * MS),
            (PRI_TO, BK_TO),
        );
        assert!(
            loops <= 260,
            "expected about one wake-up per tick, got {loops}"
        );
    }

    fn hops(path: &[u16]) -> Vec<NodeId> {
        path.iter().map(|&n| NodeId::new(n).unwrap()).collect()
    }

    fn session() -> SbfdSessionState {
        SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 0)
    }

    /// Rebinds slot 0 to `path`, as the worker does for a new path generation.
    fn bind_pri(sm: &mut SbfdSessionState, path: &[u16], at_ms: u64, prev_seq: u64) {
        sm.on_primary_path_changed_at(at_ms * MS, prev_seq);
        sm.pri_hops = hops(path);
    }

    /// Answers slot 0 every 20 ms over `[from_ms, to_ms)`, checking recovery after each reply.
    fn answer_pri(sm: &mut SbfdSessionState, seq: &mut u64, from_ms: u64, to_ms: u64) {
        for t in (from_ms..to_ms).step_by(20) {
            *seq += 1;
            feed(sm, 0, *seq..=*seq, t);
            sm.check_recovery(t * MS, PRI_TO, SBFD_RECOVERY_HOLD_NS);
        }
    }

    #[test]
    fn sbfd_only_the_failed_path_healthy_for_the_hold_clears_it() {
        let mut sm = session();
        bind_pri(&mut sm, &[1, 2], 0, 0);
        sm.mark_failed_over();
        let mut seq = 0;
        // Another path answering on slot 0 for 20 s is not recovery.
        bind_pri(&mut sm, &[1, 3, 2], 100, seq);
        answer_pri(&mut sm, &mut seq, 200, 20_200);
        assert_eq!(sm.failed, vec![hops(&[1, 2])]);
        // A second failed path, which the first one's recovery must leave alone.
        bind_pri(&mut sm, &[1, 4, 2], 20_500, seq);
        sm.mark_failed_over();
        // Back on the failed path, a gap restarts the hold.
        bind_pri(&mut sm, &[1, 2], 21_000, seq);
        answer_pri(&mut sm, &mut seq, 21_100, 28_000);
        sm.check_recovery(29_000 * MS, PRI_TO, SBFD_RECOVERY_HOLD_NS);
        answer_pri(&mut sm, &mut seq, 30_000, 39_900);
        assert_eq!(sm.failed, vec![hops(&[1, 2]), hops(&[1, 4, 2])]);
        answer_pri(&mut sm, &mut seq, 39_900, 40_040);
        assert_eq!(sm.failed, vec![hops(&[1, 4, 2])]);
    }

    #[test]
    fn sbfd_is_suspended_only_while_slot0_probes_a_remembered_path() {
        let mut sm = session();
        bind_pri(&mut sm, &[1, 2], 1000, 0);
        feed(&mut sm, 0, 1..=3, 1010);
        feed(&mut sm, 1, 1..=3, 1010);
        feed(&mut sm, 1, 4..=4, 1300);
        assert_eq!(
            sm.eval_failover_window(1400 * MS, PRI_TO, BK_TO),
            Some(false)
        );
        sm.mark_failed_over();
        // Still on that path: dead with a live backup, but no verdict and nothing to wake for.
        feed(&mut sm, 1, 5..=5, 1500);
        assert!(sm.suspended());
        assert!(!sm.should_failover(1600 * MS, PRI_TO, BK_TO));
        assert_eq!(sm.eval_failover_window(1600 * MS, PRI_TO, BK_TO), None);
        assert!(!sm.in_late_arm_window(1600 * MS, BK_TO));
        assert_eq!(sm.next_failover_deadline_ns(PRI_TO), None);
        // On another path S-BFD judges again, and keeps the earlier entry.
        bind_pri(&mut sm, &[1, 4, 2], 2000, 10);
        assert!(!sm.suspended() && sm.primary_failed());
        feed(&mut sm, 0, 11..=13, 2010);
        feed(&mut sm, 1, 11..=13, 2300);
        assert_eq!(
            sm.eval_failover_window(2400 * MS, PRI_TO, BK_TO),
            Some(false)
        );
        sm.mark_failed_over();
        assert_eq!(sm.failed, vec![hops(&[1, 2]), hops(&[1, 4, 2])]);
        assert_eq!(sm.failover_count, 2);
        bind_pri(&mut sm, &[1, 2], 3000, 20);
        assert!(sm.suspended());
    }

    #[test]
    fn sbfd_remembers_four_distinct_paths_newest_last_without_counting() {
        let mut sm = session();
        for p in [&[1, 2][..], &[1, 3, 2], &[1, 4, 2], &[1, 5, 2], &[1, 3, 2]] {
            bind_pri(&mut sm, p, 0, 0);
            sm.remember();
        }
        let want = [&[1, 2][..], &[1, 4, 2], &[1, 5, 2], &[1, 3, 2]];
        assert_eq!(sm.failed, want.map(hops).to_vec());
        bind_pri(&mut sm, &[1, 6, 2], 0, 0);
        sm.remember();
        let want = [&[1, 4, 2][..], &[1, 5, 2], &[1, 3, 2], &[1, 6, 2]];
        assert_eq!(sm.failed, want.map(hops).to_vec());
        assert_eq!(sm.failover_count, 0);
    }

    #[test]
    fn sbfd_rotates_a_silent_remembered_path_after_30_s() {
        let order = |sm: &SbfdSessionState| sm.failed.clone();
        let mut sm = session();
        bind_pri(&mut sm, &[1, 2], 0, 0);
        sm.remember();
        sm.rotate_stale(60_000 * MS);
        assert_eq!(order(&sm), vec![hops(&[1, 2])]);
        bind_pri(&mut sm, &[1, 3, 2], 0, 0);
        sm.remember();
        sm.rotate_stale(29_999 * MS);
        assert_eq!(order(&sm), vec![hops(&[1, 2]), hops(&[1, 3, 2])]);
        sm.rotate_stale(30_000 * MS);
        assert_eq!(order(&sm), vec![hops(&[1, 3, 2]), hops(&[1, 2])]);
        // Until slot 0 is rebound there is nothing more to move.
        sm.rotate_stale(31_000 * MS);
        assert_eq!(order(&sm), vec![hops(&[1, 3, 2]), hops(&[1, 2])]);
        // A path that is answering keeps the slot.
        let mut seq = 0;
        bind_pri(&mut sm, &[1, 2], 40_000, seq);
        answer_pri(&mut sm, &mut seq, 65_000, 70_100);
        sm.rotate_stale(70_100 * MS);
        assert_eq!(order(&sm), vec![hops(&[1, 3, 2]), hops(&[1, 2])]);
        // A newer entry that slot 0 cannot probe (link down) does not stop the rotation.
        bind_pri(&mut sm, &[1, 4, 2], 80_000, seq);
        sm.remember();
        bind_pri(&mut sm, &[1, 2], 80_000, seq);
        sm.rotate_stale(110_000 * MS);
        let want = [&[1, 2][..], &[1, 3, 2], &[1, 4, 2]];
        assert_eq!(order(&sm), want.map(hops).to_vec());
    }

    #[test]
    fn sbfd_path_memory_reports_what_the_slots_probe() {
        let mut sm = session();
        bind_pri(&mut sm, &[1, 2], 1000, 0);
        sm.on_backup_path_changed_at(1000 * MS, 0);
        sm.bk_hops = hops(&[1, 3, 2]);
        assert!(sm.path_memory(5000 * MS, BK_TO).is_none());
        sm.mark_failed_over();
        let m = sm.path_memory(2999 * MS, BK_TO).expect("memory");
        assert_eq!(
            (m.failed, m.probing, m.bk_hops),
            (vec![hops(&[1, 2])], hops(&[1, 2]), hops(&[1, 3, 2]))
        );
        assert!(!m.pri_healthy && !m.bk_alive && !m.bk_silent);
        // Silent only once bound for 2 s, or for the backup timeout if that is longer.
        assert!(sm.path_memory(3000 * MS, BK_TO).unwrap().bk_silent);
        assert!(!sm.path_memory(3000 * MS, 5000 * MS).unwrap().bk_silent);
        feed(&mut sm, 1, 1..=3, 3100);
        let m = sm.path_memory(3130 * MS, BK_TO).unwrap();
        assert!(m.bk_alive && !m.bk_silent);
        // Down at once, but silent only 2 s after the last reply (3120 ms).
        let m = sm.path_memory(3800 * MS, BK_TO).unwrap();
        assert!(!m.bk_alive && !m.bk_silent);
        let m = sm.path_memory(5120 * MS, BK_TO).unwrap();
        assert!(!m.bk_alive && m.bk_silent);
        assert!(m.pri_silent && !m.pri_answering);
        let mut seq = 0;
        answer_pri(&mut sm, &mut seq, 6000, 6100);
        let m = sm.path_memory(6100 * MS, BK_TO).unwrap();
        assert!(m.pri_healthy && m.pri_answering && !m.pri_silent);
        // One gap over the primary timeout ends the health streak, not the answering.
        sm.check_recovery(6500 * MS, PRI_TO, SBFD_RECOVERY_HOLD_NS);
        let m = sm.path_memory(6500 * MS, BK_TO).unwrap();
        assert!(!m.pri_healthy && m.pri_answering && !m.pri_silent);
    }

    #[test]
    fn sbfd_a_silent_slot1_path_is_kept_after_the_rebind_until_it_answers_or_30_s_pass() {
        let mut sm = two_slots();
        sm.mark_failed_over();
        let noted = |sm: &mut SbfdSessionState, t_ms: u64, path: &[u16]| {
            sm.path_memory(t_ms * MS, BK_TO)
                .expect("memory")
                .unanswered
                .contains(&hops(path))
        };
        assert!(!noted(&mut sm, 2999, &[1, 3, 2]));
        assert!(noted(&mut sm, 3000, &[1, 3, 2]));
        bind_bk(&mut sm, &[1, 4, 2], 3100, 0);
        assert!(noted(&mut sm, 3200, &[1, 3, 2]));
        assert!(noted(&mut sm, 32_999, &[1, 3, 2]));
        assert!(!noted(&mut sm, 33_000, &[1, 3, 2]));
        // Forgotten at once when a probe hears it: here slot 1 again.
        bind_bk(&mut sm, &[1, 3, 2], 40_000, 0);
        assert!(noted(&mut sm, 42_000, &[1, 3, 2]));
        bind_bk(&mut sm, &[1, 3, 2], 43_000, 0);
        assert!(noted(&mut sm, 43_100, &[1, 3, 2]));
        for t in [43_200, 43_300, 43_400] {
            assert!(bk_copy(&mut sm, SBFD_LEG_LEGACY, t));
        }
        assert!(!noted(&mut sm, 43_410, &[1, 3, 2]));
        bind_bk(&mut sm, &[1, 4, 2], 43_500, 0);
        assert!(!noted(&mut sm, 43_600, &[1, 3, 2]));
        // Or slot 0, once traffic has moved onto it.
        assert!(noted(&mut sm, 46_000, &[1, 4, 2]));
        bind_bk(&mut sm, &[1, 3, 2], 46_100, 0);
        bind_pri(&mut sm, &[1, 4, 2], 46_100, 0);
        answer_pri(&mut sm, &mut 0, 46_200, 46_300);
        assert!(!noted(&mut sm, 46_310, &[1, 4, 2]));
    }

    /// Rebinds slot 1 to `path`, as the worker does for a new path generation.
    fn bind_bk(sm: &mut SbfdSessionState, path: &[u16], at_ms: u64, prev_seq: u64) {
        sm.on_backup_path_changed_at(at_ms * MS, prev_seq);
        sm.bk_hops = hops(path);
    }

    /// Slot 0 on 1-2 and slot 1 on 1-3-2, both bound at 1000 ms.
    fn two_slots() -> SbfdSessionState {
        let mut sm = session();
        bind_pri(&mut sm, &[1, 2], 1000, 0);
        bind_bk(&mut sm, &[1, 3, 2], 1000, 0);
        sm
    }

    #[test]
    fn sbfd_peer_resumed_log_is_edge_triggered_and_reset_by_rebind() {
        let mut sm = two_slots();
        sm.peer_was_silent = true;
        assert!(bk_copy(&mut sm, SBFD_LEG_LEGACY, 1100));
        assert!(sm.take_peer_resumed_log());
        assert!(!sm.take_peer_resumed_log());
        for t in [1200, 1300, 1400, 1500] {
            assert!(bk_copy(&mut sm, SBFD_LEG_LEGACY, t));
            assert!(!sm.take_peer_resumed_log());
        }
        sm.peer_was_silent = true;
        sm.end_verdicts();
        assert!(!sm.take_peer_resumed_log());
    }

    #[test]
    fn sbfd_evidence_counts_only_accepted_primary_replies_and_keeps_origin() {
        let mut sm = two_slots();
        sm.pending = Some(Pending {
            since_ns: 100 * MS,
            after_seq: 4,
            last_pri_rx_ns: 80 * MS,
            ..Pending::default()
        });
        let accepted = mk_reply(2, 1, 0, 5, (115 * MS) as i64);
        assert!(sm.on_reply(&accepted, 120 * MS));
        assert_eq!(sm.primary_replies_during_evidence_wait(), Some(1));
        assert_eq!(sm.detection_origin_ns(), Some(80 * MS));
        let out_of_order = mk_reply(2, 1, 0, 4, (114 * MS) as i64);
        assert!(!sm.on_reply(&out_of_order, 121 * MS));
        assert_eq!(sm.primary_replies_during_evidence_wait(), Some(1));
    }

    /// The slot-1 reply copy on `leg` to the probe sent 5 ms before `t_ms`.
    fn bk_copy(sm: &mut SbfdSessionState, leg: u8, t_ms: u64) -> bool {
        let mut pkt = mk_reply(2, 1, 1, t_ms / 20, ((t_ms - 5) * MS) as i64);
        pkt.return_leg = leg;
        sm.on_reply(&pkt, t_ms * MS)
    }

    /// The worker's view of a session over `[from_ms, to_ms)`: a slot-0 probe sent every 20 ms and,
    /// every 100 ms, slot-1 copies on `legs`. Returns when the never-armed verdict first comes due.
    fn run_na(sm: &mut SbfdSessionState, from_ms: u64, to_ms: u64, legs: &[u8]) -> Option<u64> {
        (from_ms..to_ms).step_by(20).find(|&t| {
            if t.is_multiple_of(100) {
                for &leg in legs {
                    bk_copy(sm, leg, t);
                }
            }
            sm.note_probe_sent(&Ok(()));
            sm.never_armed_due(t * MS, PRI_TO, BK_TO, true)
        })
    }

    const LEGACY: &[u8] = &[SBFD_LEG_LEGACY];

    #[test]
    fn sbfd_never_armed_is_due_after_a_silent_window_that_then_holds_for_a_window() {
        // Bound at 1000: slot 0 has been silent for a window at 3000, and all of it must then hold.
        assert_eq!(run_na(&mut two_slots(), 1000, 20_000, LEGACY), Some(5000));
        // Ten primary timeouts when that is longer than 2 s.
        let mut sm = two_slots();
        let due = (1000..20_000u64).step_by(20).find(|&t| {
            if t.is_multiple_of(100) {
                bk_copy(&mut sm, SBFD_LEG_LEGACY, t);
            }
            sm.note_probe_sent(&Ok(()));
            sm.never_armed_due(t * MS, 400 * MS, BK_TO, true)
        });
        assert_eq!(due, Some(9000));
    }

    #[test]
    fn sbfd_never_armed_needs_a_recent_reply_on_the_legacy_leg() {
        // Marked copies return by the peer's probe tables: they say nothing about slot 0's leg.
        let marked: &[u8] = &[SBFD_LEG_PRIMARY, SBFD_LEG_BACKUP];
        let mut sm = two_slots();
        assert_eq!(run_na(&mut sm, 1000, 20_000, marked), None);
        assert_eq!(run_na(&mut sm, 20_000, 30_000, LEGACY), Some(22_000));
        // Legacy copies that stop before the verdict end the window.
        let mut sm = two_slots();
        assert_eq!(
            run_na(&mut sm, 1000, 4000, &[SBFD_LEG_PRIMARY, SBFD_LEG_LEGACY]),
            None
        );
        assert_eq!(run_na(&mut sm, 4000, 20_000, marked), None);
        // A gap in the proof after the window opened at 3000 starts it over.
        let mut sm = two_slots();
        assert_eq!(run_na(&mut sm, 1000, 4000, LEGACY), None);
        assert_eq!(run_na(&mut sm, 4000, 5000, marked), None);
        assert_eq!(run_na(&mut sm, 5000, 20_000, LEGACY), Some(7000));
        // A stale legacy copy is no proof.
        let mut sm = two_slots();
        let due = (2000..20_000u64).step_by(100).find(|&t| {
            bk_copy(&mut sm, SBFD_LEG_PRIMARY, t);
            let stale = mk_reply(2, 1, 1, t / 20, ((t - 1100) * MS) as i64);
            sm.on_reply(&stale, t * MS);
            (0..5).for_each(|_| sm.note_probe_sent(&Ok(())));
            sm.never_armed_due(t * MS, PRI_TO, BK_TO, true)
        });
        assert_eq!(due, None);
        // Without the proof term (the red control of netns case N1) marked copies would do.
        let mut sm = two_slots();
        let due = (1000..20_000u64).step_by(20).find(|&t| {
            if t.is_multiple_of(100) {
                bk_copy(&mut sm, SBFD_LEG_PRIMARY, t);
            }
            sm.note_probe_sent(&Ok(()));
            sm.never_armed_due(t * MS, PRI_TO, BK_TO, false)
        });
        assert!(due.is_some());
    }

    /// The legacy copy often loses the race on slot 1 and is dropped as a duplicate.
    #[test]
    fn sbfd_never_armed_takes_a_duplicate_legacy_copy_as_proof() {
        let mut sm = two_slots();
        assert!(bk_copy(&mut sm, SBFD_LEG_PRIMARY, 1100));
        assert!(!bk_copy(&mut sm, SBFD_LEG_LEGACY, 1100));
        let due = run_na(
            &mut sm,
            1200,
            20_000,
            &[SBFD_LEG_PRIMARY, SBFD_LEG_BACKUP, SBFD_LEG_LEGACY],
        );
        assert_eq!(due, Some(5000));
        assert_eq!(sm.bk.replay_drops, 0);
    }

    #[test]
    fn sbfd_never_armed_needs_a_target_proven_alive() {
        // Both slots silent: a broken return looks like this.
        assert_eq!(run_na(&mut two_slots(), 1000, 20_000, &[]), None);
        // Two replies, then only repeats of the second: the leg is proven, slot 1 never armed.
        let mut sm = two_slots();
        assert!(bk_copy(&mut sm, SBFD_LEG_LEGACY, 1100) && bk_copy(&mut sm, SBFD_LEG_LEGACY, 1200));
        let due = (1220..20_000u64).step_by(20).find(|&t| {
            let repeat = mk_reply(2, 1, 1, 60, ((t - 5) * MS) as i64);
            sm.on_reply(&repeat, t * MS);
            sm.note_probe_sent(&Ok(()));
            sm.never_armed_due(t * MS, PRI_TO, BK_TO, true)
        });
        assert_eq!(due, None);
    }

    #[test]
    fn sbfd_never_armed_leaves_a_remembered_unbound_only_or_armed_path_alone() {
        // A remembered path: slot 0 only watches it for recovery, so a verdict cannot repeat.
        let mut sm = two_slots();
        sm.remember();
        assert_eq!(run_na(&mut sm, 1000, 20_000, LEGACY), None);
        // No hop list published for slot 0.
        let mut sm = two_slots();
        sm.pri_hops.clear();
        assert_eq!(run_na(&mut sm, 1000, 20_000, LEGACY), None);
        // The only path: both slots probe it and there is nothing to move to.
        let mut sm = two_slots();
        bind_bk(&mut sm, &[1, 2], 1000, 0);
        assert_eq!(run_na(&mut sm, 1000, 20_000, LEGACY), None);
        // Armed and then silent is the ordinary verdict's business.
        let mut sm = two_slots();
        feed(&mut sm, 0, 1..=3, 1010);
        assert_eq!(run_na(&mut sm, 1100, 20_000, LEGACY), None);
    }

    #[test]
    fn sbfd_never_armed_judges_a_slot0_that_stops_after_a_stray_reply() {
        // Two replies do not arm it: due once a whole window has passed without another.
        let mut sm = two_slots();
        feed(&mut sm, 0, 1..=2, 1010);
        assert_eq!(run_na(&mut sm, 1100, 20_000, LEGACY), Some(5040));
        // A reply inside every window: never.
        let mut sm = two_slots();
        for (i, from) in (1100..20_000).step_by(1500).enumerate() {
            let seq = i as u64 + 1;
            sm.on_reply(&mk_reply(2, 1, 0, seq, ((from - 5) * MS) as i64), from * MS);
            sm.pri.rx_count = 0;
            assert_eq!(
                run_na(&mut sm, from, from + 1500, LEGACY),
                None,
                "at {from}"
            );
        }
    }

    #[test]
    fn sbfd_never_armed_window_restarts_on_a_rejected_slot0_reply() {
        // Answers past the freshness limit are dropped, yet the path carried the probe.
        let mut sm = two_slots();
        for (i, from) in (2000..20_000).step_by(1500).enumerate() {
            let late = mk_reply(2, 1, 0, i as u64 + 1, ((from - 1100) * MS) as i64);
            assert!(!sm.on_reply(&late, from * MS));
            assert_eq!(
                run_na(&mut sm, from, from + 1500, LEGACY),
                None,
                "at {from}"
            );
        }
        assert_eq!(sm.pri.rx_count, 0);
        // A reply to a probe sent before the slot was bound belongs to the previous path.
        let mut sm = two_slots();
        bind_pri(&mut sm, &[1, 2], 1000, 100);
        assert_eq!(run_na(&mut sm, 1000, 4000, LEGACY), None);
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 99, 995 * MS as i64), 4000 * MS));
        assert_eq!(run_na(&mut sm, 4000, 20_000, LEGACY), Some(5000));
    }

    #[test]
    fn sbfd_never_armed_needs_twenty_sends_inside_the_window() {
        let mut sm = two_slots();
        let tick = |sm: &mut SbfdSessionState, t: u64| {
            if t.is_multiple_of(100) {
                bk_copy(sm, SBFD_LEG_LEGACY, t);
            }
            sm.never_armed_due(t * MS, PRI_TO, BK_TO, true)
        };
        // Probes sent before the window opens at 3000 do not count.
        for t in (1000..=3000).step_by(20) {
            sm.note_probe_sent(&Ok(()));
            assert!(!tick(&mut sm, t));
        }
        (0..19).for_each(|_| sm.note_probe_sent(&Ok(())));
        assert!((3020..8000).step_by(20).all(|t| !tick(&mut sm, t)));
        sm.note_probe_sent(&Ok(()));
        assert!(tick(&mut sm, 8000));
    }

    #[test]
    fn sbfd_never_armed_window_restarts_on_a_stall_and_on_either_path_change() {
        let mut sm = two_slots();
        assert_eq!(run_na(&mut sm, 1000, 4000, LEGACY), None);
        sm.reset_never_armed();
        assert_eq!(run_na(&mut sm, 4000, 20_000, LEGACY), Some(6000));
        // Slot 0 rebound: bound and silent for a window again, and then held for one.
        let mut sm = two_slots();
        assert_eq!(run_na(&mut sm, 1000, 4000, LEGACY), None);
        bind_pri(&mut sm, &[1, 4, 2], 4000, 0);
        assert_eq!(run_na(&mut sm, 4000, 20_000, LEGACY), Some(8000));
        // Slot 1 rebound: the proof and the live target belonged to its old path.
        let mut sm = two_slots();
        assert_eq!(run_na(&mut sm, 1000, 4000, LEGACY), None);
        bind_bk(&mut sm, &[1, 4, 2], 4000, 200);
        assert_eq!(sm.bk_legacy_rx_ns, 0);
        assert_eq!(run_na(&mut sm, 4000, 20_000, LEGACY), Some(6300));
        // A rebind ends the window even if nothing is evaluated until the slot has been bound long
        // enough (the worker skips a session while it backs off).
        let mut sm = two_slots();
        assert_eq!(run_na(&mut sm, 1000, 4000, LEGACY), None);
        bind_pri(&mut sm, &[1, 4, 2], 4000, 0);
        for t in (4100..=6100).step_by(100) {
            bk_copy(&mut sm, SBFD_LEG_LEGACY, t);
            sm.note_probe_sent(&Ok(()));
        }
        assert!(!sm.never_armed_due(6100 * MS, PRI_TO, BK_TO, true));
    }

    #[test]
    fn sbfd_a_probe_its_route_refuses_still_counts_as_sent() {
        assert!(sbfd_probe_offered(&Ok(SBFD_WIRE_LEN)));
        #[cfg(unix)]
        {
            let os = |code| Err::<usize, _>(std::io::Error::from_raw_os_error(code));
            // No route, unreachable, blackhole, prohibit: the path refuses data the same way.
            for code in [
                libc::ENETUNREACH,
                libc::EHOSTUNREACH,
                libc::EINVAL,
                libc::EACCES,
            ] {
                assert!(sbfd_probe_offered(&os(code)), "errno {code}");
            }
            // A local filter or a full queue says nothing about the path.
            for code in [libc::EPERM, libc::EAGAIN, libc::ENOBUFS] {
                assert!(!sbfd_probe_offered(&os(code)), "errno {code}");
            }
        }
    }

    /// PR 3b R1: `match_refl_return` selects the longest-prefix match for `(peer, src_ip)`.
    #[test]
    fn refl_return_longest_prefix_match() {
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let table = vec![
            ReflReturn::from_cidr(n1, Ipv4Addr::new(10, 97, 0, 0), 16, 1031, 1032),
            ReflReturn::from_cidr(n1, Ipv4Addr::new(10, 97, 1, 0), 24, 1041, 1042),
            ReflReturn::from_cidr(n1, Ipv4Addr::new(10, 97, 1, 2), 32, 1051, 1052),
            ReflReturn::from_cidr(n2, Ipv4Addr::new(10, 97, 1, 2), 32, 1061, 1062),
        ];
        assert_eq!(
            match_refl_return(&table, n1, Ipv4Addr::new(10, 97, 1, 2))
                .map(|(_, r)| (r.pri_mark, r.bk_mark)),
            Some((1051, 1052))
        );
        assert_eq!(
            match_refl_return(&table, n1, Ipv4Addr::new(10, 97, 1, 9))
                .map(|(_, r)| (r.pri_mark, r.bk_mark)),
            Some((1041, 1042))
        );
        assert_eq!(
            match_refl_return(&table, n1, Ipv4Addr::new(10, 97, 9, 9))
                .map(|(_, r)| (r.pri_mark, r.bk_mark)),
            Some((1031, 1032))
        );
        assert_eq!(
            match_refl_return(&table, n1, Ipv4Addr::new(10, 98, 1, 2)),
            None
        );
        assert_eq!(
            match_refl_return(&table, n2, Ipv4Addr::new(10, 97, 1, 2))
                .map(|(_, r)| (r.pri_mark, r.bk_mark)),
            Some((1061, 1062))
        );
    }

    /// Monotonic seq floor on path change drains slower old-path in-flight replies without
    /// falsely arming the new path or counting false `replay_drops`, while still rejecting
    /// excess replays of pre-reset packets.
    #[test]
    fn sbfd_path_change_drains_inflight_without_false_arm_or_replay() {
        let ms = 1_000_000u64;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        // Old slow primary path sent seq 1..=5 up to t=1100ms, then switched to a faster path at t=1110ms.
        sm.on_primary_path_changed_at(1110 * ms, 5);
        // Pre-reset seq 4 arriving before seq 6 must NOT arm the new path and must NOT count as replay.
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 4, 1080 * ms as i64), 1150 * ms));
        assert_eq!(sm.pri.rx_count, 0);
        assert_eq!(sm.pri.replay_drops, 0);
        // New faster path seq 6 arrives first.
        assert!(sm.on_reply(&mk_reply(2, 1, 0, 6, 1120 * ms as i64), 1160 * ms));
        assert_eq!(sm.pri.rx_count, 1);
        // Old slow path seq 5 arrives after seq 6 -> drained cleanly with 0 replay_drops.
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 5, 1100 * ms as i64), 1170 * ms));
        assert_eq!(sm.pri.replay_drops, 0);
        // Replaying old seq 5 a second time on slot 0 MUST count as a replay drop.
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 5, 1100 * ms as i64), 1175 * ms));
        assert_eq!(sm.pri.replay_drops, 1);
    }

    /// Drives the worker's own wake/evaluate pair on a virtual clock and returns how many times the
    /// loop runs in `[from_ns, to_ns)` with a `tick_ns` probe interval.
    fn count_worker_wakeups(
        sm: &mut SbfdSessionState,
        last_eval: &mut u64,
        (from_ns, to_ns, tick_ns): (u64, u64, u64),
        (pri_to, bk_to): (u64, u64),
    ) -> u64 {
        let (mut now, mut next_tx, mut loops) = (from_ns, from_ns + tick_ns, 0u64);
        while now < to_ns {
            loops += 1;
            assert!(loops < 100_000, "worker spins: {loops} wake-ups by t={now}");
            let wake = sm
                .next_eval_wake_ns(now, pri_to, bk_to, *last_eval, 0, 0)
                .map_or(next_tx, |w| w.min(next_tx));
            // Same millisecond rounding as the worker's poll() timeout; a 0 ms wait costs 1 us here.
            now += (wake.saturating_sub(now).div_ceil(1_000_000) * 1_000_000).max(1_000);
            if now >= next_tx {
                next_tx = now + tick_ns;
            }
            assert_eq!(
                sm.eval_failover_and_latch(now, pri_to, bk_to, last_eval),
                None
            );
        }
        loops
    }

    /// Audit regression: when the primary dies while the backup is already dead, so that no failover
    /// is possible, the worker must fall back to its probe tick once the late-arm window closes instead of polling with a 0 ms timeout.
    #[test]
    fn sbfd_worker_does_not_spin_after_both_paths_die() {
        let ms = 1_000_000u64;
        let (pri_to, bk_to, tick) = (60 * ms, 300 * ms, 20 * ms);
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1010 + seq * 20) * ms
            ));
            assert!(sm.on_reply(
                &mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1010 + seq * 20) * ms
            ));
        }
        // Backup expires first so the primary deadline is reached with no usable backup.
        sm.bk.last_rx_ns = 1;
        let mut last_eval = 0u64;
        let loops = count_worker_wakeups(
            &mut sm,
            &mut last_eval,
            (1070 * ms, 6070 * ms, tick),
            (pri_to, bk_to),
        );
        // 5 s at 20 ms = 250 ticks, and no timer of the window's own.
        assert!(
            loops <= 270,
            "expected about one wake-up per tick, got {loops}"
        );

        // Latching must not disarm detection: a revived pair that dies again still fails over.
        for seq in 10..=12 {
            assert!(sm.on_reply(
                &mk_reply(4, 1, 0, seq, (6900 + seq * 20) as i64 * ms as i64),
                (6910 + seq * 20) * ms
            ));
            assert!(sm.on_reply(
                &mk_reply(4, 1, 1, seq, (6900 + seq * 20) as i64 * ms as i64),
                (6910 + seq * 20) * ms
            ));
        }
        let t = 7150 * ms;
        assert_eq!(
            sm.eval_failover_and_latch(t, pri_to, bk_to, &mut last_eval),
            None
        );
        let wake = sm
            .next_eval_wake_ns(t, pri_to, bk_to, last_eval, 0, 0)
            .expect("deadline re-armed");
        assert_eq!(wake, 7210 * ms + 1);
        assert!(sm.on_reply(&mk_reply(4, 1, 1, 13, 7205 * ms as i64), 7210 * ms));
        assert_eq!(
            sm.eval_failover_and_latch(wake, pri_to, bk_to, &mut last_eval),
            Some(false)
        );
    }

    /// Remote return-path speedup can cause earlier-sent probes to arrive 1-2 packets after a
    /// newer probe without any local path_gen change; 64-bit sliding bitmap + `tx < last_tx_ns`
    /// accepts first-time late arrival with 0 `replay_drops` while rejecting any replay of it.
    #[test]
    fn sbfd_remote_return_speedup_reordering_not_counted_as_replay() {
        let ms = 1_000_000u64;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        assert!(sm.on_reply(&mk_reply(2, 1, 0, 12, 1240 * ms as i64), 1280 * ms));
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 10, 1200 * ms as i64), 1285 * ms));
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 11, 1220 * ms as i64), 1290 * ms));
        assert_eq!(sm.pri.replay_drops, 0);
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 10, 1200 * ms as i64), 1295 * ms));
        assert_eq!(sm.pri.replay_drops, 1);

        // Wide WAN RTT spread during R3 fast re-arm: 12 slot-1 fast-leg replies arrive before
        // slow-leg copy 2 of the first seq returns -> 64-slot recent_copies dedupes with 0 replays!
        let mut sm2 =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        for seq in 196..=207u64 {
            let tx = (2000 + (seq - 196) * 20) as i64 * ms as i64;
            let rx = (2120 + (seq - 196) * 20) * ms;
            assert!(sm2.on_reply(&mk_reply(2, 1, 1, seq, tx), rx));
        }
        let mut slow196 = mk_reply(2, 1, 1, 196, 2000 * ms as i64);
        slow196.return_leg = SBFD_LEG_BACKUP;
        let mut slow197 = mk_reply(2, 1, 1, 197, 2020 * ms as i64);
        slow197.return_leg = SBFD_LEG_BACKUP;
        assert!(!sm2.on_reply(&slow196, 2360 * ms));
        assert!(!sm2.on_reply(&slow197, 2380 * ms));
        assert_eq!(sm2.bk.replay_drops, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reflector_mmsg_replies_full_batch() {
        use std::os::unix::io::AsRawFd;
        use std::time::Duration;

        let refl = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind reflector");
        let refl_addr = refl.local_addr().unwrap();
        let one: libc::c_int = 1;
        unsafe {
            assert_eq!(
                libc::setsockopt(
                    refl.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    &one as *const _ as *const _,
                    std::mem::size_of::<libc::c_int>() as _,
                ),
                0
            );
        }
        refl.set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();

        let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let key = SbfdKey([0x5au8; 32]);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();

        // Send a full batch of 32 probes in a burst before reflector drains.
        for seq in 1..=(SBFD_REFL_BATCH as u64) {
            let wire = encode_sbfd(
                &SbfdPacket {
                    is_reply: false,
                    multi_ok: false,
                    path_slot: 0,
                    return_leg: SBFD_LEG_LEGACY,
                    src: n1,
                    dst: n2,
                    seq,
                    tx_mono_raw_ns: (seq as i64) * 1_000_000,
                },
                &key,
            );
            client.send_to(&wire, refl_addr).unwrap();
        }

        let mut batcher = SbfdReflectorBatcher::new();
        let mut received = 0usize;
        let mut batches = 0usize;
        while received < SBFD_REFL_BATCH && batches < 4 {
            let n = batcher.recv_batch(&refl).expect("recv_batch");
            assert!(n > 0);
            batches += 1;
            batcher.clear_tx();
            for i in 0..n {
                let (bytes, src, local_ip) = batcher.rx_item(i);
                assert_eq!(local_ip, Some(Ipv4Addr::LOCALHOST));
                let pkt = decode_sbfd(bytes, &key).expect("decode probe");
                assert!(!pkt.is_reply && pkt.dst == n2);
                let reply = encode_sbfd(
                    &SbfdPacket {
                        is_reply: true,
                        multi_ok: false,
                        path_slot: pkt.path_slot,
                        return_leg: SBFD_LEG_LEGACY,
                        src: n2,
                        dst: pkt.src,
                        seq: pkt.seq,
                        tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                    },
                    &key,
                );
                batcher.push_tx_replies(i as u16, src, local_ip, &[(reply, None)]);
            }
            let (sent, multi_sent, saw_eperm) = batcher.flush_tx(&refl);
            assert_eq!(sent, n);
            assert_eq!(multi_sent, 0);
            assert!(!saw_eperm);
            received += n;
        }
        assert_eq!(received, SBFD_REFL_BATCH);
        assert!(
            batches <= 2,
            "expected full 32-probe batch in <= 2 recvmmsg calls, got {batches}"
        );

        let mut seen = std::collections::BTreeSet::new();
        let mut rbuf = [0u8; 128];
        for _ in 0..SBFD_REFL_BATCH {
            let (rn, _) = client.recv_from(&mut rbuf).expect("recv reply");
            let rp = decode_sbfd(&rbuf[..rn], &key).expect("decode reply");
            assert!(rp.is_reply && rp.src == n2 && rp.dst == n1);
            seen.insert(rp.seq);
        }
        assert_eq!(seen.len(), SBFD_REFL_BATCH);

        // Gate W3 P2-16: Exercise 3-copy slot-1 replies (unmarked legacy copy 0 + 2 SO_MARK copies)
        // inside `SbfdReflectorBatcher`:
        // - Under CAP_NET_ADMIN / root: all 3 copies succeed (`sent == 3`, `multi_sent == 1`, `!saw_eperm`).
        // - Without CAP_NET_ADMIN: unmarked copy 0 STILL succeeds (`sent == 1`, Invariant SB1) and
        //   marked copies set `saw_eperm == true` (Gate W1 P2-1).
        let slot1_probe = encode_sbfd(
            &SbfdPacket {
                is_reply: false,
                multi_ok: true,
                path_slot: 1,
                return_leg: SBFD_LEG_LEGACY,
                src: n1,
                dst: n2,
                seq: 1001,
                tx_mono_raw_ns: 99_000_000,
            },
            &key,
        );
        client.send_to(&slot1_probe, refl_addr).unwrap();
        let n1_rx = batcher.recv_batch(&refl).expect("recv slot-1 probe");
        assert_eq!(n1_rx, 1);
        batcher.clear_tx();
        let (bytes, src, local_ip) = batcher.rx_item(0);
        let pkt = decode_sbfd(bytes, &key).expect("decode slot-1 probe");
        assert!(pkt.multi_ok && pkt.path_slot == 1);
        let mk_r = |leg: u8| {
            encode_sbfd(
                &SbfdPacket {
                    is_reply: true,
                    multi_ok: false,
                    path_slot: 1,
                    return_leg: leg,
                    src: n2,
                    dst: pkt.src,
                    seq: pkt.seq,
                    tx_mono_raw_ns: pkt.tx_mono_raw_ns,
                },
                &key,
            )
        };
        batcher.push_tx_replies(
            0,
            src,
            local_ip,
            &[
                (mk_r(SBFD_LEG_LEGACY), None),
                (mk_r(SBFD_LEG_PRIMARY), Some(101)),
                (mk_r(SBFD_LEG_BACKUP), Some(102)),
            ],
        );
        let (sent_m, multi_m, saw_eperm) = batcher.flush_tx(&refl);
        assert!(
            sent_m >= 1,
            "Invariant SB1: unmarked legacy copy 0 must always transmit"
        );
        if saw_eperm {
            assert_eq!(sent_m, 1);
            assert_eq!(multi_m, 0);
        } else {
            assert_eq!(sent_m, 3);
            assert_eq!(multi_m, 1);
        }
        let mut got_legs = Vec::new();
        for _ in 0..sent_m {
            let (rn, _) = client.recv_from(&mut rbuf).expect("recv slot-1 reply");
            let rp = decode_sbfd(&rbuf[..rn], &key).expect("decode slot-1 reply");
            assert!(rp.is_reply && rp.seq == 1001);
            got_legs.push(rp.return_leg);
        }
        assert!(got_legs.contains(&SBFD_LEG_LEGACY));
    }

    #[test]
    fn sbfd_slot1_is_silent_only_after_the_whole_silence_bound_without_a_reply() {
        let mut sm = two_slots();
        sm.mark_failed_over();
        feed(&mut sm, 1, 1..=3, 4980);
        // Longer than the backup timeout, far short of 2 s: not evidence about the path.
        let m = sm.path_memory(5700 * MS, BK_TO).unwrap();
        assert!(!m.bk_alive && !m.bk_silent);
        assert!(!sm.path_memory(6999 * MS, BK_TO).unwrap().bk_silent);
        assert!(sm.path_memory(7000 * MS, BK_TO).unwrap().bk_silent);
    }

    /// The peer's veerd stops: both slots go unanswered at the same instant and nothing is wrong
    /// with the forward path.
    #[test]
    fn sbfd_no_verdict_when_both_slots_stop_together() {
        let mut sm = two_slots();
        let mut seq = 0;
        answer_pri(&mut sm, &mut seq, 1000, 3000);
        // Slot 1's last reply is older than slot 0's by less than one of its probe intervals.
        for (i, t) in (1005..3000).step_by(100).enumerate() {
            sm.on_reply(
                &mk_reply(2, 1, 1, i as u64 + 1, ((t - 5) * MS) as i64),
                t * MS,
            );
        }
        for t in (3000..10_000).step_by(5) {
            assert_eq!(
                sm.eval_failover_window(t * MS, PRI_TO, BK_TO),
                None,
                "at {t} ms"
            );
        }
        // Slot 1 answering once the primary timeout has run out is the proof of a dead primary.
        let mut sm = two_slots();
        answer_pri(&mut sm, &mut seq, 1000, 3000);
        feed(&mut sm, 1, 1..=3, 2900);
        assert_eq!(sm.eval_failover_window(3200 * MS, PRI_TO, BK_TO), None);
        feed(&mut sm, 1, 4..=4, 3200);
        assert_eq!(
            sm.eval_failover_window(3201 * MS, PRI_TO, BK_TO),
            Some(false)
        );
    }

    #[test]
    fn sbfd_rotation_is_timed_from_the_last_reply_not_from_the_binding() {
        let mut sm = session();
        bind_pri(&mut sm, &[1, 3, 2], 0, 0);
        sm.remember();
        bind_pri(&mut sm, &[1, 2], 0, 0);
        sm.remember();
        let order = vec![hops(&[1, 3, 2]), hops(&[1, 2])];
        let mut seq = 0;
        // Healed after 25 s; one gap over the primary timeout in the middle of the recovery hold.
        answer_pri(&mut sm, &mut seq, 25_000, 34_900);
        sm.check_recovery(35_200 * MS, PRI_TO, SBFD_RECOVERY_HOLD_NS);
        sm.rotate_stale(35_200 * MS);
        assert_eq!(sm.failed, order);
        // 30 s without a reply and the other path gets the slot.
        sm.rotate_stale(64_000 * MS);
        assert_eq!(sm.failed, order);
        sm.rotate_stale(65_000 * MS);
        assert_eq!(sm.failed, vec![hops(&[1, 2]), hops(&[1, 3, 2])]);
    }

    #[test]
    fn sbfd_slot_silence_skips_a_stall_and_an_unprobed_session() {
        let mut sm = two_slots();
        sm.mark_failed_over();
        assert!(sm.path_memory(3000 * MS, BK_TO).unwrap().bk_silent);
        // The worker last drained its sockets at 2999 ms: nothing is known after that.
        sm.observe(2999 * MS);
        assert!(!sm.path_memory(9000 * MS, BK_TO).unwrap().bk_silent);
        // A stall restarts the count.
        sm.on_stall(2500 * MS);
        sm.observe(4499 * MS);
        assert!(!sm.path_memory(4499 * MS, BK_TO).unwrap().bk_silent);
        sm.observe(4500 * MS);
        let m = sm.path_memory(4500 * MS, BK_TO).unwrap();
        assert!(m.bk_silent && m.pri_silent);
        // A session that is not probed has no evidence.
        sm.observe(0);
        let m = sm.path_memory(9000 * MS, BK_TO).unwrap();
        assert!(!m.bk_silent && !m.pri_silent);
    }

    #[test]
    fn sbfd_slot1_is_probed_every_tick_while_slot0_is_overdue() {
        let iv = 20 * MS;
        let mut sm = two_slots();
        feed(&mut sm, 0, 1..=3, 1010);
        feed(&mut sm, 1, 1..=3, 1010);
        let due = |sm: &SbfdSessionState, t: u64, legacy| {
            sm.backup_due(false, t * MS, iv, PRI_TO, BK_TO, legacy)
        };
        // Slot 0's last reply is at 1030 ms; overdue past max(2 intervals, a quarter of the timeout).
        assert!(!due(&sm, 1080, false));
        assert!(due(&sm, 1081, false));
        assert!(due(&sm, 1030 + 800, false));
        assert!(
            !due(&sm, 1031 + 800, false),
            "bounded to the late-arm window"
        );
        assert!(!due(&sm, 1081, true));
        sm.remember();
        assert!(
            !due(&sm, 1081, false),
            "no verdict is near on a remembered path"
        );
        assert!(sm.backup_due(true, 1081 * MS, iv, PRI_TO, BK_TO, false));
    }

    /// Probes each slot is due over `[from_ms, to_ms)` at a 20 ms tick, every fifth one periodic.
    fn due_counts(sm: &SbfdSessionState, from_ms: u64, to_ms: u64, legacy: bool) -> (usize, usize) {
        (from_ms..to_ms).step_by(20).fold((0, 0), |(pri, bk), t| {
            let periodic = t.is_multiple_of(100);
            (
                pri + usize::from(sm.primary_due(periodic, t * MS, legacy)),
                bk + usize::from(sm.backup_due(periodic, t * MS, 20 * MS, PRI_TO, BK_TO, legacy)),
            )
        })
    }

    #[test]
    fn sbfd_a_path_that_never_answers_is_probed_densely_for_2_s_only() {
        // Bound at 1000 ms: 100 ticks of the silence bound, then 80 periodic ones.
        let mut sm = two_slots();
        assert_eq!(due_counts(&sm, 1000, 11_000, false), (500, 180));
        // A remembered path on slot 0 backs off the same way.
        sm.remember();
        assert_eq!(due_counts(&sm, 1000, 11_000, false), (180, 180));
        assert_eq!(due_counts(&sm, 1000, 11_000, true), (500, 100));
        // A stall of the worker counts the silence anew.
        sm.on_stall(20_000 * MS);
        assert_eq!(due_counts(&sm, 20_000, 22_000, false), (100, 100));
        assert_eq!(due_counts(&sm, 22_000, 23_000, false), (10, 10));
    }

    #[test]
    fn sbfd_any_reply_restores_dense_probing() {
        let mut sm = two_slots();
        sm.remember();
        for slot in [0, 1] {
            assert!(sm.on_reply(&mk_reply(2, 1, slot, 1, (8_995 * MS) as i64), 9_000 * MS));
        }
        assert_eq!(due_counts(&sm, 9_000, 11_000, false), (100, 100));
        assert_eq!(due_counts(&sm, 11_000, 12_000, false), (10, 10));
        // A reply too old to be accepted shows the path delivers all the same.
        for slot in [0, 1] {
            assert!(!sm.on_reply(&mk_reply(2, 1, slot, 2, (12_000 * MS) as i64), 14_000 * MS));
        }
        assert_eq!(due_counts(&sm, 14_000, 16_000, false), (100, 100));
    }

    #[test]
    fn sbfd_a_remembered_path_that_heals_still_recovers() {
        let mut sm = two_slots();
        sm.remember();
        let healed = 60_000u64;
        let mut seq = 0;
        let recovered = (1000..90_000u64).step_by(20).find(|&t| {
            seq += 1;
            if sm.primary_due(t.is_multiple_of(100), t * MS, false) && t >= healed {
                let rx = (t + 10) * MS;
                assert!(sm.on_reply(&mk_reply(2, 1, 0, seq, (t * MS) as i64), rx));
            }
            sm.check_recovery((t + 10) * MS, PRI_TO, SBFD_RECOVERY_HOLD_NS)
        });
        let hold = SBFD_RECOVERY_HOLD_NS / MS;
        assert!(
            recovered.is_some_and(|t| (healed + hold..=healed + hold + 200).contains(&t)),
            "{recovered:?}"
        );
        assert!(!sm.primary_failed());
    }

    /// A probe the send refused for a local reason says nothing about the path.
    #[test]
    fn sbfd_never_armed_counts_only_probes_the_send_offered_to_the_path() {
        let mut sm = two_slots();
        let refused: std::io::Result<()> = Err(std::io::ErrorKind::WouldBlock.into());
        let eval = |sm: &mut SbfdSessionState, t: u64, sent: &std::io::Result<()>| {
            if t.is_multiple_of(100) {
                bk_copy(sm, SBFD_LEG_LEGACY, t);
            }
            sm.note_probe_sent(sent);
            sm.evaluate(t * MS, PRI_TO, BK_TO, &mut 0, false, true, SbfdGate::Open)
                .1
        };
        assert!((1000..20_000)
            .step_by(20)
            .all(|t| eval(&mut sm, t, &refused).is_none()));
        let ok: std::io::Result<()> = Ok(());
        let due = (20_000..40_000u64)
            .step_by(20)
            .find_map(|t| eval(&mut sm, t, &ok));
        assert_eq!(due, Some((false, true)));
    }

    #[test]
    fn sbfd_evaluate_rotates_the_remembered_paths() {
        let mut sm = session();
        bind_pri(&mut sm, &[1, 3, 2], 0, 0);
        sm.remember();
        bind_pri(&mut sm, &[1, 2], 0, 0);
        sm.remember();
        sm.evaluate(
            30_000 * MS,
            PRI_TO,
            BK_TO,
            &mut 0,
            false,
            true,
            SbfdGate::Open,
        );
        assert_eq!(sm.failed, vec![hops(&[1, 2]), hops(&[1, 3, 2])]);
    }

    #[test]
    fn sbfd_batch_send_reports_only_how_datagram_0_fared() {
        let run = |refused: &[usize]| {
            let mut offered = Vec::new();
            let res = sbfd_send_batch(2, |off| {
                offered.push(off);
                if refused.contains(&off) {
                    return Err(std::io::ErrorKind::PermissionDenied.into());
                }
                Ok(1)
            });
            (res.map_err(|e| e.kind()), offered)
        };
        assert_eq!(run(&[]), (Ok(()), vec![0, 1]));
        assert_eq!(
            run(&[0]),
            (Err(std::io::ErrorKind::PermissionDenied), vec![0, 1])
        );
        assert_eq!(run(&[1]), (Ok(()), vec![0, 1]));
        // Both taken by one call.
        assert!(sbfd_send_batch(2, |_| Ok(2)).is_ok());
    }

    // Simulation of `run_sbfd_worker` around the real session state.

    /// One-way delays in ms: forward per slot, then the legacy, primary-marked and backup-marked
    /// return legs. Slot 0 is answered on the legacy leg only.
    #[derive(Debug, Clone, Copy)]
    struct Net {
        fwd: [u64; 2],
        ret: [Option<u64>; 3],
    }

    impl Net {
        /// A peer that answers on the legacy leg only.
        const fn plain(fwd0: u64, fwd1: u64, ret: u64) -> Self {
            Self {
                fwd: [fwd0, fwd1],
                ret: [Some(ret), None, None],
            }
        }

        /// A reciprocal policy: all three legs.
        const fn reciprocal(fwd0: u64, fwd1: u64, legacy: u64, pri: u64, bk: u64) -> Self {
            Self {
                fwd: [fwd0, fwd1],
                ret: [Some(legacy), Some(pri), Some(bk)],
            }
        }

        /// Some slot's round trip is over 100 ms.
        fn long(self) -> bool {
            let legacy = self.ret[0].unwrap();
            let first = self.ret.iter().flatten().min().copied().unwrap();
            (self.fwd[0] + legacy).max(self.fwd[1] + first) > 100
        }
    }

    /// Times are ms; intervals are `[from, to)`.
    #[derive(Debug, Clone, Copy)]
    enum Fault {
        HeadendEgress(u64, u64),
        HeadendIngress(u64, u64),
        PeerIngress(u64, u64),
        PeerEgress(u64, u64),
        /// The reflector answers nothing, then its queue in arrival order.
        Stall(u64, u64),
        PeerStop(u64),
        /// The primary's forward direction dies.
        PrimaryForward(u64),
        /// Both directions of the primary die, and with them the legacy and primary-marked returns.
        PrimaryBoth(u64),
        /// From then on only every `n`-th probe gets through on the primary.
        PrimaryThinned(u64, u64),
        /// The primary's forward direction is down for `[from, to)`.
        PrimaryOut(u64, u64),
        /// From `from` on it is down for `down` ms, up for `up` ms, and so on.
        PrimaryFlap(u64, u64, u64),
        /// From `from` on it drops this percentage of its probes at random.
        PrimaryLoss(u64, u64),
        /// `PrimaryBoth` for `[from, to)`.
        PrimaryBothOut(u64, u64),
        /// No fault: every return copy takes up to this much longer, uniformly at random, so
        /// that replies can overtake each other.
        ReturnJitter(u64),
        /// No fault: the gate refuses every verdict offered before this time.
        GateRefusesUntil(u64),
        /// No fault: the gate refuses every verdict offered in `[from, to)`.
        GateRefuses(u64, u64),
        /// No fault: route writes are frozen over `[from, to)`.
        GateFrozen(u64, u64),
        /// No fault: the install of a verdict offered in `[from, to)` fails.
        InstallFails(u64, u64),
        /// Slot 1's forward direction is down for `[from, to)`.
        BackupOut(u64, u64),
        /// The primary or backup slot is bound to a new path at this time.
        RebindPrimary(u64),
        RebindBackup(u64),
        /// The headend's worker does not run over `[from, to)`: replies queue with their arrival
        /// times, and it comes back to them as after a scheduler stall.
        WorkerStall(u64, u64),
    }

    #[derive(Debug, Clone, Copy)]
    struct Timers {
        iv: u64,
        pri: u64,
        bk: u64,
    }

    const DEFAULT_TIMERS: Timers = Timers {
        iv: 20,
        pri: 80,
        bk: 300,
    };
    const LAB_TIMERS: Timers = Timers {
        iv: 20,
        pri: 200,
        bk: 600,
    };

    /// The reference, called `main` below: `eval_failover_window` as it was on `main` before the rule
    /// released in `v0.8.0`, line for line.
    fn main_rule(
        sm: &mut SbfdSessionState,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
    ) -> Option<bool> {
        if sm.suspended() {
            return None;
        }
        if !sm.pri.is_dead(now_ns, sm.armed_ns, pri_timeout_ns) {
            sm.clear_pri_dead_episode();
            return None;
        }
        let bk_alive = sm.bk.is_alive(now_ns, bk_timeout_ns);
        let dead_since = match sm.pri_dead_since_ns {
            Some(t) => t,
            None => {
                sm.pri_dead_since_ns = Some(now_ns);
                sm.pri_dead_bk_was_unarmed = !bk_alive;
                now_ns
            }
        };
        if !bk_alive {
            // A mark that followed `rx_count` while arming would demand extra replies.
            if sm.bk.last_rx_ns == 0 || now_ns.saturating_sub(sm.bk.last_rx_ns) > bk_timeout_ns {
                sm.bk_down_rx_mark = Some(sm.bk.rx_count);
            } else {
                sm.bk_down_rx_mark.get_or_insert(0);
            }
        }
        if now_ns.saturating_sub(dead_since) > bk_timeout_ns {
            let rearmed = bk_alive
                && !sm.late_reopen_used
                && sm
                    .bk_down_rx_mark
                    .is_some_and(|m| sm.bk.rx_count >= m.saturating_add(SBFD_MIN_ARM_REPLIES));
            if !rearmed {
                return None;
            }
            sm.late_reopen_used = true;
            sm.pri_dead_since_ns = Some(now_ns);
            sm.pri_dead_bk_was_unarmed = true;
        }
        if !bk_alive || sm.bk.last_rx_ns < sm.pri.last_rx_ns.saturating_add(pri_timeout_ns) {
            return None;
        }
        sm.bk_down_rx_mark = None;
        Some(sm.pri_dead_bk_was_unarmed)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum NetEvent {
        AtPeer {
            slot: u8,
            seq: u64,
            tx_ns: u64,
        },
        AtHeadend {
            slot: u8,
            seq: u64,
            tx_ns: u64,
            leg: u8,
        },
    }

    struct Outcome {
        /// First verdict taken by the rule and first one of `main_rule`, in ns.
        new: Option<u64>,
        main: Option<u64>,
        /// Slot 0's first accepted reply after `main`'s verdict.
        pri_after_main: Option<u64>,
        /// The gap as judged when the rule's verdict was taken.
        at_verdict: Option<GapView>,
        /// `evidence_timing_ns` as the rule's verdict was taken.
        evidence: Option<(u64, u64)>,
        /// The first verdict dropped as a shared silence: its time, the gap, and the slot-1
        /// probes of the windows that were confirmed.
        blocked: Option<(u64, GapView, Vec<u64>)>,
        sm: SbfdSessionState,
        /// What the headend received, as `(ns, slot, seq)`.
        arrivals: Vec<(u64, u8, u64)>,
        /// The probes sent on each slot, as `(seq, ns)`.
        sent_pri: Vec<(u64, u64)>,
        sent_bk: Vec<(u64, u64)>,
        /// When the rule and `main` first offered a verdict, refused ones included.
        offered: (Option<u64>, Option<u64>),
        /// The rule's failed installs, as `(ns, back-off in ns)`.
        failed_installs: Vec<(u64, u64)>,
    }

    const SIM_START: u64 = 1_000;

    /// Runs one session to `end_ms` with `loss_pct` of slot 1's probes and of each of its reply
    /// copies dropped. `Outcome::main` is `main_rule` on the same events and the same probes: the
    /// schedule is the same for both up to `main`'s verdict.
    fn simulate(
        t: Timers,
        net: Net,
        faults: &[Fault],
        end_ms: u64,
        loss_pct: u64,
        seed: u64,
    ) -> Outcome {
        use std::cmp::Reverse;
        let (iv, pri_to, bk_to) = (t.iv * MS, t.pri * MS, t.bk * MS);
        let at = |ms: u64| (SIM_START + ms) * MS;
        let within = |now: u64, a: u64, b: u64| now >= at(a) && now < at(b);
        // splitmix64.
        let mut state = seed;
        let mut draw = move || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let jitter = faults.iter().find_map(|&f| match f {
            Fault::ReturnJitter(ms) => Some(ms * MS),
            _ => None,
        });
        let open_from = faults.iter().find_map(|&f| match f {
            Fault::GateRefusesUntil(ms) => Some(at(ms)),
            _ => None,
        });
        let mut offered = (None, None);
        let (mut failed_installs, mut main_failed_installs) = (Vec::new(), Vec::new());
        let (mut arrivals, mut sent_bk, mut sent_pri) = (Vec::new(), Vec::new(), Vec::new());
        // The worker's back-off after a refused or failed verdict, for the rule and for `main`.
        let (mut backoff, mut main_backoff, mut grace_until) = (0u64, 0u64, 0u64);
        let (mut retry, mut main_retry) =
            (SbfdInstallRetry::default(), SbfdInstallRetry::default());
        // When `ms` falls inside the step from `before` to `now`.
        let crossed = |before: u64, now: u64, ms: u64| before < at(ms) && now >= at(ms);
        let mut sm = session();
        sm = sm.with_probe_interval(t.iv);
        bind_pri(&mut sm, &[1, 2], SIM_START, 0);
        bind_bk(&mut sm, &[1, 3, 2], SIM_START, 0);
        let mut reference = sm.clone();
        let mut limiter = ReflMultiLimiter::new(1, t.iv);
        // `(time, place in a stalled reflector's queue, event)`.
        let mut wire = std::collections::BinaryHeap::new();
        let mut inbox: Vec<(u8, u64, SbfdPacket)> = Vec::new();
        let (mut now, mut seq, mut ticks, mut last_eval) = (at(0), 0u64, 0u64, 0u64);
        let mut next_tx = now + iv;
        let (mut new, mut main, mut pri_after_main) = (None, None, None);
        let (mut at_verdict, mut blocked) = (None, None);
        let mut evidence = None;
        // A verdict `main` gave near the end still has to be decided.
        while now < at(end_ms) || (new.is_none() && main.is_some_and(|m| now < m + 3_000 * MS)) {
            let wake = sm
                .next_eval_wake_ns(now, pri_to, bk_to, last_eval, grace_until, backoff)
                .map_or(next_tx, |w| w.min(next_tx));
            let mut until = now + wake.saturating_sub(now).div_ceil(MS) * MS;
            while let Some(&Reverse((time, _, ev))) = wire.peek() {
                if time > until {
                    break;
                }
                wire.pop();
                match ev {
                    NetEvent::AtPeer { slot, seq, tx_ns } => {
                        let mut drop = false;
                        let mut held = None;
                        for &f in faults {
                            match f {
                                Fault::PeerIngress(a, b) => drop |= within(time, a, b),
                                Fault::PeerStop(a) => drop |= time >= at(a),
                                Fault::BackupOut(a, b) => drop |= slot == 1 && within(time, a, b),
                                Fault::PrimaryForward(a) | Fault::PrimaryBoth(a) => {
                                    drop |= slot == 0 && time >= at(a)
                                }
                                Fault::PrimaryThinned(a, n) => {
                                    drop |= slot == 0 && time >= at(a) && !seq.is_multiple_of(n)
                                }
                                Fault::Stall(a, b) if within(time, a, b) => held = Some(at(b)),
                                Fault::PrimaryOut(a, b) | Fault::PrimaryBothOut(a, b) => {
                                    drop |= slot == 0 && within(time, a, b)
                                }
                                Fault::PrimaryFlap(a, down, up) => {
                                    drop |= slot == 0
                                        && time >= at(a)
                                        && (time - at(a)) % ((down + up) * MS) < down * MS
                                }
                                Fault::PrimaryLoss(a, pct) => {
                                    drop |= slot == 0 && time >= at(a) && draw() % 100 < pct
                                }
                                _ => {}
                            }
                        }
                        if let Some(release) = held.filter(|_| !drop) {
                            wire.push(Reverse((release, time, ev)));
                            continue;
                        }
                        let muted = faults
                            .iter()
                            .any(|&f| matches!(f, Fault::PeerEgress(a, b) if within(time, a, b)));
                        if drop || muted {
                            continue;
                        }
                        let marked = slot == 1
                            && net.ret[1..].iter().any(Option::is_some)
                            && limiter.allow(0, time);
                        for (leg, delay) in net.ret.iter().enumerate() {
                            let Some(delay) = delay.filter(|_| leg == 0 || marked) else {
                                continue;
                            };
                            if slot == 1 && loss_pct > 0 && draw() % 100 < loss_pct {
                                continue;
                            }
                            let back = time + delay * MS + jitter.map_or(0, |j| draw() % (j + 1));
                            let reply = NetEvent::AtHeadend {
                                slot,
                                seq,
                                tx_ns,
                                leg: leg as u8,
                            };
                            wire.push(Reverse((back, back, reply)));
                        }
                    }
                    NetEvent::AtHeadend {
                        slot,
                        seq,
                        tx_ns,
                        leg,
                    } => {
                        let drop = faults.iter().any(|&f| match f {
                            Fault::HeadendIngress(a, b) => within(time, a, b),
                            Fault::PrimaryBoth(a) => leg != SBFD_LEG_BACKUP && time >= at(a),
                            Fault::PrimaryBothOut(a, b) => {
                                leg != SBFD_LEG_BACKUP && within(time, a, b)
                            }
                            _ => false,
                        });
                        if !drop {
                            let mut pkt = mk_reply(2, 1, slot, seq, tx_ns as i64);
                            pkt.return_leg = leg;
                            arrivals.push((time, slot, seq));
                            inbox.push((slot, time, pkt));
                            until = until.min(time);
                        }
                    }
                }
            }
            let before = now;
            now = until.max(now + 1_000);
            let stall = faults.iter().find_map(|&f| match f {
                Fault::WorkerStall(a, b) => Some((a, b)),
                _ => None,
            });
            if let Some((a, b)) = stall {
                if within(now, a, b) {
                    now = at(b);
                    while let Some(&Reverse((
                        time,
                        _,
                        NetEvent::AtHeadend {
                            slot,
                            seq,
                            tx_ns,
                            leg,
                        },
                    ))) = wire.peek()
                    {
                        if time > now {
                            break;
                        }
                        wire.pop();
                        let mut pkt = mk_reply(2, 1, slot, seq, tx_ns as i64);
                        pkt.return_leg = leg;
                        arrivals.push((time, slot, seq));
                        inbox.push((slot, time, pkt));
                    }
                    for session in [&mut sm, &mut reference] {
                        session.on_stall(now);
                    }
                    grace_until = now + 2 * pri_to;
                    next_tx = now;
                }
            }
            for &f in faults {
                match f {
                    Fault::RebindPrimary(t) if crossed(before, now, t) => {
                        for session in [&mut sm, &mut reference] {
                            session.on_primary_path_changed_at(now, seq);
                            session.pri_hops = hops(&[1, 4, 2]);
                        }
                    }
                    Fault::RebindBackup(t) if crossed(before, now, t) => {
                        for session in [&mut sm, &mut reference] {
                            session.on_backup_path_changed_at(now, seq);
                            session.bk_hops = hops(&[1, 5, 2]);
                        }
                    }
                    _ => {}
                }
            }
            // The worker drains slot 0's socket, then slot 1's.
            inbox.sort_by_key(|&(slot, time, _)| (slot, time));
            for (slot, time, pkt) in inbox.drain(..) {
                let accepted = sm.on_reply(&pkt, time);
                reference.on_reply(&pkt, time);
                if accepted && slot == 0 && main.is_some_and(|m| time > m) {
                    pri_after_main.get_or_insert(time);
                }
            }
            if now >= next_tx {
                next_tx = now + iv;
                ticks += 1;
                let periodic = ticks.is_multiple_of(5);
                let send_primary = sm.primary_due(periodic, now, false);
                let send_backup = sm.backup_due(periodic, now, iv, pri_to, bk_to, false);
                seq += 1;
                let dropped = faults
                    .iter()
                    .any(|&f| matches!(f, Fault::HeadendEgress(a, b) if within(now, a, b)));
                for slot in u8::from(!send_primary)..=u8::from(send_backup) {
                    if !(dropped || slot == 1 && loss_pct > 0 && draw() % 100 < loss_pct) {
                        let time = now + net.fwd[usize::from(slot)] * MS;
                        wire.push(Reverse((
                            time,
                            time,
                            NetEvent::AtPeer {
                                slot,
                                seq,
                                tx_ns: now,
                            },
                        )));
                    }
                }
                if send_primary {
                    sm.record_tick(seq, now, send_backup, &Ok(()));
                    sent_pri.push((seq, now));
                } else {
                    sm.note_tick(seq, now, send_backup);
                }
                if send_backup {
                    sent_bk.push((seq, now));
                }
            }
            if now < grace_until {
                continue;
            }
            let any = |hit: &dyn Fn(Fault) -> bool| faults.iter().any(|&f| hit(f));
            let gate = if open_from.is_some_and(|t| now < t)
                || any(&|f| matches!(f, Fault::GateRefuses(a, b) if within(now, a, b)))
            {
                SbfdGate::Stale
            } else if any(&|f| matches!(f, Fault::GateFrozen(a, b) if within(now, a, b))) {
                SbfdGate::Frozen
            } else {
                SbfdGate::Open
            };
            let fails = any(&|f| matches!(f, Fault::InstallFails(a, b) if within(now, a, b)));
            // `gate_sbfd_verdict` and the install.
            let act = |session: &mut SbfdSessionState,
                       backoff: &mut u64,
                       retry: &mut SbfdInstallRetry,
                       failed: &mut Vec<(u64, u64)>| {
                if gate != SbfdGate::Open {
                    session.hold_verdict(now);
                    session.note_refused();
                    *backoff = now + pri_to;
                    false
                } else if fails {
                    let after_seq = session.note_install_failed();
                    let wait = retry.failed((0, 0), after_seq, now, pri_to).0;
                    failed.push((now, wait));
                    *backoff = now + wait;
                    false
                } else {
                    true
                }
            };
            if main.is_none()
                && now >= main_backoff
                && main_rule(&mut reference, now, pri_to, bk_to).is_some()
            {
                offered.1.get_or_insert(now);
                if act(
                    &mut reference,
                    &mut main_backoff,
                    &mut main_retry,
                    &mut main_failed_installs,
                ) {
                    main = Some(now);
                }
            }
            // As the worker does.
            if retry.backing_off(&mut backoff, (0, 0), sm.pri.last_seq, now) {
                continue;
            }
            let (held, dropped_before) = (sm.pending, sm.shared_silence_count);
            let after_seq = held.map_or(sm.pri.last_seq, |p| p.after_seq);
            let due = sm
                .evaluate(now, pri_to, bk_to, &mut last_eval, false, true, gate)
                .1;
            retry.lapse_if_given_up(&sm, due.is_some());
            if blocked.is_none() && sm.shared_silence_count > dropped_before {
                let view = sm.gap_view(after_seq, now);
                let probes = sent_bk
                    .iter()
                    .filter(|&&(_, tx)| {
                        view.windows.iter().any(|w| {
                            w.sent > 0
                                && w.answered == 0
                                && w.pending == 0
                                && (w.from_ns..=w.to_ns).contains(&(tx as i64))
                        })
                    })
                    .map(|&(s, _)| s)
                    .collect();
                blocked = Some((now, view, probes));
            }
            if let Some((late, never_armed)) = due.filter(|_| new.is_none()) {
                assert!(!never_armed, "slot 0 armed during the warm-up");
                offered.0.get_or_insert(now);
                let view = sm.gap_view(after_seq, now);
                let timing = sm.evidence_timing_ns(now);
                if act(&mut sm, &mut backoff, &mut retry, &mut failed_installs) {
                    new = Some(now);
                    evidence = timing;
                    at_verdict = Some(view);
                    sm.mark_failed_over_with_late(late);
                }
            }
        }
        // C5: never before `main`, nor without it.
        // A failed install is the one thing the rule cannot know `main` would have met: the two
        // install at different times.
        if !faults.iter().any(|f| matches!(f, Fault::InstallFails(..))) {
            if let Some(new) = new {
                assert!(
                    main.is_some_and(|m| new >= m),
                    "before or without main: {t:?} {net:?} {faults:?} seed {seed}"
                );
            }
        }
        Outcome {
            new,
            main,
            pri_after_main,
            at_verdict,
            evidence,
            blocked,
            sm,
            arrivals,
            sent_pri,
            sent_bk,
            offered,
            failed_installs,
        }
    }

    /// Time the sessions run healthy before a fault: slot 1 arms and collects lag samples.
    const WARM_UP: u64 = 800;

    const NETS: [Net; 16] = [
        Net::plain(10, 30, 10),
        Net::plain(30, 10, 30),
        Net::plain(15, 10, 10),
        Net::plain(95, 10, 40),
        Net::plain(10, 150, 10),
        Net::plain(30, 250, 30),
        Net::plain(110, 30, 110),
        Net::reciprocal(10, 10, 10, 10, 30),
        Net::reciprocal(35, 45, 35, 35, 45),
        Net::reciprocal(10, 60, 70, 70, 10),
        Net::reciprocal(95, 10, 95, 95, 20),
        Net::reciprocal(10, 40, 10, 10, 80),
        Net::reciprocal(30, 30, 30, 30, 120),
        Net::reciprocal(10, 30, 10, 10, 100),
        Net::reciprocal(10, 10, 10, 10, 80),
        Net::reciprocal(10, 10, 10, 10, 200),
    ];

    /// The faults of the primary alone, as `(name, fault from a given ms, how long the run lasts,
    /// whether the primary stays dead)`.
    type PrimaryFault = (&'static str, fn(u64) -> Fault, u64, bool);

    const PRIMARY_FAULTS: [PrimaryFault; 16] = [
        ("cut", |a| Fault::PrimaryForward(a), 2_500, true),
        ("cut both ways", |a| Fault::PrimaryBoth(a), 2_500, true),
        (
            "out 100 ms",
            |a| Fault::PrimaryOut(a, a + 100),
            1_500,
            false,
        ),
        (
            "out 200 ms",
            |a| Fault::PrimaryOut(a, a + 200),
            1_500,
            false,
        ),
        (
            "out 250 ms",
            |a| Fault::PrimaryOut(a, a + 250),
            1_500,
            false,
        ),
        (
            "out both ways 100 ms",
            |a| Fault::PrimaryBothOut(a, a + 100),
            1_500,
            false,
        ),
        (
            "out both ways 250 ms",
            |a| Fault::PrimaryBothOut(a, a + 250),
            1_500,
            false,
        ),
        (
            "flap 100/100",
            |a| Fault::PrimaryFlap(a, 100, 100),
            4_000,
            false,
        ),
        (
            "flap 120/200",
            |a| Fault::PrimaryFlap(a, 120, 200),
            4_000,
            false,
        ),
        (
            "flap 200/200",
            |a| Fault::PrimaryFlap(a, 200, 200),
            4_000,
            false,
        ),
        (
            "flap 250/100",
            |a| Fault::PrimaryFlap(a, 250, 100),
            4_000,
            false,
        ),
        ("loss 30 %", |a| Fault::PrimaryLoss(a, 30), 4_000, false),
        ("loss 50 %", |a| Fault::PrimaryLoss(a, 50), 4_000, false),
        (
            "thinned 1 in 2",
            |a| Fault::PrimaryThinned(a, 2),
            4_000,
            false,
        ),
        (
            "thinned 1 in 6",
            |a| Fault::PrimaryThinned(a, 6),
            4_000,
            false,
        ),
        (
            "thinned 1 in 12",
            |a| Fault::PrimaryThinned(a, 12),
            4_000,
            false,
        ),
    ];

    /// Every fault of the primary over both timer sets, the grid's networks and the phases of one
    /// slot-1 period. A fault of both directions leaves slot 1 replies only on its own marked leg.
    fn primary_grid(
        loss_pct: u64,
        jitter: u64,
        mut each: impl FnMut(PrimaryFault, Timers, Net, u64, &Outcome),
    ) {
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for net in NETS {
                for f in PRIMARY_FAULTS {
                    if f.0.contains("both ways") && net.ret[2].is_none() {
                        continue;
                    }
                    for phase in 0..100 {
                        let from = WARM_UP + phase;
                        let seed = if loss_pct == 0 {
                            phase
                        } else {
                            phase * 7919 + from
                        };
                        let mut faults = vec![(f.1)(from)];
                        if jitter > 0 {
                            faults.push(Fault::ReturnJitter(jitter));
                        }
                        let out = simulate(t, net, &faults, from + f.2, loss_pct, seed);
                        each(f, t, net, phase, &out);
                    }
                }
            }
        }
    }

    /// `n`, median, p90 and worst of the extra delays, in ms.
    fn spread(delays: &mut [u64]) -> String {
        delays.sort_unstable();
        let q = |p: usize| delays[(delays.len() - 1) * p / 100] / MS;
        format!(
            "{} runs, {} later; median {} ms, p90 {} ms, worst {} ms",
            delays.len(),
            delays.iter().filter(|&&d| d > 0).count(),
            q(50),
            q(90),
            q(100)
        )
    }

    /// Loss-free backup: every failover `main` takes for a fault of the primary alone is taken.
    #[test]
    fn sim_c1_a_fault_of_the_primary_alone_is_never_lost() {
        let mut failed = Vec::new();
        for jitter in [0, 10, 25] {
            let mut delays = std::collections::BTreeMap::new();
            let mut cuts = std::collections::BTreeMap::new();
            let mut lost = std::collections::BTreeMap::new();
            let (mut by_main, mut dropped) = (0, 0);
            primary_grid(0, jitter, |f, t, net, phase, out| {
                let Some(main) = out.main else { return };
                by_main += 1;
                dropped += u32::from(out.blocked.is_some());
                let key = (t.pri, if net.long() { "long" } else { "short" });
                match out.new {
                    Some(new) => {
                        delays.entry(key).or_insert_with(Vec::new).push(new - main);
                        if f.3 {
                            cuts.entry(key).or_insert_with(Vec::new).push(new - main);
                        }
                    }
                    None => lost.entry(f.0).or_insert((0u32, t.pri, net, phase)).0 += 1,
                }
            });
            eprintln!("C1, return jitter {jitter} ms: main failed over in {by_main}, lost {}, runs with a dropped verdict {dropped}", lost.values().map(|l| l.0).sum::<u32>());
            for ((pri, rtt), d) in &mut delays {
                eprintln!("  primary timeout {pri}, {rtt} round trips: {}", spread(d));
            }
            for ((pri, rtt), d) in &mut cuts {
                eprintln!(
                    "  primary stays dead, primary timeout {pri}, {rtt} round trips: {}",
                    spread(d)
                );
            }
            if !lost.is_empty() {
                failed.push((jitter, lost));
            }
        }
        assert!(failed.is_empty(), "lost: {failed:?}");
    }

    /// The absolute cost of a detection, which the comparisons with `main` do not show: from slot
    /// 0's last accepted reply to the verdict, for a primary that stays dead. The same runs count
    /// the failovers taken for a primary that does not. The bounds are what the rule measures, so
    /// that a change of its timing shows up as a gain or a loss.
    #[test]
    fn sim_detection_latency_of_a_dead_primary_stays_within_bounds() {
        // The default timers are the shipped ones.
        let cfg = veer_common::AgentConfig::from_toml_str(
            r#"
default_backend = "srv6-usid"
[probe]
node_id = 1
node_name = "n1"
netns = "srv6-lab"
metrics_bind = "127.0.0.1:19186"
psk_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
"#,
        )
        .expect("minimal config");
        assert_eq!(
            (DEFAULT_TIMERS.iv, DEFAULT_TIMERS.pri),
            (cfg.fast_probe_interval_ms, cfg.fast_probe_timeout_ms)
        );
        // `(return jitter, primary timeout, fault, p50, worst)`, in ms.
        const LATENCY: [(u64, u64, &str, u64, u64); 12] = [
            (0, 80, "cut", 160, 340),
            (0, 80, "cut both ways", 220, 320),
            (0, 200, "cut", 201, 340),
            (0, 200, "cut both ways", 220, 320),
            (10, 80, "cut", 169, 349),
            (10, 80, "cut both ways", 231, 355),
            (10, 200, "cut", 212, 349),
            (10, 200, "cut both ways", 233, 355),
            (25, 80, "cut", 196, 362),
            (25, 80, "cut both ways", 261, 389),
            (25, 200, "cut", 217, 369),
            (25, 200, "cut both ways", 266, 395),
        ];
        // `(return jitter, primary timeout, verdicts)` for faults the primary recovers from.
        const PARTIAL: [(u64, u64, u32); 6] = [
            (0, 80, 17580),
            (0, 200, 8758),
            (10, 80, 18355),
            (10, 200, 8686),
            (25, 80, 18323),
            (25, 200, 8536),
        ];
        let (mut latency, mut partial) = (Vec::new(), Vec::new());
        for jitter in [0, 10, 25] {
            let mut delays = std::collections::BTreeMap::new();
            let mut verdicts = std::collections::BTreeMap::new();
            primary_grid(0, jitter, |f, t, _, _, out| {
                if !f.3 {
                    *verdicts.entry(t.pri).or_insert(0u32) += u32::from(out.new.is_some());
                    return;
                }
                let new = out.new.expect("a dead primary not failed over");
                let (waited, held) = out.evidence.expect("a verdict without its timing");
                delays
                    .entry((t.pri, f.0))
                    .or_insert_with(Vec::new)
                    .push(t.pri * MS + waited + held);
                if jitter == 0 {
                    let heard = out.arrivals.iter().filter(|a| a.1 == 0 && a.0 <= new);
                    let last = heard.map(|a| a.0).max().expect("slot 0 armed");
                    assert_eq!(new - last, t.pri * MS + waited + held);
                }
            });
            for ((pri, fault), mut d) in delays {
                d.sort_unstable();
                let (p50, worst) = (d[(d.len() - 1) / 2] / MS, d[d.len() - 1] / MS);
                latency.push((jitter, pri, fault, p50, worst));
            }
            partial.extend(verdicts.into_iter().map(|(pri, n)| (jitter, pri, n)));
        }
        eprintln!("detection latency: {latency:?}");
        eprintln!("partial-fault verdicts: {partial:?}");
        assert_eq!(latency.len(), LATENCY.len());
        for (got, bound) in latency.iter().zip(LATENCY) {
            assert_eq!((got.0, got.1, got.2), (bound.0, bound.1, bound.2));
            assert!(
                got.3 <= bound.3 && got.4 <= bound.4,
                "{got:?} over {bound:?}"
            );
        }
        assert_eq!(partial.len(), PARTIAL.len());
        for (got, bound) in partial.iter().zip(PARTIAL) {
            assert_eq!((got.0, got.1), (bound.0, bound.1));
            assert!(got.2 <= bound.2, "{got:?} over {bound:?}");
        }
    }

    /// Lossy backup: a failover is lost only for an outage that had ended, and only with every
    /// slot-1 probe of a window lost.
    #[test]
    fn sim_c2_a_lossy_backup_loses_only_an_ended_outage_with_a_window_lost() {
        for loss in [5, 30] {
            // Per fault: runs main failed over in, lost, later, worst delay in ms.
            let mut rows = std::collections::BTreeMap::new();
            primary_grid(loss, 0, |f, t, net, phase, out| {
                let Some(main) = out.main else { return };
                let row = rows.entry(f.0).or_insert([0u64; 4]);
                row[0] += 1;
                let context = format!("{loss} % {} {t:?} {net:?} phase {phase}", f.0);
                if let Some(new) = out.new {
                    row[2] += u64::from(new > main);
                    row[3] = row[3].max((new - main) / MS);
                    return;
                }
                row[1] += 1;
                assert!(!f.3, "a dead primary not failed over: {context}");
                assert!(
                    out.pri_after_main.is_some(),
                    "lost while slot 0 stayed silent: {context}"
                );
                let (_, view, probes) = out
                    .blocked
                    .as_ref()
                    .unwrap_or_else(|| panic!("lost without a window: {context}"));
                assert!(view.closed && !probes.is_empty(), "{context}: {view:?}");
                assert!(
                    probes
                        .iter()
                        .all(|&s| !out.arrivals.iter().any(|a| a.1 == 1 && a.2 == s)),
                    "a probe of the confirmed window was answered: {context}"
                );
            });
            let mut total = [0u64; 3];
            for (name, [by_main, lost, later, worst]) in &rows {
                eprintln!("C2, {loss} % backup loss, {name}: main {by_main}, lost {lost}, later {later} (at most {worst} ms)");
                total = [total[0] + by_main, total[1] + lost, total[2] + later];
            }
            eprintln!(
                "C2, {loss} % backup loss: main {}, lost {}, later {}",
                total[0], total[1], total[2]
            );
        }
    }

    /// A silence of both slots from a time to a time.
    type Silence = fn(u64, u64) -> Fault;

    /// `(name, fault, index of its matching window)`.
    const SILENCES: [(&str, Silence, usize); 4] = [
        ("headend egress", Fault::HeadendEgress, 0),
        ("headend ingress", Fault::HeadendIngress, 1),
        ("peer ingress", Fault::PeerIngress, 1),
        ("shared return", Fault::PeerEgress, 1),
    ];

    /// The slot-1 probes a shared silence certainly met, from what was lost on the wire and the
    /// delays of the network, not from anything the rule computed: those lost, sent inside the
    /// spec's window of kind `matching` around the slot-0 probes lost. Only slot-0 probes that
    /// were overdue by `by_ns` count: a later one was not yet in the gap.
    fn met_by_the_event(
        out: &Outcome,
        t: Timers,
        net: Net,
        matching: usize,
        jitter: u64,
        by_ns: u64,
    ) -> Vec<u64> {
        let answered = |slot: u8, seq: u64| out.arrivals.iter().any(|r| r.1 == slot && r.2 == seq);
        let ret = net.ret.map(|r| r.unwrap_or(0));
        let first = net.ret.iter().flatten().min().copied().unwrap();
        let (rtt0, rtt1) = (net.fwd[0] + ret[0], net.fwd[1] + first);
        let lost: Vec<u64> = out
            .sent_pri
            .iter()
            .filter(|&&(s, tx)| {
                s > 3 && !answered(0, s) && tx + (rtt0 + jitter + t.iv) * MS <= by_ns
            })
            .map(|&(_, tx)| tx)
            .collect();
        let (Some(&g_lo), Some(&g_hi)) = (lost.first(), lost.last()) else {
            return Vec::new();
        };
        let trim = (t.iv + t.iv / 2) as i64 * MS as i64;
        let (mut d_lo, mut d_hi) = (0, 0);
        if matching == 1 {
            let spread = jitter as i64;
            d_lo = (rtt1 as i64 - rtt0 as i64 - spread) * MS as i64;
            d_hi = ((net.fwd[1] + ret[0]) as i64 - rtt0 as i64 + spread) * MS as i64;
        }
        let window = (g_lo as i64 - d_lo + trim)..=(g_hi as i64 - d_hi - trim);
        out.sent_bk
            .iter()
            .filter(|&&(s, tx)| s > 3 && !answered(1, s) && window.contains(&(tx as i64)))
            .map(|&(s, _)| s)
            .collect()
    }

    /// Shared silences and the replies in flight around them: no verdict where the event met a
    /// slot-1 probe of the matching window.
    #[test]
    fn sim_c3_a_shared_silence_with_a_probe_in_the_matching_window_is_no_verdict() {
        for jitter in [0, 10, 25] {
            let broken = silence_verdicts(|kind, net| !slow_marked_ingress(kind, net), jitter).1;
            assert!(
                broken.is_empty(),
                "jitter {jitter}: verdicts with a probe in the matching window: {broken:#?}"
            );
        }
    }

    /// The one shape the rule does not fully meet, bounded by what `main` does. After the headend's
    /// ingress comes back, a copy on a slow marked leg still arrives for a probe whose other copies
    /// fell into the silence, and refutes the window. Judging before that copy is due loses a failover
    /// of a primary cut both ways (`sim_c1_a_two_way_cut_that_leaves_only_a_slow_marked_copy_is_never_lost`).
    #[test]
    fn sim_c3_a_headend_ingress_silence_on_a_slow_marked_return_is_no_worse_than_main() {
        for jitter in [0, 10, 25] {
            for (key, [_, by_main, by_rule]) in silence_verdicts(slow_marked_ingress, jitter).0 {
                assert!(
                    by_rule < by_main,
                    "jitter {jitter}, {key:?}: main {by_main}, the rule {by_rule}"
                );
            }
        }
    }

    fn slow_marked_ingress(kind: &str, net: Net) -> bool {
        kind == "headend ingress"
            && SLOW_MARKED
                .iter()
                .any(|s| (s.fwd, s.ret) == (net.fwd, net.ret))
    }

    /// Per kind and primary timeout: runs, `main`'s verdicts and the rule's; then the first verdict of
    /// the rule although the event met a slot-1 probe of the matching window, with their number.
    #[allow(clippy::type_complexity)]
    fn silence_verdicts(
        covers: fn(&str, Net) -> bool,
        jitter: u64,
    ) -> (
        std::collections::BTreeMap<(&'static str, u64), [u32; 3]>,
        std::collections::BTreeMap<(&'static str, u64), (u32, String)>,
    ) {
        let mut rows = std::collections::BTreeMap::new();
        let mut broken = std::collections::BTreeMap::new();
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for net in NETS.into_iter().chain([Net::plain(10, 300, 10)]) {
                let lens = [
                    t.pri + 20,
                    t.pri + 70,
                    t.pri + t.bk / 2,
                    t.pri + t.bk - 10,
                    t.pri + t.bk,
                    t.pri + t.bk + 300,
                ];
                for len in lens {
                    for phase in 0..100 {
                        for (kind, fault, matching) in SILENCES {
                            if !covers(kind, net) {
                                continue;
                            }
                            let a = WARM_UP + phase;
                            let mut faults = vec![fault(a, a + len)];
                            if jitter > 0 {
                                faults.push(Fault::ReturnJitter(jitter));
                            }
                            let out = simulate(t, net, &faults, a + len + 900, 0, phase);
                            let row = rows.entry((kind, t.pri)).or_insert([0u32; 3]);
                            row[0] += 1;
                            row[1] += u32::from(out.main.is_some());
                            let Some(new) = out.new else { continue };
                            row[2] += 1;
                            let met = met_by_the_event(&out, t, net, matching, jitter, new);
                            if !met.is_empty() {
                                let first = format!("{:?}", (net, len, phase, met, out.at_verdict));
                                broken.entry((kind, t.pri)).or_insert((0u32, first)).0 += 1;
                            }
                        }
                    }
                }
            }
        }
        for ((kind, pri), [runs, by_main, by_rule]) in &rows {
            eprintln!("C3, jitter {jitter} ms, {kind}, primary timeout {pri}: {runs} runs, main {by_main}, the rule {by_rule}");
        }
        (rows, broken)
    }

    /// The verdicts given during a silence of both slots, by kind: some met no probe of the
    /// matching window, which the tests above allow. Their number is pinned so that a change of
    /// the rule's timing cannot add to them unnoticed.
    #[test]
    fn sim_c3_verdicts_during_a_shared_silence_stay_within_bounds() {
        // `(return jitter, kind, primary timeout, verdicts)`.
        const BOUNDS: [(u64, &str, u64, u32); 24] = [
            (0, "headend egress", 80, 530),
            (0, "headend egress", 200, 0),
            (0, "headend ingress", 80, 520),
            (0, "headend ingress", 200, 220),
            (0, "peer ingress", 80, 415),
            (0, "peer ingress", 200, 0),
            (0, "shared return", 80, 415),
            (0, "shared return", 200, 0),
            (10, "headend egress", 80, 790),
            (10, "headend egress", 200, 0),
            (10, "headend ingress", 80, 1436),
            (10, "headend ingress", 200, 738),
            (10, "peer ingress", 80, 800),
            (10, "peer ingress", 200, 23),
            (10, "shared return", 80, 800),
            (10, "shared return", 200, 23),
            (25, "headend egress", 80, 813),
            (25, "headend egress", 200, 0),
            (25, "headend ingress", 80, 1492),
            (25, "headend ingress", 200, 700),
            (25, "peer ingress", 80, 911),
            (25, "peer ingress", 200, 39),
            (25, "shared return", 80, 911),
            (25, "shared return", 200, 39),
        ];
        let mut got = Vec::new();
        for jitter in [0, 10, 25] {
            for ((kind, pri), [_, _, by_rule]) in silence_verdicts(|_, _| true, jitter).0 {
                got.push((jitter, kind, pri, by_rule));
            }
        }
        eprintln!("shared-silence verdicts: {got:?}");
        assert_eq!(got.len(), BOUNDS.len());
        for (got, bound) in got.iter().zip(BOUNDS) {
            assert_eq!((got.0, got.1, got.2), (bound.0, bound.1, bound.2));
            assert!(got.3 <= bound.3, "{got:?} over {bound:?}");
        }
    }

    /// Silences longer than the pending limit and than the ticks remembered.
    #[test]
    fn sim_c3_a_long_shared_silence_is_no_verdict() {
        let mut broken = std::collections::BTreeMap::new();
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for (n, net) in NETS.into_iter().enumerate() {
                for len in [2_500, 6_000] {
                    for phase in (0..100).step_by(5) {
                        for (kind, fault, _) in SILENCES {
                            if slow_marked_ingress(kind, net) {
                                continue;
                            }
                            let a = WARM_UP + phase;
                            let out =
                                simulate(t, net, &[fault(a, a + len)], a + len + 1_500, 0, phase);
                            if out.new.is_some() {
                                broken
                                    .entry((kind, t.pri, len, n))
                                    .or_insert((0u32, phase))
                                    .0 += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(
            broken.is_empty(),
            "verdicts by (kind, primary timeout, length, net): {broken:?}"
        );
    }

    #[test]
    fn sim_c4_a_stalled_reflector_is_no_verdict() {
        let mut broken = std::collections::BTreeMap::new();
        let (mut runs, mut by_main) = (0, 0);
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for (n, net) in NETS.into_iter().enumerate() {
                for len in [t.pri + 20, t.pri + 70, t.pri + t.bk / 2, t.pri + t.bk] {
                    for phase in 0..100 {
                        let a = WARM_UP + phase;
                        let stall =
                            |k: u64| Fault::Stall(a + k * (len + 400), a + k * (len + 400) + len);
                        let faults = [stall(0), stall(1), stall(2)];
                        let out = simulate(t, net, &faults, a + 3 * (len + 400) + 500, 0, 0);
                        runs += 1;
                        by_main += u32::from(out.main.is_some());
                        if out.new.is_some() {
                            broken
                                .entry((t.pri, n))
                                .or_insert((0u32, len, phase, out.main, out.new, out.at_verdict))
                                .0 += 1;
                        }
                    }
                }
            }
        }
        eprintln!("C4: {runs} runs of three stalls, main failed over in {by_main}");
        assert!(
            broken.is_empty(),
            "verdicts by (primary timeout, net): {broken:#?}"
        );
    }

    #[test]
    fn sim_c6_a_stopped_peer_is_no_verdict() {
        let mut broken = std::collections::BTreeMap::new();
        let (mut runs, mut by_main) = (0, 0);
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for (n, net) in NETS
                .into_iter()
                .chain([Net::plain(10, 300, 10)])
                .enumerate()
            {
                for phase in 0..100 {
                    let a = WARM_UP + phase;
                    let out = simulate(t, net, &[Fault::PeerStop(a)], a + 3_500, 0, 0);
                    runs += 1;
                    by_main += u32::from(out.main.is_some());
                    if out.new.is_some() {
                        broken
                            .entry((t.pri, n))
                            .or_insert((0u32, phase, out.main, out.new, out.at_verdict))
                            .0 += 1;
                    }
                }
            }
        }
        eprintln!("C6: {runs} stopped peers, main failed over in {by_main}");
        assert!(
            broken.is_empty(),
            "verdicts by (primary timeout, net): {broken:#?}"
        );
    }

    /// A gate that refuses for a while: a verdict is retried for as long as `main` retries its own.
    #[test]
    fn sim_a_refused_verdict_is_retried_as_long_as_mains() {
        let mut taken = 0;
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for net in NETS {
                for open in [t.pri + 100, t.pri + t.bk / 2] {
                    for phase in 0..100 {
                        let from = WARM_UP + phase;
                        let faults = [
                            Fault::PrimaryForward(from),
                            Fault::GateRefusesUntil(from + open),
                        ];
                        let out = simulate(t, net, &faults, from + open + 2_000, 0, 0);
                        assert!(
                            out.main.is_none() || out.new.is_some(),
                            "{t:?} {net:?} phase {phase} {open}"
                        );
                        taken += u32::from(out.new.is_some());
                        assert!(out.offered.0 >= out.offered.1);
                        assert!(out.new.is_none() || out.sm.shared_silence_count == 0);
                    }
                }
            }
        }
        assert!(taken > 0);
    }

    /// The topologies of netns cases S18 and S19 at the lab timers, over every phase. In S19 only
    /// A's egress drops: what B loses is A's replies, those sent during the drop. After the first
    /// drop A answers on the legacy leg only for a minute (`SO_MARK` refused), hence B's plain net.
    #[test]
    fn sim_c3_the_netns_shapes_of_s18_and_s19_are_no_verdict() {
        let s18 = Net::reciprocal(30, 45, 30, 30, 45);
        let s19 = Net::reciprocal(30, 400, 30, 30, 400);
        for (name, net, fault) in [
            (
                "S18, A's side",
                s18,
                Fault::PeerIngress as fn(u64, u64) -> Fault,
            ),
            ("S18, B's side", s18, Fault::HeadendIngress),
            ("S19, A's side", s19, Fault::HeadendEgress),
            ("S19, B's side", s19, Fault::PeerEgress),
            (
                "S19, B's side, legacy copies only",
                Net::plain(30, 400, 30),
                Fault::PeerEgress,
            ),
        ] {
            for jitter in [0, 5] {
                for len in [400, 500, 600] {
                    let (mut by_main, mut by_rule) = (0, 0);
                    for phase in 0..120 {
                        let a = WARM_UP + phase;
                        let mut faults = vec![fault(a, a + len)];
                        if jitter > 0 {
                            faults.push(Fault::ReturnJitter(jitter));
                        }
                        let out = simulate(LAB_TIMERS, net, &faults, a + len + 1_400, 0, phase);
                        by_main += u32::from(out.main.is_some());
                        by_rule += u32::from(out.new.is_some());
                    }
                    eprintln!("{name}, {len} ms, jitter {jitter}: 120 phases, main failed over in {by_main}, the rule in {by_rule}");
                    // S18's blips are 400 ms.
                    if name.starts_with("S19") || len == 400 {
                        assert_eq!(by_rule, 0, "{name} {len} {jitter}");
                    }
                }
            }
        }
    }

    // The tick ring and the classifier.

    /// Ticks 1, 2, ... every 20 ms from 1020 ms. Slot 0's probe is answered unless `lost0` holds
    /// it, slot 1's unless `lost1` does.
    fn ring(last: u64, lost0: impl Fn(u64) -> bool, lost1: impl Fn(u64) -> bool) -> Vec<Tick> {
        (1..=last)
            .map(|seq| Tick {
                seq,
                tx_ns: (1_000 + 20 * seq) * MS,
                bk_sent: true,
                answered: [!lost0(seq), !lost1(seq)],
                ..Tick::default()
            })
            .collect()
    }

    /// Both round trips 10 ms, no lag, slot 0's last reply to tick 5.
    fn input(now_ms: u64) -> GapInput {
        GapInput {
            after_seq: 5,
            bk_floor: 0,
            now_ns: now_ms * MS,
            tick_ns: 20 * MS,
            rtt: [(10 * MS, 10 * MS); 2],
            lag_ns: 0,
            late_ns: 0,
            held_rx_ns: 0,
        }
    }

    fn window_ms(w: Window) -> (i64, i64) {
        (w.from_ns / MS as i64, w.to_ns / MS as i64)
    }

    #[test]
    fn sbfd_gap_holds_the_overdue_probes_up_to_slot0s_next_answer() {
        // Ticks 6.. lost on slot 0. A probe is overdue a round trip and an interval after it left:
        // at 1239 ms that of tick 10 (sent 1200) is, at 1229 ms it is not yet.
        let ticks = ring(12, |s| s > 5, |_| false);
        let v = judge_gap(&ticks, &input(1_230));
        // Trimmed by one and a half intervals.
        assert_eq!(
            (window_ms(v.windows[0]), window_ms(v.windows[1])),
            ((1150, 1170), (1150, 1170))
        );
        assert_eq!(
            window_ms(judge_gap(&ticks, &input(1_229)).windows[0]),
            (1150, 1150)
        );
        assert!(!v.closed);
        // Slot 0 answers tick 9: the gap ends below it.
        let ticks = ring(12, |s| (6..9).contains(&s), |_| false);
        let v = judge_gap(&ticks, &input(1_400));
        assert_eq!((window_ms(v.windows[0]), v.closed), ((1150, 1130), true));
        // Not closed while a probe below the answer is still awaited.
        let mut slow = input(1_180);
        slow.rtt[0] = (10 * MS, 40 * MS);
        let v = judge_gap(&ring(9, |s| (6..9).contains(&s), |_| false), &slow);
        assert_eq!((v.judgement, v.closed), (Judgement::Wait, false));
    }

    #[test]
    fn sbfd_gap_is_none_once_every_probe_was_answered_late() {
        let v = judge_gap(&ring(12, |_| false, |_| false), &input(1_400));
        assert_eq!((v.judgement, v.closed), (Judgement::Answered, true));
        // Nothing lost yet and slot 0 still silent.
        assert_eq!(
            judge_gap(&ring(6, |s| s > 5, |_| false), &input(1_130)).judgement,
            Judgement::Wait
        );
        // No tick since slot 0's last reply: no evidence, `main`'s verdict.
        assert_eq!(
            judge_gap(&ring(5, |_| false, |_| false), &input(1_400)).judgement,
            Judgement::Go
        );
    }

    #[test]
    fn sbfd_window_b_is_shifted_by_the_difference_of_the_round_trips() {
        let ticks = ring(30, |s| (16..26).contains(&s), |_| false);
        let mut g = input(2_000);
        g.after_seq = 15;
        g.rtt = [(10 * MS, 30 * MS), (110 * MS, 150 * MS)];
        (g.lag_ns, g.late_ns) = (40 * MS, 40 * MS);
        // Gap 1320..1500; d_lo = 110 - 30 = 80, d_hi = 150 - 10 + 40 = 180.
        let v = judge_gap(&ticks, &g);
        assert_eq!(window_ms(v.windows[0]), (1350, 1470));
        assert_eq!(window_ms(v.windows[1]), (1270, 1290));
        // A slot 1 that is the shorter shifts it the other way.
        g.rtt = [(110 * MS, 110 * MS), (10 * MS, 10 * MS)];
        (g.lag_ns, g.late_ns) = (0, 0);
        assert_eq!(window_ms(judge_gap(&ticks, &g).windows[1]), (1450, 1570));
    }

    #[test]
    fn sbfd_gap_verdict_by_the_two_windows() {
        // Gap 6..=15 (1120..1300), windows 1150..1270: ticks 8..=13.
        let judged = |lost1: fn(u64) -> bool, now: u64| {
            judge_gap(&ring(24, |s| (6..16).contains(&s), lost1), &input(now)).judgement
        };
        // Both refuted.
        assert_eq!(judged(|_| false, 2_000), Judgement::Go);
        // One answered probe refutes a window.
        assert_eq!(judged(|s| (8..13).contains(&s), 2_000), Judgement::Go);
        // Every probe lost: confirmed.
        assert_eq!(judged(|s| (8..14).contains(&s), 2_000), Judgement::Block);
        // A probe that is only not yet answered confirms nothing.
        let mut slow = input(1_330);
        slow.rtt[1] = (80 * MS, 80 * MS);
        let v = judge_gap(&ring(16, |s| s > 5, |s| s >= 8), &slow);
        assert!(v.windows[0].pending > 0, "{v:?}");
        assert_eq!(v.judgement, Judgement::Wait);
        // With the gap closed, a window with a probe still awaited is waited for.
        let mut long = input(1_400);
        long.rtt[1] = (10 * MS, 200 * MS);
        let v = judge_gap(&ring(24, |s| (6..16).contains(&s), |s| s >= 8), &long);
        assert!(v.closed && v.windows[0].pending > 0, "{v:?}");
        assert_eq!(v.judgement, Judgement::Wait);
        // Nor does the lag's time count as overdue before it has passed.
        let mut lagging = input(1_330);
        lagging.late_ns = 100 * MS;
        assert!(judge_gap(&ring(16, |s| s > 5, |s| s >= 8), &lagging).windows[0].pending > 0);
    }

    #[test]
    fn sbfd_gap_verdict_with_an_empty_window() {
        // Gap 6..=8 (1120..1160): both windows are empty of probes. While slot 0 is silent that is a
        // wait, once it has answered it is `main`'s verdict.
        let open = judge_gap(&ring(9, |s| s > 5, |_| false), &input(1_200));
        assert_eq!((open.windows[0].sent, open.judgement), (0, Judgement::Wait));
        let closed = judge_gap(&ring(12, |s| (6..9).contains(&s), |_| false), &input(1_400));
        assert_eq!(
            (closed.windows[0].sent, closed.judgement),
            (0, Judgement::Go)
        );
    }

    #[test]
    fn sbfd_window_ignores_slot1_probes_of_an_earlier_path_and_ticks_without_one() {
        let mut ticks = ring(24, |s| (6..16).contains(&s), |s| (8..14).contains(&s));
        let mut g = input(2_000);
        g.bk_floor = 13;
        assert_eq!(judge_gap(&ticks, &g).windows[0].sent, 0);
        g.bk_floor = 0;
        ticks.iter_mut().for_each(|t| t.bk_sent = false);
        assert_eq!(judge_gap(&ticks, &g).windows[0].sent, 0);
    }

    #[test]
    fn sbfd_tick_ring_holds_the_last_256_ticks() {
        let mut sm = session();
        for seq in 1..=257 {
            sm.note_tick(seq, seq * MS, seq % 2 == 0);
        }
        assert_eq!(sm.ticks.len(), SBFD_TICKS);
        assert_eq!(
            (sm.ticks[1].seq, sm.ticks[1].tx_ns, sm.ticks[1].bk_sent),
            (257, 257 * MS, false)
        );
        assert_eq!((sm.ticks[2].seq, sm.ticks[2].bk_sent), (2, true));
    }

    #[test]
    fn sbfd_a_probe_is_answered_by_any_fresh_copy() {
        let mut sm = session();
        for seq in 1..=5 {
            sm.note_tick(seq, (1_000 + 20 * seq) * MS, true);
        }
        let reply = |sm: &mut SbfdSessionState, slot: u8, seq: u64, tx_ms: u64, rx_ms: u64| {
            sm.on_reply(&mk_reply(2, 1, slot, seq, (tx_ms * MS) as i64), rx_ms * MS)
        };
        assert!(reply(&mut sm, 1, 3, 1060, 1070));
        // Overtaken, so not accepted, but answered.
        assert!(!reply(&mut sm, 1, 2, 1040, 1071));
        assert!(!reply(&mut sm, 0, 2, 1040, 1072) || sm.ticks[2].answered[0]);
        // A stale one answers nothing.
        assert!(!reply(&mut sm, 1, 4, 1080, 2500));
        let answered = |sm: &SbfdSessionState, slot: usize| {
            (1..=5)
                .filter(|&s| sm.ticks[s].answered[slot])
                .collect::<Vec<_>>()
        };
        assert_eq!((answered(&sm, 1), answered(&sm, 0)), (vec![2, 3], vec![2]));
        // Nor does a reply to a probe from before the path changed.
        sm.on_backup_path_changed_at(3_000 * MS, 5);
        reply(&mut sm, 1, 5, 1100, 1110);
        assert!(!sm.ticks[5].answered[1]);
    }

    #[test]
    fn sbfd_gap_estimates_are_the_last_eight_round_trips_and_lags() {
        let mut sm = session();
        let copy = |sm: &mut SbfdSessionState, leg: u8, seq: u64, rx_ms: u64| {
            let mut pkt = mk_reply(2, 1, 1, seq, ((1_000 + 20 * seq) * MS) as i64);
            pkt.return_leg = leg;
            sm.on_reply(&pkt, rx_ms * MS)
        };
        for seq in 1..=12 {
            sm.note_tick(seq, (1_000 + 20 * seq) * MS, true);
        }
        // The legacy copy first: no lag.
        copy(&mut sm, SBFD_LEG_LEGACY, 1, 1_070);
        copy(&mut sm, SBFD_LEG_BACKUP, 1, 1_080);
        assert_eq!(sm.lag_ns.iter().max(), Some(&0));
        // The legacy copy 30 ms behind; a second legacy copy is no new sample.
        copy(&mut sm, SBFD_LEG_BACKUP, 2, 1_050);
        copy(&mut sm, SBFD_LEG_LEGACY, 2, 1_080);
        copy(&mut sm, SBFD_LEG_LEGACY, 2, 1_090);
        assert_eq!(
            (sm.lag_count, sm.lag_ns.iter().max()),
            (2, Some(&(30 * MS)))
        );
        assert_eq!(sm.bk.rtt_range(), (10 * MS, 50 * MS));
        // Six more: both are still among the last eight round trips.
        for seq in 3..=7 {
            copy(
                &mut sm,
                SBFD_LEG_LEGACY,
                seq,
                1_000 + 20 * seq + if seq == 6 { 70 } else { 15 },
            );
        }
        assert_eq!(
            (sm.bk.rtt_range(), sm.lag_ns.iter().max()),
            ((10 * MS, 70 * MS), Some(&(30 * MS)))
        );
        // Eight in all push them out.
        for seq in 8..=10 {
            copy(&mut sm, SBFD_LEG_LEGACY, seq, 1_000 + 20 * seq + 15);
        }
        assert_eq!(sm.lag_ns.iter().max(), Some(&0));
        assert_eq!(sm.bk.rtt_range(), (15 * MS, 70 * MS));
        copy(&mut sm, SBFD_LEG_BACKUP, 11, 1_230);
        copy(&mut sm, SBFD_LEG_LEGACY, 11, 1_250);
        sm.on_backup_path_changed_at(3_000 * MS, 12);
        assert_eq!((sm.lag_ns, sm.bk.rtt_range()), ([0; 8], (0, 0)));
    }

    // The held verdict, driven tick by tick at 80 / 300 ms.

    /// Round trip in ms of the reply to `slot`'s probe of this tick; `None`: never answered.
    type Script = fn(u8, u64) -> Option<u64>;

    /// Ticks every 20 ms from 1020 ms (`tick 1`), evaluated every millisecond.
    struct Rig {
        sm: SbfdSessionState,
        script: Script,
        now_ms: u64,
        /// `(ms, late)` of every verdict returned.
        verdicts: Vec<(u64, bool)>,
        /// The same from `main_rule` on the same replies: the first.
        main: Option<u64>,
        reference: SbfdSessionState,
    }

    impl Rig {
        fn new(script: Script) -> Self {
            let sm =
                SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1_000 * MS);
            Self {
                reference: sm.clone(),
                sm,
                script,
                now_ms: 1_000,
                verdicts: Vec::new(),
                main: None,
            }
        }

        fn run(&mut self, to_ms: u64) -> &mut Self {
            while self.now_ms < to_ms {
                self.now_ms += 1;
                let now = self.now_ms;
                for slot in 0..2u8 {
                    for seq in 1..=(now - 1_000) / 20 {
                        let tx = 1_000 + 20 * seq;
                        if (self.script)(slot, seq).is_some_and(|rtt| tx + rtt == now) {
                            let pkt = mk_reply(2, 1, slot, seq, (tx * MS) as i64);
                            self.sm.on_reply(&pkt, now * MS);
                            self.reference.on_reply(&pkt, now * MS);
                        }
                    }
                }
                if now.is_multiple_of(20) && now > 1_000 {
                    let seq = (now - 1_000) / 20;
                    self.sm.note_tick(seq, now * MS, true);
                }
                if let Some(late) = self.sm.eval_failover_window(now * MS, 80 * MS, 300 * MS) {
                    self.verdicts.push((now, late));
                }
                if main_rule(&mut self.reference, now * MS, 80 * MS, 300 * MS).is_some() {
                    self.main.get_or_insert(now);
                }
            }
            self
        }

        fn first(&self) -> Option<u64> {
            self.verdicts.first().map(|v| v.0)
        }
    }

    /// Slot 0 dies after tick 5.
    fn cut(slot: u8, seq: u64) -> Option<u64> {
        (slot == 1 || seq <= 5).then_some(10)
    }

    /// Both slots silent over ticks 6..=20, slot 1's replies the faster after it.
    fn silence(slot: u8, seq: u64) -> Option<u64> {
        (!(6..=20).contains(&seq)).then_some(if slot == 0 { 30 } else { 10 })
    }

    /// Slot 0 loses ticks 6..=9 and answers again; too short for a window to hold a probe.
    fn blip(slot: u8, seq: u64) -> Option<u64> {
        (slot == 1 || !(6..=9).contains(&seq)).then_some(10)
    }

    #[test]
    fn sbfd_a_cut_is_failed_over_once_both_windows_hold_an_answered_probe() {
        let mut rig = Rig::new(cut);
        rig.run(1_600);
        let (main, first) = (rig.main.unwrap(), rig.first().unwrap());
        assert_eq!((main, first), (1_191, 1_230));
        // Decided: offered again on every evaluation, as `main` retries, and as long.
        assert_eq!(rig.verdicts.last(), Some(&(first + 300, false)));
        assert_eq!(
            rig.verdicts.len() as u64,
            rig.verdicts.last().unwrap().0 - first + 1
        );
    }

    #[test]
    fn sbfd_a_shared_silence_is_no_verdict_and_counts_once() {
        let mut rig = Rig::new(silence);
        rig.run(1_449);
        assert!(rig.main.is_some());
        // Blocked, not yet final: slot 0 has not answered.
        assert_eq!(
            (
                rig.first(),
                rig.sm.shared_silence_count,
                rig.sm.pending.is_some()
            ),
            (None, 0, true)
        );
        rig.run(2_000);
        assert_eq!(
            (
                rig.first(),
                rig.sm.shared_silence_count,
                rig.sm.pending.is_some()
            ),
            (None, 1, false)
        );
    }

    #[test]
    fn sbfd_a_block_is_revised_while_slot0_stays_silent() {
        // Slot 1 loses ticks 6..=20 as well, then answers, while slot 0 stays dead.
        let mut rig = Rig::new(|slot, seq| {
            if slot == 0 {
                (seq <= 5).then_some(10)
            } else {
                (!(6..=20).contains(&seq)).then_some(10)
            }
        });
        rig.run(1_431);
        assert!(rig.main.is_some());
        assert_eq!(rig.first(), None);
        rig.run(1_800);
        // Past `main`'s window, which does not cut a held verdict; the retries get their own.
        let (main, first) = (rig.main.unwrap(), rig.first().unwrap());
        assert!(first > main, "{main} {first}");
        assert_eq!(rig.sm.shared_silence_count, 0);
    }

    /// Slot 0 dies after tick 5. Slot 1, 150 ms round, loses ticks 8..=29: `main` judges on the
    /// reply to a probe sent before them, and window A stays confirmed.
    fn held(slot: u8, seq: u64) -> Option<u64> {
        if slot == 0 {
            (seq <= 5).then_some(10)
        } else {
            (seq <= 7 || seq >= 30).then_some(150)
        }
    }

    #[test]
    fn sbfd_a_held_verdict_outlasts_the_late_arm_window_while_slot1_lives() {
        // From tick 30 on slot 1 answers again, long after `main`'s window has closed.
        let mut rig = Rig::new(held);
        rig.run(1_900);
        // Slot 1 has its third reply, and `main` judges, at 1210 ms.
        assert_eq!(rig.main, Some(1_210));
        let first = rig.first().expect("verdict");
        assert!(first > 1_210 + 300, "{first}");
        // The window has moved with it: retries are still offered after it.
        assert!(rig.verdicts.len() > 100, "{}", rig.verdicts.len());
    }

    #[test]
    fn sbfd_a_verdict_is_given_after_slot0_answered_again_and_once() {
        let mut rig = Rig::new(blip);
        rig.run(3_600);
        // `main` judges at 1191; slot 0's answer to tick 10 arrives at 1210, and the gap closes
        // once the older probes have had the reordering grace.
        assert_eq!((rig.main, rig.first()), (Some(1_191), Some(1_240)));
        // Not taken and not refused: offered for as long as was left of `main`'s window.
        assert_eq!(
            (rig.verdicts.len(), rig.verdicts.last()),
            (301, Some(&(1_540, false)))
        );
        assert!(rig.sm.pending.is_none());
        // Refused: offered again for 2 s and slot 1's round trip, then dropped.
        let mut rig = Rig::new(blip);
        rig.run(1_240);
        rig.sm.note_refused();
        rig.run(3_600);
        assert_eq!(
            (rig.verdicts.len(), rig.verdicts.last()),
            (2_011, Some(&(3_250, false)))
        );
        assert!(rig.sm.pending.is_none());
        // Acted on: given once.
        let mut rig = Rig::new(blip);
        rig.run(1_240);
        assert_eq!(rig.verdicts.len(), 1);
        rig.sm.mark_failed_over();
        rig.run(3_600);
        assert_eq!(rig.verdicts.len(), 1);
    }

    #[test]
    fn sbfd_a_deferred_verdict_waits_for_a_live_slot1_and_ends_with_a_path_change() {
        for change in [false, true] {
            let mut rig = Rig::new(blip);
            rig.run(1_195);
            assert!(rig.sm.pending.is_some());
            if change {
                rig.sm.on_backup_path_changed_at(1_195 * MS, 9);
                rig.run(1_600);
            } else {
                // Slot 1 is not alive at this backup timeout when the gap closes.
                for ms in 1_196..=1_209 {
                    assert_eq!(
                        rig.sm.eval_failover_window(ms * MS, 80 * MS, 300 * MS),
                        None
                    );
                }
                let pkt = mk_reply(2, 1, 0, 10, (1_200 * MS) as i64);
                rig.sm.note_tick(10, 1_200 * MS, false);
                rig.sm.on_reply(&pkt, 1_210 * MS);
                assert_eq!(
                    rig.sm.eval_failover_window(1_600 * MS, 80 * MS, 300 * MS),
                    None
                );
                assert!(rig.sm.pending.is_some());
                continue;
            }
            assert_eq!(rig.first(), None);
        }
        for change_primary in [true, false] {
            let mut rig = Rig::new(blip);
            rig.run(1_195);
            if change_primary {
                rig.sm.on_primary_path_changed_at(1_195 * MS, 9);
            } else {
                rig.sm.remember();
            }
            assert!(rig.sm.pending.is_none());
        }
        // Suspended: slot 0 probes a path already remembered.
        let mut rig = Rig::new(blip);
        rig.run(1_195);
        rig.sm.failed = vec![rig.sm.pri_hops.clone()];
        rig.run(1_600);
        assert_eq!((rig.first(), rig.sm.pending.is_none()), (None, true));
    }

    #[test]
    fn sbfd_a_held_verdict_expires() {
        // Slot 1 never answers again: undecided for good.
        let mut rig = Rig::new(|slot, seq| held(slot, seq).filter(|_| seq < 30));
        rig.run(1_210 + 2_150);
        assert!(rig.sm.pending.is_some(), "2 s and slot 1's round trip");
        rig.run(1_210 + 2_151);
        assert!(rig.sm.pending.is_none());
        // The same silence of slot 0 is not judged again.
        rig.run(5_000);
        assert_eq!((rig.first(), rig.sm.pending.is_none()), (None, true));
    }

    #[test]
    fn sbfd_a_new_death_is_judged_after_the_held_verdict_ends() {
        // A shared silence, slot 0 back for two ticks, then a cut.
        let mut rig = Rig::new(|slot, seq| {
            if slot == 0 {
                (!(6..=20).contains(&seq) && seq <= 22).then_some(30)
            } else {
                (!(6..=20).contains(&seq)).then_some(10)
            }
        });
        rig.run(2_500);
        assert_eq!(rig.sm.shared_silence_count, 1);
        assert!(rig.first().is_some_and(|t| t > 1_470), "{:?}", rig.first());
    }

    #[test]
    fn sbfd_a_silence_after_a_dropped_verdict_gets_its_own_window() {
        for (after_seq, window) in [(5, None), (7, Some(9))] {
            let mut sm = session();
            sm.pri.last_seq = 7;
            sm.pri_dead_since_ns = Some(9);
            sm.pending = Some(Pending {
                after_seq,
                ..Pending::default()
            });
            sm.drop_pending();
            assert_eq!((sm.pending.is_none(), sm.pri_dead_since_ns), (true, window));
        }
    }

    /// A verdict still held from an earlier silence is decided before the current one is judged.
    #[test]
    fn sbfd_one_verdict_is_held_at_a_time() {
        let mut rig = Rig::new(cut);
        rig.run(1_200);
        // Held since a silence after tick 3, of which tick 4 alone was lost.
        rig.sm.ticks[4].answered[0] = false;
        rig.sm.pending = Some(Pending {
            since_ns: 1_150 * MS,
            after_seq: 3,
            late: true,
            open_seen: true,
            ..Pending::default()
        });
        assert_eq!(
            rig.sm.eval_failover_window(1_201 * MS, 80 * MS, 300 * MS),
            Some(true)
        );
        // Still the old one until it is acted on.
        assert_eq!(rig.sm.pending.map(|p| p.after_seq), Some(3));
        rig.sm.mark_failed_over();
        assert!(rig.sm.pending.is_none());
    }

    #[test]
    fn sbfd_the_worker_wakes_for_a_held_verdict() {
        let mut rig = Rig::new(silence);
        rig.run(1_449);
        rig.sm.pri_dead_since_ns = Some(0);
        let wake = rig
            .sm
            .next_eval_wake_ns(1_449 * MS, 80 * MS, 300 * MS, u64::MAX, 0, 0);
        assert_eq!(wake, Some(1_454 * MS));
        rig.sm.pending = None;
        assert_eq!(
            rig.sm
                .next_eval_wake_ns(1_449 * MS, 80 * MS, 300 * MS, u64::MAX, 0, 0),
            None
        );
    }

    // Reviewers' timelines.

    /// Policies whose backup-marked return is far slower than the legacy one.
    const SLOW_MARKED: [Net; 5] = [
        Net::reciprocal(10, 40, 10, 10, 80),
        Net::reciprocal(30, 30, 30, 30, 120),
        Net::reciprocal(10, 30, 10, 10, 100),
        Net::reciprocal(10, 10, 10, 10, 80),
        Net::reciprocal(10, 10, 10, 10, 200),
    ];

    #[test]
    fn sim_c1_a_two_way_cut_that_leaves_only_a_slow_marked_copy_is_never_lost() {
        let mut broken = std::collections::BTreeMap::new();
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for (n, net) in SLOW_MARKED.into_iter().enumerate() {
                for len in (70..=325).step_by(5) {
                    for phase in 0..100 {
                        let a = WARM_UP + phase;
                        let out = simulate(
                            t,
                            net,
                            &[Fault::PrimaryBothOut(a, a + len)],
                            a + len + 1_200,
                            0,
                            0,
                        );
                        if out.main.is_some() {
                            let row = broken.entry((t.pri, n)).or_insert([0u32; 2]);
                            row[0] += 1;
                            row[1] += u32::from(out.new.is_none());
                        }
                    }
                }
            }
        }
        eprintln!(
            "slow marked leg, out both ways, (main, lost) by (primary timeout, net): {broken:?}"
        );
        assert!(broken.values().all(|r| r[1] == 0), "lost: {broken:?}");
    }

    #[test]
    fn sim_c5_a_refusing_gate_never_gives_a_verdict_main_does_not() {
        let (mut runs, mut without_main, mut lost) = (0u32, 0u32, 0u32);
        for net in [
            Net::plain(10, 150, 10),
            Net::plain(10, 30, 10),
            Net::plain(30, 250, 30),
            Net::plain(95, 10, 40),
        ] {
            for len in [100, 120] {
                for open in [60, 80, 100, 110, 130, 150, 200, 250] {
                    for phase in 0..100 {
                        let a = WARM_UP + phase;
                        let faults = [
                            Fault::PrimaryOut(a, a + len),
                            Fault::GateRefusesUntil(a + open),
                        ];
                        let out = simulate(DEFAULT_TIMERS, net, &faults, a + 1_500, 0, 0);
                        runs += 1;
                        without_main += u32::from(out.new.is_some() && out.main.is_none());
                        lost += u32::from(out.new.is_none() && out.main.is_some());
                    }
                }
            }
        }
        eprintln!("refusing gate: {runs} runs, without main {without_main}, lost {lost}");
        assert_eq!((without_main, lost), (0, 0));
    }

    #[test]
    fn sim_c2_a_gate_that_closes_after_the_verdict_fell_due_loses_nothing() {
        let (mut by_main, mut lost) = (0u32, 0u32);
        for net in [
            Net::plain(10, 150, 10),
            Net::plain(10, 30, 10),
            Net::plain(30, 250, 30),
            Net::plain(95, 10, 40),
        ] {
            for shut in [110, 130, 160] {
                for phase in 0..100 {
                    let a = WARM_UP + phase;
                    let faults = [
                        Fault::PrimaryOut(a, a + 100),
                        Fault::GateRefuses(a + shut, a + shut + 300),
                    ];
                    let out = simulate(DEFAULT_TIMERS, net, &faults, a + 1_500, 0, 0);
                    by_main += u32::from(out.main.is_some());
                    lost += u32::from(out.main.is_some() && out.new.is_none());
                }
            }
        }
        eprintln!("gate closing later: main {by_main}, lost {lost}");
        assert_eq!(lost, 0);
    }

    #[test]
    fn sim_c4_a_stalled_reflector_with_return_jitter_is_no_verdict() {
        let mut broken = std::collections::BTreeMap::new();
        let (mut runs, mut by_main) = (0u32, 0u32);
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for (n, net) in NETS.into_iter().enumerate() {
                for jitter in [1, 2, 5, 10, 25] {
                    for phase in 0..300 {
                        let a = WARM_UP + phase % 100;
                        let faults = [Fault::Stall(a, a + t.pri + 70), Fault::ReturnJitter(jitter)];
                        let out = simulate(t, net, &faults, a + t.pri + 900, 0, phase * 31 + 1);
                        runs += 1;
                        by_main += u32::from(out.main.is_some());
                        if out.new.is_some() {
                            broken
                                .entry((t.pri, jitter, n))
                                .or_insert((0u32, phase, out.at_verdict))
                                .0 += 1;
                        }
                    }
                }
            }
        }
        eprintln!("C4 with jitter: {runs} stalls, main failed over in {by_main}");
        assert!(
            broken.is_empty(),
            "verdicts by (primary timeout, jitter, net): {broken:#?}"
        );
    }

    #[test]
    fn sim_c2_a_dead_primary_is_failed_over_at_seventy_percent_backup_loss() {
        for net in [Net::plain(10, 450, 10), Net::plain(10, 150, 10)] {
            let (mut by_main, mut lost, mut first) = (0u32, 0u32, None);
            for phase in 0..4_000 {
                let a = WARM_UP + phase % 100;
                let out = simulate(
                    DEFAULT_TIMERS,
                    net,
                    &[Fault::PrimaryForward(a)],
                    a + 8_000,
                    70,
                    phase * 7919 + 13,
                );
                by_main += u32::from(out.main.is_some());
                if out.main.is_some() && out.new.is_none() {
                    lost += 1;
                    first.get_or_insert(phase);
                }
            }
            eprintln!("70 % backup loss, dead primary, {net:?}: main {by_main}, lost {lost} (first {first:?})");
            assert_eq!(lost, 0, "{net:?}");
        }
    }

    #[test]
    fn sim_c2_a_dead_primary_is_failed_over_at_short_probe_intervals() {
        let mut lost = Vec::new();
        for (iv, pri, rtt) in [
            (1, 10, 300),
            (2, 20, 560),
            (3, 10, 800),
            (1, 10, 150),
            (5, 15, 900),
            (20, 80, 900),
        ] {
            let t = Timers {
                iv,
                pri,
                bk: (15 * iv).max(3 * pri),
            };
            let net = Net::plain(rtt / 2, rtt / 2, rtt / 2);
            let out = simulate(t, net, &[Fault::PrimaryForward(3_000)], 9_000, 0, 0);
            eprintln!(
                "interval {iv} ms, round trip {rtt} ms: main {:?}, the rule {:?}",
                out.main.map(|n| n / MS - SIM_START),
                out.new.map(|n| n / MS - SIM_START)
            );
            assert!(out.main.is_some());
            if out.new.is_none() {
                lost.push((iv, pri, rtt));
            }
        }
        assert!(lost.is_empty(), "lost: {lost:?}");
    }

    #[test]
    fn sbfd_the_late_arm_window_is_never_moved_into_the_future() {
        let mut rig = Rig::new(cut);
        rig.run(1_400);
        // The window re-opened after the verdict fell due, and slot 1 has now shown its evidence.
        rig.sm.pending = Some(Pending {
            since_ns: 1_000 * MS,
            ..rig.sm.pending.unwrap()
        });
        if let Some(p) = rig.sm.pending.as_mut() {
            p.go = false;
        }
        rig.sm.pri_dead_since_ns = Some(1_350 * MS);
        assert!(rig
            .sm
            .eval_failover_window(1_401 * MS, 80 * MS, 300 * MS)
            .is_some());
        assert!(
            rig.sm.pri_dead_since_ns.is_some_and(|t| t <= 1_401 * MS),
            "{:?}",
            rig.sm.pri_dead_since_ns
        );
    }

    /// The backup slot moves to another path while a verdict is held and the episode has used its
    /// one re-open: the primary, still silent, is left on the word of the new path.
    #[test]
    fn sbfd_a_backup_rebind_during_a_held_verdict_does_not_keep_a_dead_primary() {
        // Slot 0 dies after tick 5; slot 1 takes 150 ms.
        let mut rig = Rig::new(|slot, seq| {
            if slot == 0 {
                (seq <= 5).then_some(10)
            } else {
                Some(150)
            }
        });
        while rig.sm.pending.is_none() {
            let next = rig.now_ms + 1;
            rig.run(next);
            assert!(next < 1_600);
        }
        assert!(rig.first().is_none());
        rig.sm.late_reopen_used = true;
        let now = rig.now_ms;
        rig.sm
            .on_backup_path_changed_at(now * MS, rig.sm.bk.last_seq);
        rig.run(now + 2_000);
        assert!(rig.first().is_some());
    }

    /// What happens to a session besides a fault of the primary, `from` ms into the run.
    type Disturbance = (&'static str, fn(u64) -> Vec<Fault>);

    const DISTURBANCES: [Disturbance; 9] = [
        ("backup rebound", |a| vec![Fault::RebindBackup(a + 150)]),
        ("primary rebound", |a| vec![Fault::RebindPrimary(a + 150)]),
        ("backup out, re-arming", |a| {
            vec![Fault::BackupOut(a - 100, a + 500)]
        }),
        ("backup out mid-fault", |a| {
            vec![Fault::BackupOut(a + 100, a + 500)]
        }),
        ("worker stalled", |a| {
            vec![Fault::WorkerStall(a + 90, a + 200)]
        }),
        ("gate stale", |a| vec![Fault::GateRefuses(a + 100, a + 400)]),
        ("gate frozen", |a| vec![Fault::GateFrozen(a + 100, a + 400)]),
        ("gate frozen early", |a| {
            vec![Fault::GateFrozen(a - 100, a + 180)]
        }),
        ("install fails", |a| {
            vec![Fault::InstallFails(a + 120, a + 420)]
        }),
    ];

    /// Path changes, late arms, worker stalls and back-off around the faults of the primary: never
    /// before `main`, nor without it (asserted by `simulate`).
    #[test]
    fn sim_c5_never_without_main_through_disturbances() {
        let mut rows = std::collections::BTreeMap::new();
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for net in NETS {
                for f in PRIMARY_FAULTS {
                    if f.0.contains("both ways") && net.ret[2].is_none() {
                        continue;
                    }
                    for (name, disturb) in DISTURBANCES {
                        for phase in (0..100).step_by(7) {
                            let a = WARM_UP + phase;
                            let mut faults = vec![(f.1)(a)];
                            faults.extend(disturb(a));
                            let out = simulate(t, net, &faults, a + f.2, 0, phase);
                            let row = rows.entry(name).or_insert([0u32; 3]);
                            row[0] += u32::from(out.main.is_some());
                            row[1] += u32::from(out.main.is_some() && out.new.is_none());
                            row[2] += u32::from(out.main.is_some() && out.new.is_none() && f.3);
                        }
                    }
                }
            }
        }
        for (name, [by_main, lost, dead]) in &rows {
            eprintln!(
                "C5, {name}: main {by_main}, lost {lost}, of those with a dead primary {dead}"
            );
        }
        // A rebind ends the episode: the spec's verdict is about the paths it fell due on.
        assert!(
            rows.iter()
                .all(|(name, r)| name.ends_with("rebound") || r[2] == 0),
            "a dead primary not failed over"
        );
    }

    /// Backup paths far longer than any in the grid: nothing is lost, and the verdict comes about a
    /// backup round trip after `main`'s.
    #[test]
    fn sim_c1_long_backup_paths_lose_nothing_and_are_later_by_up_to_a_round_trip() {
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for fwd1 in [300, 600, 950] {
                let net = Net::plain(10, fwd1, 10);
                let (mut by_main, mut lost, mut worst) = (0, 0, 0);
                for f in PRIMARY_FAULTS {
                    if f.0.contains("both ways") {
                        continue;
                    }
                    for phase in 0..100 {
                        let a = WARM_UP + 1_200 + phase;
                        let out = simulate(t, net, &[(f.1)(a)], a + f.2 + 1_000, 0, phase);
                        let Some(main) = out.main else { continue };
                        by_main += 1;
                        match out.new {
                            Some(new) => worst = worst.max((new - main) / MS),
                            None => lost += 1,
                        }
                    }
                }
                eprintln!("long backup, primary timeout {}, slot-1 round trip {} ms: main {by_main}, lost {lost}, at most {worst} ms later", t.pri, fwd1 + 10);
                assert_eq!(lost, 0);
                assert!(worst <= fwd1 + 10 + 100, "{worst}");
            }
        }
    }

    #[test]
    fn sbfd_a_session_remembers_ticks_over_the_span_at_any_interval() {
        for (interval, ticks) in [(1, 4_000), (10, 400), (20, SBFD_TICKS), (100, SBFD_TICKS)] {
            let sm = session().with_probe_interval(interval);
            assert_eq!(
                (sm.tick_ns, sm.ticks.len()),
                (interval * MS, ticks),
                "{interval} ms"
            );
        }
    }

    #[test]
    fn sbfd_record_tick_counts_the_send_and_remembers_the_tick() {
        let mut sm = session();
        sm.record_tick(7, 140 * MS, true, &Ok(()));
        assert_eq!(
            (
                sm.na_sent,
                sm.ticks[7].seq,
                sm.ticks[7].tx_ns,
                sm.ticks[7].bk_sent
            ),
            (1, 7, 140 * MS, true)
        );
    }

    /// An install that keeps failing: once slot 0 has answered again the verdict is not retried,
    /// as `main` does not retry its own.
    #[test]
    fn sim_c5_a_failed_install_is_not_retried_once_slot0_is_back() {
        let mut broken = std::collections::BTreeMap::new();
        for net in [Net::plain(10, 150, 10), Net::plain(10, 30, 10)] {
            for failing in [600, 2_000] {
                for phase in 0..100 {
                    let a = WARM_UP + phase;
                    let faults = [
                        Fault::PrimaryOut(a, a + 100),
                        Fault::InstallFails(a, a + failing),
                    ];
                    let out = simulate(DEFAULT_TIMERS, net, &faults, a + failing + 1_500, 0, 0);
                    if let (Some(new), None) = (out.new, out.main) {
                        let at = new / MS - SIM_START - a;
                        broken
                            .entry((net.fwd, failing))
                            .or_insert((0u32, phase, at))
                            .0 += 1;
                    }
                }
            }
        }
        assert!(
            broken.is_empty(),
            "installed where main never did, by (forward delays, failing for): {broken:?}"
        );
    }

    /// An install that fails for longer than the pending limit does not abandon a primary that is
    /// still dead: the switch comes within the back-off cap once installs work again.
    #[test]
    fn sim_a_primary_still_dead_is_switched_once_installs_work_again() {
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for net in [Net::plain(10, 150, 10), Net::plain(10, 30, 10)] {
                for phase in (0..100).step_by(7) {
                    let a = WARM_UP + phase;
                    let faults = [Fault::PrimaryForward(a), Fault::InstallFails(a, a + 3_000)];
                    let out = simulate(t, net, &faults, a + 6_000, 0, phase);
                    let new = out.new.map(|n| n / MS - SIM_START - a);
                    assert!(
                        new.is_some_and(|n| (3_000..=4_100).contains(&n)),
                        "{t:?} {net:?} phase {phase}: {new:?}"
                    );
                    // Slot 0 never answers, so the back-off keeps growing up to the cap.
                    let waits: Vec<u64> = out.failed_installs.iter().map(|f| f.1 / MS).collect();
                    let doubled = [1, 2, 4].map(|n| (2 * t.pri * n).min(1_000));
                    assert!(
                        waits.starts_with(&doubled) && waits[3..].iter().all(|&w| w == 1_000),
                        "{t:?} {net:?} phase {phase}: {waits:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn sim_a_failed_verdict_waits_for_slot0_after_both_slots_were_silent() {
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            // Slot 1's round trip is the shorter one, so its replies are back first.
            for net in [Net::plain(100, 10, 100), Net::plain(60, 10, 60)] {
                for phase in (0..100).step_by(7) {
                    let a = WARM_UP + phase;
                    let faults = [
                        Fault::PrimaryOut(a, a + 3_000),
                        Fault::InstallFails(a, a + 2_500),
                        Fault::HeadendIngress(a + 1_500, a + 5_000),
                    ];
                    let out = simulate(t, net, &faults, a + 7_000, 0, phase);
                    let new = out.new.map(|n| n / MS - SIM_START - a);
                    assert_eq!(new, None, "{t:?} {net:?} phase {phase}");

                    // A primary that did not heal is still left.
                    let faults = [
                        Fault::PrimaryForward(a),
                        Fault::InstallFails(a, a + 2_500),
                        Fault::HeadendIngress(a + 1_500, a + 5_000),
                    ];
                    let out = simulate(t, net, &faults, a + 7_000, 0, phase);
                    let new = out.new.map(|n| n / MS - SIM_START - a);
                    assert!(
                        new.is_some_and(|n| (5_000..=6_000).contains(&n)),
                        "{t:?} {net:?} phase {phase}: {new:?}"
                    );
                }
            }
        }
    }

    /// Installs that failed in an outage the primary healed from do not slow the retry of the
    /// next one.
    #[test]
    fn sim_a_later_outage_starts_its_install_backoff_over() {
        for t in [DEFAULT_TIMERS, LAB_TIMERS] {
            for net in [Net::plain(10, 150, 10), Net::plain(10, 30, 10)] {
                for phase in (0..100).step_by(7) {
                    let a = WARM_UP + phase;
                    let b = a + 8_000;
                    let switch_ms = |faults: &[Fault]| {
                        let out = simulate(t, net, faults, b + 4_000, 0, phase);
                        out.new.map(|n| n / MS - SIM_START - b)
                    };
                    // One install of the second outage fails, the one at its first offer.
                    let second = [
                        Fault::PrimaryForward(b),
                        Fault::InstallFails(b, b + t.pri + 200),
                    ];
                    let alone = switch_ms(&second).expect("switched");
                    let after_another = switch_ms(&[
                        Fault::PrimaryOut(a, a + 3_000),
                        Fault::InstallFails(a, a + 3_000),
                        second[0],
                        second[1],
                    ])
                    .expect("switched");
                    assert!(
                        after_another < alone + 2 * t.pri,
                        "{t:?} {net:?} phase {phase}: {after_another} against {alone}"
                    );
                }
            }
        }
    }

    /// The primary answers between two outages, and the second one starts while the back-off the
    /// first one's failed installs reached would still run: it is judged and retried as one alone.
    #[test]
    fn sim_an_outage_inside_the_old_backoff_is_not_held_back() {
        // The first outage lasts past its fourth failed install, whose back-off is the cap.
        for (t, first) in [(DEFAULT_TIMERS, 1_500), (LAB_TIMERS, 2_700)] {
            for net in [Net::plain(10, 150, 10), Net::plain(10, 30, 10)] {
                for phase in (0..100).step_by(7) {
                    let a = WARM_UP + phase;
                    let b = a + first + 200;
                    let from = (SIM_START + b) * MS;
                    // One install of the second outage fails, the one at its first offer.
                    let second = [
                        Fault::PrimaryForward(b),
                        Fault::InstallFails(b, b + t.pri + 200),
                    ];
                    // The first failed install of the second outage as `(ns after `b`, back-off)`.
                    let run = |faults: &[Fault]| {
                        let out = simulate(t, net, faults, b + 4_000, 0, phase);
                        let (old, new) = out
                            .failed_installs
                            .iter()
                            .copied()
                            .partition::<Vec<_>, _>(|f| f.0 < from);
                        let first_new = new.first().map(|f| (f.0 - from, f.1));
                        (old, first_new, out.new.expect("switched") - from)
                    };
                    let (_, alone, alone_switched) = run(&second);
                    let (old, after, switched) = run(&[
                        Fault::PrimaryOut(a, a + first),
                        Fault::InstallFails(a, a + first),
                        second[0],
                        second[1],
                    ]);
                    let what = format!("{t:?} {net:?} phase {phase}");
                    let (alone_tried, alone_wait) = alone.expect("one install fails");
                    let &(at, capped) = old.last().expect("installs failed in the first outage");
                    assert_eq!(capped, 1_000 * MS, "{what}");
                    assert!(at + capped > from + alone_tried, "{what}: no back-off left");
                    // Detection: the verdict is offered, and installed, as early as alone.
                    assert!(
                        switched <= alone_switched + t.iv * MS,
                        "{what}: switched {} ms after the fault, alone {} ms",
                        switched / MS,
                        alone_switched / MS
                    );
                    // And its first failed install backs off as a first one.
                    let (tried, wait) = after.expect("one install fails");
                    assert!(tried <= alone_tried + t.iv * MS, "{what}");
                    assert_eq!(
                        (wait, alone_wait),
                        (2 * t.pri * MS, 2 * t.pri * MS),
                        "{what}"
                    );
                }
            }
        }
    }

    #[test]
    fn sbfd_install_backoff_doubles_up_to_a_cap() {
        let ms = |n, pri| sbfd_install_backoff_ns(n, pri * MS) / MS;
        assert_eq!(
            [1, 2, 3, 4, 5].map(|n| ms(n, 80)),
            [160, 320, 640, 1_000, 1_000]
        );
        assert_eq!([1, 2, 3].map(|n| ms(n, 200)), [400, 800, 1_000]);
        // A primary timeout beyond the cap keeps its own pace.
        assert_eq!([1, 2].map(|n| ms(n, 900)), [1_800, 1_800]);
        assert_eq!(ms(u32::MAX, 80), 1_000);
        assert_eq!(sbfd_install_backoff_ns(u32::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn sbfd_install_failures_are_counted_per_path_generation_and_logged_sparingly() {
        let (pri, s) = (80 * MS, 1_000 * MS);
        let mut r = SbfdInstallRetry::default();
        assert_eq!(r.failed((1, 1), 7, s, pri), (160 * MS, true));
        assert_eq!(r.failed((1, 1), 7, 2 * s, pri), (320 * MS, false));
        assert_eq!(r.failed((1, 1), 7, 10 * s, pri), (640 * MS, false));
        assert_eq!(r.failed((1, 1), 7, 11 * s, pri), (s, true));
        assert!(!r.rebound((1, 1)));
        // A new path starts over, without logging any faster.
        assert!(r.rebound((2, 1)));
        assert!(!r.rebound((2, 1)));
        assert_eq!(r.failed((2, 1), 7, 12 * s, pri), (160 * MS, false));
        r.succeeded();
        assert!(!r.rebound((3, 1)));
        assert_eq!(r.failed((3, 1), 7, 13 * s, pri), (160 * MS, true));
        // A verdict given up without an install ends the run, but not the log rate limit.
        assert_eq!(r.failed((3, 1), 7, 14 * s, pri), (320 * MS, false));
        r.lapsed();
        assert_eq!(r.failed((3, 1), 7, 15 * s, pri), (160 * MS, false));

        // The back-off holds while slot 0 has not answered past the failed verdict.
        let mut until = 16 * s;
        assert!(r.backing_off(&mut until, (3, 1), 7, 15 * s));
        assert_eq!(until, 16 * s);
        // An answer ends it and the run, again without logging any faster.
        assert!(!r.backing_off(&mut until, (3, 1), 8, 15 * s));
        assert_eq!(until, 0);
        assert_eq!(r.failed((3, 1), 8, 16 * s, pri), (160 * MS, false));
        // So does a new path.
        until = 17 * s;
        assert!(!r.backing_off(&mut until, (4, 1), 8, 16 * s));
        // With no failed install counted, another back-off is left to run out.
        until = 17 * s;
        assert!(r.backing_off(&mut until, (4, 1), 9, 16 * s));
        assert!(!r.backing_off(&mut until, (4, 1), 9, 17 * s));
    }

    /// A decided verdict is offered again only while slot 1 is alive.
    #[test]
    fn sbfd_a_decided_verdict_is_not_offered_over_a_silent_slot1() {
        // Slot 0 dies after tick 5, slot 1 after tick 15.
        let mut rig = Rig::new(|slot, seq| (seq <= if slot == 0 { 5 } else { 15 }).then_some(10));
        rig.run(1_232);
        assert!(rig.first().is_some());
        rig.sm.note_refused();
        assert_eq!(
            rig.sm.eval_failover_window(1_233 * MS, 80 * MS, 300 * MS),
            Some(false)
        );
        // Past the backup timeout from slot 1's last reply, with the late-arm window restarted.
        rig.sm.hold_verdict(1_600 * MS);
        assert_eq!(
            rig.sm.eval_failover_window(1_700 * MS, 80 * MS, 300 * MS),
            None
        );
    }
}
