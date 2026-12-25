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
/// Minimum grace for a primary reply that is already in flight after a backup proof. The effective
/// grace is scaled by the probe interval at evaluation time.
pub const SBFD_PRIMARY_PROOF_GRACE_NS: u64 = 30_000_000; // 30 ms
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
const SBFD_PRIMARY_PROBE_HISTORY: usize = 8;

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
    /// Recent primary probe transmit timestamps. These bound the reply that could still be in
    /// flight when the primary evidence window opens.
    pri_probe_txs: [u64; SBFD_PRIMARY_PROBE_HISTORY],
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
    /// First backup reply whose probe was sent after the primary's timeout in this death episode.
    /// Its arrival starts a short grace period for a primary reply that was already in flight.
    bk_proof_rx_ns: Option<u64>,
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
    pub reply_first_leg_legacy: u64,
    pub reply_first_leg_primary: u64,
    pub reply_first_leg_backup: u64,
    both_dead_active: bool,
}

impl SbfdSessionState {
    pub fn new(my_id: NodeId, peer_id: NodeId, now_ns: u64) -> Self {
        Self {
            my_id,
            peer_id,
            armed_ns: now_ns,
            pri: SbfdSlotState::default(),
            bk: SbfdSlotState::default(),
            pri_probe_txs: [0; SBFD_PRIMARY_PROBE_HISTORY],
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
            bk_proof_rx_ns: None,
            failover_count: 0,
            late_arm_failover_count: 0,
            both_slots_dead_count: 0,
            quiet_floor_ns: 0,
            observed_ns: None,
            installs_unacked: 0,
            bk_legacy_rx_ns: 0,
            na_since_ns: None,
            na_sent: 0,
            reply_first_leg_legacy: 0,
            reply_first_leg_primary: 0,
            reply_first_leg_backup: 0,
            both_dead_active: false,
        }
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
        self.pri_probe_txs = [0; SBFD_PRIMARY_PROBE_HISTORY];
        self.armed_ns = now_ns;
        self.pri_healthy_since_ns = None;
        self.clear_pri_dead_episode();
        self.both_dead_active = false;
        self.reset_never_armed();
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

    /// The worker was stalled: what went unheard meanwhile says nothing about a path.
    pub fn on_stall(&mut self, now_ns: u64) {
        self.quiet_floor_ns = now_ns;
        self.reset_never_armed();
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

    /// Whether this tick probes slot 1: every fifth tick, and every tick while it is re-arming
    /// (PR 3b R3) or a verdict may be near. `legacy` is the fault-injection v0.6.0 cadence.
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
                && (self.bk.rx_count < SBFD_MIN_ARM_REPLIES
                    || self.pri_overdue(now_ns, interval_ns, pri_timeout_ns, bk_timeout_ns)))
    }

    /// One evaluation by the worker: recovery, rotation of the remembered paths, the both-dead
    /// counter and the verdict. Returns the primary deadline it was made at and a due verdict as
    /// `(late arm, never armed)`. `legacy` and `need_return_proof == false` are fault injection.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn evaluate(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        last_eval_deadline_ns: &mut u64,
        legacy: bool,
        need_return_proof: bool,
    ) -> (u64, Option<(bool, bool)>) {
        self.evaluate_with_interval(
            now_ns,
            pri_timeout_ns,
            bk_timeout_ns,
            20_000_000,
            last_eval_deadline_ns,
            legacy,
            need_return_proof,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_with_interval(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        interval_ns: u64,
        last_eval_deadline_ns: &mut u64,
        legacy: bool,
        need_return_proof: bool,
    ) -> (u64, Option<(bool, bool)>) {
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
            self.eval_failover_and_latch_with_interval(
                now_ns,
                pri_timeout_ns,
                bk_timeout_ns,
                interval_ns,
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
        self.bk_proof_rx_ns = None;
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
        self.bk_proof_rx_ns = None;
        self.both_dead_active = false;
        self.bk_legacy_rx_ns = 0;
        self.reset_never_armed();
    }

    /// Validates source node, strict sequence monotonicity (tolerating up to 2 extra multi-path
    /// copies with identical `(seq, tx_mono_raw_ns)` on slot 1 without counting `replay_drops`,
    /// `PR 3b` R1), and echo freshness (Mythos M3).
    pub fn on_reply(&mut self, pkt: &SbfdPacket, now_ns: u64) -> bool {
        if !pkt.is_reply || pkt.dst != self.my_id || pkt.src != self.peer_id {
            return false;
        }
        let is_bk = pkt.path_slot == 1;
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
        slot.last_rx_ns = slot.last_rx_ns.max(now_ns);
        slot.rx_count += 1;
        // Guard against backward clamp underflow (Mythos 6.2 P2-2).
        slot.rtt_ms = now_ns.saturating_sub(tx) as f64 / 1_000_000.0;
        if pkt.path_slot == 0 {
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
        true
    }

    /// Returns true strictly once on primary death while backup is confirmed alive.
    /// P0-5: Supports independent primary and backup timeouts (e.g., 60 ms / 300 ms).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn should_failover(&self, now_ns: u64, pri_timeout_ns: u64, bk_timeout_ns: u64) -> bool {
        !self.suspended()
            && self.pri.is_dead(now_ns, self.armed_ns, pri_timeout_ns)
            && self.bk.is_alive(now_ns, bk_timeout_ns)
    }

    /// Bounded late-arm failover evaluation (`PR 3b` R2).
    /// Slot 1 vouches only with a reply received a primary timeout or more after slot 0's last one:
    /// replies that stop together with slot 0's are a stopped peer or a dead return, not a dead path.
    /// While primary is dead-armed and not [`Self::suspended`], evaluates `should_failover` across
    /// `[pri_dead_since_ns, pri_dead_since_ns + bk_timeout_ns]`. Returns `Some(is_late_arm)` when
    /// failover should trigger (`is_late_arm == true` when backup finished arming after primary died).
    /// After that window closes, a backup that went down and then collects `SBFD_MIN_ARM_REPLIES`
    /// further replies re-opens one more window of the same length.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn eval_failover_window(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
    ) -> Option<bool> {
        self.eval_failover_window_impl(now_ns, pri_timeout_ns, bk_timeout_ns, 20_000_000, false)
    }

    pub fn eval_failover_window_with_interval(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        interval_ns: u64,
    ) -> Option<bool> {
        self.eval_failover_window_impl(now_ns, pri_timeout_ns, bk_timeout_ns, interval_ns, true)
    }

    fn eval_failover_window_impl(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        interval_ns: u64,
        apply_late_arm_grace: bool,
    ) -> Option<bool> {
        if self.suspended() {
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
            self.bk_proof_rx_ns = None;
            // A mark that followed `rx_count` while arming would demand extra replies.
            if self.bk.last_rx_ns == 0 || now_ns.saturating_sub(self.bk.last_rx_ns) > bk_timeout_ns
            {
                self.bk_down_rx_mark = Some(self.bk.rx_count);
            } else {
                self.bk_down_rx_mark.get_or_insert(0);
            }
        }
        let window_ns = self.failover_window_ns(pri_timeout_ns, bk_timeout_ns, interval_ns);
        if now_ns.saturating_sub(dead_since) > window_ns {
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
        // A backup reply that was sent before the primary expired can be an in-flight reply from
        // before a local egress outage. It proves that the backup path worked then, but says
        // nothing about the current event. Use the echoed transmit timestamp to require current
        // evidence. Once such evidence arrives, give a primary reply already in flight a bounded
        // chance to arrive before committing to the failover.
        let primary_expiry_ns = self.pri.last_rx_ns.saturating_add(pri_timeout_ns);
        let backup_probe_tx_ns = u64::try_from(self.bk.last_tx_ns).ok();
        if backup_probe_tx_ns.is_none_or(|tx| tx < primary_expiry_ns) {
            self.bk_proof_rx_ns = None;
            return None;
        }
        let proof_rx_ns = *self.bk_proof_rx_ns.get_or_insert(self.bk.last_rx_ns);
        let grace_deadline_ns =
            self.primary_proof_deadline_ns(primary_expiry_ns, proof_rx_ns, interval_ns);
        if (apply_late_arm_grace || !self.pri_dead_bk_was_unarmed) && now_ns < grace_deadline_ns {
            return None;
        }
        self.bk_down_rx_mark = None;
        Some(self.pri_dead_bk_was_unarmed)
    }

    /// Returns true when primary is dead and we are still within the bounded late-arm window.
    #[inline]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn in_late_arm_window(&self, now_ns: u64, bk_timeout_ns: u64) -> bool {
        self.in_late_arm_window_with_interval(now_ns, 80_000_000, bk_timeout_ns, 20_000_000)
    }

    pub fn in_late_arm_window_with_interval(
        &self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        interval_ns: u64,
    ) -> bool {
        !self.suspended()
            && self.pri_dead_since_ns.is_some_and(|t0| {
                now_ns.saturating_sub(t0)
                    <= self.failover_window_ns(pri_timeout_ns, bk_timeout_ns, interval_ns)
            })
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
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn next_eval_wake_ns(
        &self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        last_eval_deadline_ns: u64,
        not_before_ns: u64,
        backoff_until_ns: u64,
    ) -> Option<u64> {
        self.next_eval_wake_ns_with_interval(
            now_ns,
            pri_timeout_ns,
            bk_timeout_ns,
            20_000_000,
            last_eval_deadline_ns,
            not_before_ns,
            backoff_until_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn next_eval_wake_ns_with_interval(
        &self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        interval_ns: u64,
        last_eval_deadline_ns: u64,
        not_before_ns: u64,
        backoff_until_ns: u64,
    ) -> Option<u64> {
        if self.in_late_arm_window_with_interval(now_ns, pri_timeout_ns, bk_timeout_ns, interval_ns)
        {
            // A backup reply wakes the poll immediately. Without proof, the regular probe tick is
            // enough and a 5 ms timer here would wake every session in the shared worker for no
            // new evidence. Once proof exists, sleep until the exact primary-proof deadline.
            let floor = not_before_ns.max(backoff_until_ns);
            let Some(proof_rx_ns) = self.bk_proof_rx_ns else {
                return (floor > now_ns).then_some(floor);
            };
            let primary_expiry_ns = self.pri.last_rx_ns.saturating_add(pri_timeout_ns);
            let proof_deadline_ns =
                self.primary_proof_deadline_ns(primary_expiry_ns, proof_rx_ns, interval_ns);
            if proof_deadline_ns > now_ns {
                return Some(proof_deadline_ns.max(floor));
            }
            return (floor > now_ns).then_some(floor);
        }
        self.next_failover_deadline_ns(pri_timeout_ns)
            .filter(|&d| d > last_eval_deadline_ns)
            .map(|d| d.max(not_before_ns).max(backoff_until_ns))
    }

    /// Runs [`Self::eval_failover_window`] for the worker and records in `last_eval_deadline_ns`
    /// when the current primary deadline has reached its final "no failover" verdict.
    #[cfg_attr(not(test), allow(dead_code))]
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

    pub fn eval_failover_and_latch_with_interval(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
        interval_ns: u64,
        last_eval_deadline_ns: &mut u64,
    ) -> Option<bool> {
        let fo = self.eval_failover_window_with_interval(
            now_ns,
            pri_timeout_ns,
            bk_timeout_ns,
            interval_ns,
        );
        if fo.is_none()
            && !self.in_late_arm_window_with_interval(
                now_ns,
                pri_timeout_ns,
                bk_timeout_ns,
                interval_ns,
            )
        {
            if let Some(d) = self
                .next_failover_deadline_ns(pri_timeout_ns)
                .filter(|&d| d <= now_ns)
            {
                *last_eval_deadline_ns = d;
            }
        }
        fo
    }

    fn failover_window_ns(&self, pri_timeout_ns: u64, bk_timeout_ns: u64, interval_ns: u64) -> u64 {
        let bk_rtt_ns = if self.bk.rtt_ms.is_finite() && self.bk.rtt_ms > 0.0 {
            (self.bk.rtt_ms * 1_000_000.0).min(u64::MAX as f64) as u64
        } else {
            0
        };
        let grace_ns = SBFD_PRIMARY_PROOF_GRACE_NS.max(interval_ns.saturating_add(10_000_000));
        bk_timeout_ns.max(
            pri_timeout_ns
                .saturating_add(bk_rtt_ns)
                .saturating_add(grace_ns)
                .saturating_add(interval_ns.saturating_mul(2)),
        )
    }

    fn primary_proof_deadline_ns(
        &self,
        primary_expiry_ns: u64,
        proof_rx_ns: u64,
        interval_ns: u64,
    ) -> u64 {
        let fallback = proof_rx_ns.saturating_add(
            SBFD_PRIMARY_PROOF_GRACE_NS.max(interval_ns.saturating_add(10_000_000)),
        );
        let Some(last_tx_ns) = self
            .pri_probe_txs
            .iter()
            .copied()
            .filter(|&tx| tx > 0 && tx <= primary_expiry_ns)
            .max()
        else {
            return fallback;
        };
        let rtt_ns = if self.pri.rtt_ms.is_finite() && self.pri.rtt_ms > 0.0 {
            (self.pri.rtt_ms * 1_000_000.0).min(u64::MAX as f64) as u64
        } else {
            interval_ns
        };
        let scheduler_margin_ns = 5_000_000u64.max(interval_ns / 4);
        proof_rx_ns.saturating_add(5_000_000).max(
            last_tx_ns
                .saturating_add(rtt_ns)
                .saturating_add(scheduler_margin_ns),
        )
    }

    /// Returns `(primary_expiry, proof_rx, proof_deadline)` for the current armed evidence
    /// episode. The worker uses this to explain the timing of a committed S-BFD failover.
    pub fn failover_evidence_timing_ns(
        &self,
        pri_timeout_ns: u64,
        interval_ns: u64,
    ) -> Option<(u64, u64, u64)> {
        let proof_rx_ns = self.bk_proof_rx_ns?;
        let primary_expiry_ns = self.pri.last_rx_ns.saturating_add(pri_timeout_ns);
        let proof_deadline_ns =
            self.primary_proof_deadline_ns(primary_expiry_ns, proof_rx_ns, interval_ns);
        Some((primary_expiry_ns, proof_rx_ns, proof_deadline_ns))
    }

    /// Starts the never-armed window over: it counts only if it holds without a break.
    pub fn reset_never_armed(&mut self) {
        self.na_since_ns = None;
        self.na_sent = 0;
    }

    /// Counts a slot-0 probe toward the never-armed verdict if it went into its path
    /// ([`sbfd_probe_offered`]).
    pub fn note_probe_sent<T>(&mut self, res: &std::io::Result<T>) {
        if sbfd_probe_offered(res) {
            self.na_sent = self.na_sent.saturating_add(1);
        }
    }

    pub fn note_primary_probe_sent<T>(&mut self, res: &std::io::Result<T>, now_ns: u64) {
        if !sbfd_probe_offered(res) {
            return;
        }
        self.pri_probe_txs.copy_within(1.., 0);
        self.pri_probe_txs[SBFD_PRIMARY_PROBE_HISTORY - 1] = now_ns;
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

    #[test]
    fn sbfd_late_arm_uses_interval_scaled_grace() {
        let ms = 1_000_000u64;
        let pri_to = 200 * ms;
        let bk_to = 600 * ms;
        let interval = 50 * ms;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(2, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1040 + seq * 20) * ms
            ));
        }
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 1, 1060 * ms as i64), 1100 * ms));
        assert_eq!(
            sm.eval_failover_window_with_interval(1320 * ms, pri_to, bk_to, interval),
            None
        );
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 2, 1300 * ms as i64), 1360 * ms));
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 3, 1320 * ms as i64), 1380 * ms));
        assert_eq!(
            sm.eval_failover_window_with_interval(1380 * ms, pri_to, bk_to, interval),
            None
        );
        assert_eq!(
            sm.eval_failover_window_with_interval(1439 * ms, pri_to, bk_to, interval),
            None
        );
        assert_eq!(
            sm.eval_failover_window_with_interval(1440 * ms, pri_to, bk_to, interval),
            Some(true)
        );
    }

    #[test]
    fn sbfd_window_covers_measured_high_rtt_backup_evidence() {
        let ms = 1_000_000u64;
        let pri_to = 80 * ms;
        let bk_to = 300 * ms;
        let interval = 20 * ms;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 900 * ms);
        for slot in [0u8, 1u8] {
            for seq in 1..=3 {
                assert!(sm.on_reply(&mk_reply(2, 1, slot, seq, 940 * ms as i64), 1000 * ms));
            }
        }
        assert_eq!(
            sm.eval_failover_window_with_interval(1081 * ms, pri_to, bk_to, interval),
            None
        );
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 4, 1110 * ms as i64), 1390 * ms));
        assert_eq!(
            sm.eval_failover_window_with_interval(1390 * ms, pri_to, bk_to, interval),
            None
        );
        assert_eq!(
            sm.eval_failover_window_with_interval(1420 * ms, pri_to, bk_to, interval),
            Some(false)
        );
    }

    #[test]
    fn sbfd_grace_uses_the_latest_primary_probe_deadline() {
        let ms = 1_000_000u64;
        let pri_to = 200 * ms;
        let bk_to = 600 * ms;
        let interval = 20 * ms;
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 900 * ms);
        for slot in [0u8, 1u8] {
            for seq in 1..=3 {
                assert!(sm.on_reply(&mk_reply(2, 1, slot, seq, 1020 * ms as i64), 1060 * ms));
            }
        }
        sm.note_primary_probe_sent(&Ok(()), 1220 * ms);
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 4, 1260 * ms as i64), 1261 * ms));
        assert_eq!(
            sm.eval_failover_window_with_interval(1261 * ms, pri_to, bk_to, interval),
            None
        );
        assert_eq!(
            sm.failover_evidence_timing_ns(pri_to, interval),
            Some((1260 * ms, 1261 * ms, 1266 * ms))
        );
        assert_eq!(
            sm.next_eval_wake_ns_with_interval(1261 * ms, pri_to, bk_to, interval, 0, 0, 0),
            Some(1266 * ms)
        );
        assert_eq!(
            sm.eval_failover_window_with_interval(1264 * ms, pri_to, bk_to, interval),
            None
        );
        assert_eq!(
            sm.eval_failover_window_with_interval(1265 * ms, pri_to, bk_to, interval),
            None
        );
        assert_eq!(
            sm.eval_failover_window_with_interval(1266 * ms, pri_to, bk_to, interval),
            Some(false)
        );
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

    #[test]
    fn sbfd_ignores_backup_reply_sent_before_primary_expiry() {
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
        feed(&mut sm, 0, 1..=3, 1060);
        feed(&mut sm, 1, 1..=3, 1060);
        // This reply arrives after the primary timeout, but its probe was sent before it.
        feed(&mut sm, 1, 4..=4, 1205);

        assert_eq!(sm.eval_failover_window(1300 * MS, PRI_TO, BK_TO), None);
        assert_eq!(sm.eval_failover_window(1700 * MS, PRI_TO, BK_TO), None);
    }

    #[test]
    fn sbfd_waits_for_primary_after_post_expiry_backup_proof() {
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
        feed(&mut sm, 0, 1..=3, 1060);
        feed(&mut sm, 1, 1..=3, 1060);
        // The probe was sent after the primary expired, so it is usable evidence, but the
        // decision waits one bounded grace interval for a primary reply already in flight.
        feed(&mut sm, 1, 4..=4, 1290);

        assert_eq!(sm.eval_failover_window(1290 * MS, PRI_TO, BK_TO), None);
        assert_eq!(sm.eval_failover_window(1319 * MS, PRI_TO, BK_TO), None);
        assert_eq!(
            sm.eval_failover_window(1320 * MS, PRI_TO, BK_TO),
            Some(false)
        );
    }

    #[test]
    fn sbfd_primary_reply_cancels_post_expiry_backup_proof_grace() {
        let mut sm =
            SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
        feed(&mut sm, 0, 1..=3, 1060);
        feed(&mut sm, 1, 1..=3, 1060);
        feed(&mut sm, 1, 4..=4, 1290);
        assert_eq!(sm.eval_failover_window(1290 * MS, PRI_TO, BK_TO), None);

        feed(&mut sm, 0, 4..=4, 1295);
        assert_eq!(sm.eval_failover_window(1320 * MS, PRI_TO, BK_TO), None);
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
            assert_eq!(first, None);
            feed(&mut sm, 1, 4..=9, 1330);
            assert_eq!(
                sm.eval_failover_window(1340 * MS, PRI_TO, BK_TO),
                Some(unarmed_at_death)
            );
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
        // 5 s at 20 ms is about 250 ticks. No-proof late-arm polling must not add a shared 5 ms
        // timer wake-up for every session.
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
        assert!(sm.on_reply(&mk_reply(4, 1, 1, 13, 7225 * ms as i64), 7230 * ms));
        assert_eq!(
            sm.eval_failover_and_latch(wake, pri_to, bk_to, &mut last_eval),
            None
        );
        assert_eq!(
            sm.eval_failover_and_latch(7260 * ms, pri_to, bk_to, &mut last_eval),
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
        feed(&mut sm, 1, 4..=4, 3210);
        assert_eq!(sm.eval_failover_window(3239 * MS, PRI_TO, BK_TO), None);
        assert_eq!(
            sm.eval_failover_window(3240 * MS, PRI_TO, BK_TO),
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
            sm.evaluate(t * MS, PRI_TO, BK_TO, &mut 0, false, true).1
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
        sm.evaluate(30_000 * MS, PRI_TO, BK_TO, &mut 0, false, true);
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
}
