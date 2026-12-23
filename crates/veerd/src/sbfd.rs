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
    pub primary_failed: bool,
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
            primary_failed: false,
            pri_healthy_since_ns: None,
            pri_dead_since_ns: None,
            pri_dead_bk_was_unarmed: false,
            late_reopen_used: false,
            bk_down_rx_mark: None,
            failover_count: 0,
            late_arm_failover_count: 0,
            both_slots_dead_count: 0,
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
        self.pri.reset_at(now_ns, prev_sent_seq);
        self.armed_ns = now_ns;
        self.pri_healthy_since_ns = None;
        self.clear_pri_dead_episode();
        self.both_dead_active = false;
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
            if let Some(entry) = slot.recent_copies.iter_mut().find(|e| {
                e.0 == pkt.seq && e.1 == pkt.tx_mono_raw_ns && e.2 < 2
            }) {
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
        !self.primary_failed
            && self.pri.is_dead(now_ns, self.armed_ns, pri_timeout_ns)
            && self.bk.is_alive(now_ns, bk_timeout_ns)
    }

    /// Bounded late-arm failover evaluation (`PR 3b` R2).
    /// While primary is dead-armed and `!primary_failed`, evaluates `should_failover` across
    /// `[pri_dead_since_ns, pri_dead_since_ns + bk_timeout_ns]`. Returns `Some(is_late_arm)` when
    /// failover should trigger (`is_late_arm == true` when backup finished arming after primary died).
    /// After that window closes, a backup that went down and then collects `SBFD_MIN_ARM_REPLIES`
    /// further replies re-opens one more window of the same length.
    pub fn eval_failover_window(
        &mut self,
        now_ns: u64,
        pri_timeout_ns: u64,
        bk_timeout_ns: u64,
    ) -> Option<bool> {
        if self.primary_failed {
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
            if self.bk.last_rx_ns == 0 || now_ns.saturating_sub(self.bk.last_rx_ns) > bk_timeout_ns {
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
        if !bk_alive {
            return None;
        }
        self.bk_down_rx_mark = None;
        Some(self.pri_dead_bk_was_unarmed)
    }

    /// Returns true when primary is dead and we are still within the bounded late-arm window.
    #[inline]
    pub fn in_late_arm_window(&self, now_ns: u64, bk_timeout_ns: u64) -> bool {
        !self.primary_failed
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
        if self.primary_failed || self.pri.rx_count < SBFD_MIN_ARM_REPLIES || self.pri.last_rx_ns == 0 {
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
        if self.in_late_arm_window(now_ns, bk_timeout_ns) {
            // Inside bounded R2 late-arm window: wake promptly as soon as backup replies arrive.
            return Some(now_ns.saturating_add(5_000_000).max(backoff_until_ns));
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
            if let Some(d) = self.next_failover_deadline_ns(pri_timeout_ns).filter(|&d| d <= now_ns) {
                *last_eval_deadline_ns = d;
            }
        }
        fo
    }

    /// Marks primary as failed (suppresses CSPF oscillation back to silent blackhole).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn mark_failed_over(&mut self) {
        self.mark_failed_over_with_late(false);
    }

    /// Marks primary as failed and optionally records a late-arm failover (`PR 3b` R2).
    pub fn mark_failed_over_with_late(&mut self, is_late_arm: bool) {
        self.primary_failed = true;
        self.pri_healthy_since_ns = None;
        self.clear_pri_dead_episode();
        self.failover_count += 1;
        if is_late_arm {
            self.late_arm_failover_count += 1;
        }
    }

    /// Tracks continuous primary health while failed over; clears `primary_failed` only after `hold_ns`.
    pub fn check_recovery(&mut self, now_ns: u64, timeout_ns: u64, hold_ns: u64) -> bool {
        if !self.primary_failed {
            return false;
        }
        if self.pri.is_alive(now_ns, timeout_ns) {
            let since = *self.pri_healthy_since_ns.get_or_insert(now_ns);
            if now_ns.saturating_sub(since) >= hold_ns {
                self.primary_failed = false;
                self.pri_healthy_since_ns = None;
                return true;
            }
        } else {
            self.pri_healthy_since_ns = None;
        }
        false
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
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPNS {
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
    Ok((n as usize, SocketAddr::V4(SocketAddrV4::new(ip, port)), rx_ns))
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
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_TIMESTAMPNS {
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
            Ok((n as usize, SocketAddr::V4(SocketAddrV4::new(ip, port)), rx_ns))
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
            libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, ifb.as_ptr() as *const _, ifb.len() as _)
        } != 0
        {
            return Err(format!("SO_BINDTODEVICE({vrf}) failed: {}", std::io::Error::last_os_error()));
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
/// the backup probe in the same batch.
#[cfg(target_os = "linux")]
pub fn send_sbfd_batch_marked(
    fd: std::os::unix::io::RawFd,
    items: &[([u8; SBFD_WIRE_LEN], SocketAddrV4, u32)],
) -> std::io::Result<usize> {
    if items.is_empty() {
        return Ok(0);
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
    let mut total_sent = 0usize;
    let mut off = 0usize;
    let mut last_err: Option<std::io::Error> = None;
    while off < n {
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
        if rc > 0 {
            let sent = rc as usize;
            total_sent += sent;
            off += sent;
        } else {
            last_err = Some(std::io::Error::last_os_error());
            off += 1;
        }
    }
    if total_sent > 0 {
        Ok(total_sent)
    } else {
        Err(last_err.unwrap_or_else(|| std::io::Error::other("sendmmsg failed")))
    }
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
                        (*cm).cmsg_len =
                            libc::CMSG_LEN(std::mem::size_of::<u32>() as u32) as _;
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
                            libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo,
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
        (&self.rx_bufs[i][..len], SocketAddrV4::new(ip, port), local_ip)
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
                                libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32)
                                    as _;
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
                            (*cm).cmsg_len =
                                libc::CMSG_LEN(std::mem::size_of::<u32>() as u32) as _;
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
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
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
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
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
    let s1 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s1.set_nonblocking(true).map_err(|e| e.to_string())?;
    s1.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).into())
        .map_err(|e| e.to_string())?;
    let s2 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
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
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1080 + seq * 20) * ms));
            assert!(sm.on_reply(&mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64), (1080 + seq * 20) * ms));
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
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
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
            sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms);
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
        assert!(!sm.primary_failed);
    }

    #[test]
    fn sbfd_double_failure_does_not_trigger_failover() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms);
            sm.on_reply(&mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms);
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
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(
                &mk_reply(2, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64),
                (1040 + seq * 20) * ms,
            ));
        }
        let mut last_eval = 0u64;
        assert_eq!(sm.eval_failover_and_latch(1320 * ms, pri_to, bk_to, &mut last_eval), None);
        assert_eq!(
            sm.next_eval_wake_ns(1400 * ms, pri_to, bk_to, last_eval, 0, 0),
            Some(1405 * ms)
        );
        assert_eq!(sm.eval_failover_and_latch(2000 * ms, pri_to, bk_to, &mut last_eval), None);
        assert_eq!(
            sm.next_eval_wake_ns(2000 * ms, pri_to, bk_to, last_eval, 0, 0),
            None
        );
    }

    #[test]
    fn sbfd_both_slots_dead_counter_edge_triggers_without_false_failover() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms));
            assert!(sm.on_reply(&mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64), (1050 + seq * 20) * ms));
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
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 100 * ms);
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
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(&mk_reply(2, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1040 + seq * 20) * ms));
        }
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 1, 1060 * ms as i64), 1100 * ms));

        assert_eq!(sm.eval_failover_window(1320 * ms, pri_to, bk_to), None);
        assert!(sm.in_late_arm_window(1320 * ms, bk_to));

        assert!(sm.on_reply(&mk_reply(2, 1, 1, 2, 1300 * ms as i64), 1360 * ms));
        assert_eq!(sm.eval_failover_window(1360 * ms, pri_to, bk_to), None);
        assert!(sm.on_reply(&mk_reply(2, 1, 1, 3, 1320 * ms as i64), 1380 * ms));

        assert_eq!(sm.eval_failover_window(1380 * ms, pri_to, bk_to), Some(true));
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
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(&mk_reply(2, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1040 + seq * 20) * ms));
        }
        assert_eq!(sm.eval_failover_window(1320 * ms, pri_to, bk_to), None);
        for seq in 1..=3 {
            assert!(sm.on_reply(&mk_reply(2, 1, 1, seq, (1940 + seq * 10) as i64 * ms as i64), (1970 + seq * 10) * ms));
        }
        assert!(!sm.in_late_arm_window(2000 * ms, bk_to));
        // The backup arming after the window closed re-opens exactly one more bounded window.
        assert_eq!(sm.eval_failover_window(2000 * ms, pri_to, bk_to), Some(true));
        assert!(sm.in_late_arm_window(2600 * ms, bk_to));
        assert_eq!(sm.eval_failover_window(2600 * ms, pri_to, bk_to), Some(true));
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
    fn feed_eval(sm: &mut SbfdSessionState, seqs: std::ops::RangeInclusive<u64>, rx_ms: u64) -> Vec<Option<bool>> {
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
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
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
        assert_eq!(sm.eval_failover_window(2721 * MS, PRI_TO, BK_TO), Some(true));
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
        assert_eq!(sm.eval_failover_window(5021 * MS, PRI_TO, BK_TO), Some(true));
    }

    /// The caller keeps receiving `Some` without marking failover (install failure): a backup that
    /// never goes down again must not earn a second window.
    #[test]
    fn sbfd_late_reopen_not_granted_if_backup_never_down() {
        for unarmed_at_death in [false, true] {
            let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
            feed(&mut sm, 0, 1..=3, 1060);
            feed(&mut sm, 1, 1..=if unarmed_at_death { 1 } else { 3 }, 1100);
            let first = sm.eval_failover_window(1320 * MS, PRI_TO, BK_TO);
            assert_eq!(first, if unarmed_at_death { None } else { Some(false) });
            feed(&mut sm, 1, 4..=9, 1330);
            assert_eq!(
                sm.eval_failover_window(1400 * MS, PRI_TO, BK_TO),
                Some(unarmed_at_death)
            );
            feed(&mut sm, 1, 10..=12, 1900);
            assert_eq!(sm.eval_failover_window(1921 * MS, PRI_TO, BK_TO), None, "{unarmed_at_death}");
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
            let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
            feed(&mut sm, 0, 1..=3, 1700);
            assert_eq!(sm.eval_failover_window(1945 * MS, PRI_TO, BK_TO), None);
            assert_eq!(sm.eval_failover_window(2600 * MS, PRI_TO, BK_TO), None);
            if path_changed {
                sm.on_backup_path_changed_at(2650 * MS, 3);
            }
            assert_eq!(feed_eval(&mut sm, 4..=6, 2700), [None, None, Some(true)], "{path_changed}");
        }
    }

    /// A loss gap longer than the backup timeout while arming restarts the count.
    #[test]
    fn sbfd_late_reopen_gap_while_arming_restarts_count() {
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * MS);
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
        assert_eq!(sm.eval_failover_and_latch(2721 * MS, PRI_TO, BK_TO, &mut last_eval), Some(true));
        let loops = count_worker_wakeups(
            &mut sm,
            &mut last_eval,
            (3400 * MS, 8400 * MS, 20 * MS),
            (PRI_TO, BK_TO),
        );
        assert!(loops <= 260, "expected about one wake-up per tick, got {loops}");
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
            match_refl_return(&table, n1, Ipv4Addr::new(10, 97, 1, 2)).map(|(_, r)| (r.pri_mark, r.bk_mark)),
            Some((1051, 1052))
        );
        assert_eq!(
            match_refl_return(&table, n1, Ipv4Addr::new(10, 97, 1, 9)).map(|(_, r)| (r.pri_mark, r.bk_mark)),
            Some((1041, 1042))
        );
        assert_eq!(
            match_refl_return(&table, n1, Ipv4Addr::new(10, 97, 9, 9)).map(|(_, r)| (r.pri_mark, r.bk_mark)),
            Some((1031, 1032))
        );
        assert_eq!(
            match_refl_return(&table, n1, Ipv4Addr::new(10, 98, 1, 2)),
            None
        );
        assert_eq!(
            match_refl_return(&table, n2, Ipv4Addr::new(10, 97, 1, 2)).map(|(_, r)| (r.pri_mark, r.bk_mark)),
            Some((1061, 1062))
        );
    }

    /// Monotonic seq floor on path change drains slower old-path in-flight replies without
    /// falsely arming the new path or counting false `replay_drops`, while still rejecting
    /// excess replays of pre-reset packets.
    #[test]
    fn sbfd_path_change_drains_inflight_without_false_arm_or_replay() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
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
            assert_eq!(sm.eval_failover_and_latch(now, pri_to, bk_to, last_eval), None);
        }
        loops
    }

    /// Audit regression: when the primary dies while the backup is already dead, so that no failover
    /// is possible, the worker must fall back to its probe tick once the late-arm window closes instead of polling with a 0 ms timeout.
    #[test]
    fn sbfd_worker_does_not_spin_after_both_paths_die() {
        let ms = 1_000_000u64;
        let (pri_to, bk_to, tick) = (60 * ms, 300 * ms, 20 * ms);
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(4).unwrap(), 1000 * ms);
        for seq in 1..=3 {
            assert!(sm.on_reply(&mk_reply(4, 1, 0, seq, (1000 + seq * 20) as i64 * ms as i64), (1010 + seq * 20) * ms));
            assert!(sm.on_reply(&mk_reply(4, 1, 1, seq, (1000 + seq * 20) as i64 * ms as i64), (1010 + seq * 20) * ms));
        }
        // Backup expires first so the primary deadline is reached with no usable backup.
        sm.bk.last_rx_ns = 1;
        let mut last_eval = 0u64;
        let loops = count_worker_wakeups(&mut sm, &mut last_eval, (1070 * ms, 6070 * ms, tick), (pri_to, bk_to));
        // 5 s at 20 ms = 250 ticks, plus at most one extra wake-up per 5 ms of the 300 ms window.
        assert!(loops <= 330, "expected about one wake-up per tick, got {loops}");

        // Latching must not disarm detection: a revived pair that dies again still fails over.
        for seq in 10..=12 {
            assert!(sm.on_reply(&mk_reply(4, 1, 0, seq, (6900 + seq * 20) as i64 * ms as i64), (6910 + seq * 20) * ms));
            assert!(sm.on_reply(&mk_reply(4, 1, 1, seq, (6900 + seq * 20) as i64 * ms as i64), (6910 + seq * 20) * ms));
        }
        let t = 7150 * ms;
        assert_eq!(sm.eval_failover_and_latch(t, pri_to, bk_to, &mut last_eval), None);
        let wake = sm.next_eval_wake_ns(t, pri_to, bk_to, last_eval, 0, 0).expect("deadline re-armed");
        assert_eq!(wake, 7210 * ms + 1);
        assert_eq!(sm.eval_failover_and_latch(wake, pri_to, bk_to, &mut last_eval), Some(false));
    }

    /// Remote return-path speedup can cause earlier-sent probes to arrive 1-2 packets after a
    /// newer probe without any local path_gen change; 64-bit sliding bitmap + `tx < last_tx_ns`
    /// accepts first-time late arrival with 0 `replay_drops` while rejecting any replay of it.
    #[test]
    fn sbfd_remote_return_speedup_reordering_not_counted_as_replay() {
        let ms = 1_000_000u64;
        let mut sm = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
        assert!(sm.on_reply(&mk_reply(2, 1, 0, 12, 1240 * ms as i64), 1280 * ms));
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 10, 1200 * ms as i64), 1285 * ms));
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 11, 1220 * ms as i64), 1290 * ms));
        assert_eq!(sm.pri.replay_drops, 0);
        assert!(!sm.on_reply(&mk_reply(2, 1, 0, 10, 1200 * ms as i64), 1295 * ms));
        assert_eq!(sm.pri.replay_drops, 1);

        // Wide WAN RTT spread during R3 fast re-arm: 12 slot-1 fast-leg replies arrive before
        // slow-leg copy 2 of the first seq returns -> 64-slot recent_copies dedupes with 0 replays!
        let mut sm2 = SbfdSessionState::new(NodeId::new(1).unwrap(), NodeId::new(2).unwrap(), 1000 * ms);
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
        refl.set_read_timeout(Some(Duration::from_millis(250))).unwrap();

        let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
        client.set_read_timeout(Some(Duration::from_millis(500))).unwrap();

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
        assert!(batches <= 2, "expected full 32-probe batch in <= 2 recvmmsg calls, got {batches}");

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
        assert!(sent_m >= 1, "Invariant SB1: unmarked legacy copy 0 must always transmit");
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
}
