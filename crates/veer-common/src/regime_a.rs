// SPDX-License-Identifier: MIT OR Apache-2.0
//! `veer/v3` Regime A wire payloads (`MsgType 10..=14`), drift extrapolation, reliable
//! StructureLSA flooding (`StructureAck` + periodic `Csnp`), and Stage 0 kernel gate (`A2, A3, A6, A7`).

use crate::identity::NodeIdentity;
use crate::types::{NodeId, TransportId};
use crate::wire::{MsgType, WireError};
use crate::wire_v3::{encode_v3_flooded_frame, encode_v3_p2p_frame, V3Header};
use std::collections::BTreeMap;

pub const MAX_STRUCTURE_ADJS: usize = 64;
pub const MAX_METRIC_ADJS: usize = 16;
pub const METRIC_ADJ_ENTRY_LEN: usize = 59;
pub const MAX_CSNP_ENTRIES: usize = 64;
pub const CSNP_ENTRY_LEN: usize = 14;
pub const STRUCTURE_ACK_PAYLOAD_LEN: usize = 16;
pub const MAX_DYN_FLOOD_EDGES: usize = 128;

/// Computes the deterministic per-adjacency uA function slot (`0xE000 | (peer & 0x0FFF)`, A7).
#[inline]
pub const fn default_ua_sid(peer_id: NodeId) -> u16 {
    crate::sid_space::UA_MIN | (peer_id.get() & 0x0FFF)
}

/// Default hold window (seconds) before a withdrawn local-index `uA` slot may be reassigned to a
/// different peer, preventing in-flight TI-LFA repair packets from mis-forwarding across churn.
pub const UA_WITHDRAW_HOLD_S: u64 = 60;

/// First token of a persisted `UaAllocator` state file.
const UA_STATE_MAGIC: &str = "veer-ua-v1";
const UA_STATE_MAX_RECORDS: usize = 4096;

/// Sticky first-fit local-index `uA` adjacency SID allocator (`0xE000..=0xEFFF`, Wave 5 PR 11).
///
/// Allocates slots deterministically over adjacencies sorted by `peer_id`:
/// - Existing peer-to-slot bindings stay sticky across adjacency churn.
/// - Withdrawn slots enter a bounded hold (`withdraw_hold_s`) before reuse by another peer, while
///   the same peer returning during hold immediately reclaims its own slot.
/// - Preferred slot is `default_ua_sid(peer)` (`0xE000 | (peer & 0x0FFF)`), yielding exact parity
///   with legacy `default_ua_sid` whenever low 12 bits do not collide; colliding peers receive the
///   lowest free slot in `0xE000..=0xEFFF`.
#[derive(Debug, Clone)]
pub struct UaAllocator {
    active: BTreeMap<NodeId, u16>,
    held: BTreeMap<u16, (NodeId, u64)>,
    withdraw_hold_s: u64,
    /// Bindings or hold deadlines differ from what was last persisted (expiry alone does not count:
    /// the loader drops expired holds).
    dirty: bool,
}

impl Default for UaAllocator {
    fn default() -> Self {
        Self::new(UA_WITHDRAW_HOLD_S)
    }
}

impl UaAllocator {
    pub fn new(withdraw_hold_s: u64) -> Self {
        Self {
            active: BTreeMap::new(),
            held: BTreeMap::new(),
            withdraw_hold_s,
            dirty: false,
        }
    }

    /// Synchronizes sticky local-index `uA` allocations against the current live peer list.
    pub fn sync_peers(&mut self, peers: &[NodeId], mono_s: u64) -> &BTreeMap<NodeId, u16> {
        // 1. Expire completed withdrawal holds.
        self.held.retain(|_, &mut (_, until_s)| mono_s < until_s);

        // 2. Canonicalize live peer set in ascending NodeId order.
        let mut live = std::collections::BTreeSet::new();
        for &p in peers {
            live.insert(p);
        }

        // 3. Move withdrawn peers into bounded hold.
        let removed: Vec<(NodeId, u16)> = self
            .active
            .iter()
            .filter(|(p, _)| !live.contains(p))
            .map(|(&p, &s)| (p, s))
            .collect();
        for (p, s) in removed {
            self.active.remove(&p);
            self.dirty = true;
            if self.withdraw_hold_s > 0 {
                self.held
                    .insert(s, (p, mono_s.saturating_add(self.withdraw_hold_s)));
            }
        }

        // 4. Track occupied slots (active + held by other peers).
        let mut occupied = std::collections::BTreeSet::new();
        for &s in self.active.values() {
            occupied.insert(s);
        }
        for &s in self.held.keys() {
            occupied.insert(s);
        }

        // 5. Assign slots for newly present peers in sorted peer_id order.
        for peer in live {
            if self.active.contains_key(&peer) {
                continue;
            }
            // Fast reclaim if this exact peer returns during its own withdrawal hold.
            let reclaim = self
                .held
                .iter()
                .find(|(_, &(prev, _))| prev == peer)
                .map(|(&s, _)| s);
            if let Some(slot) = reclaim {
                self.held.remove(&slot);
                self.active.insert(peer, slot);
                occupied.insert(slot);
                self.dirty = true;
                continue;
            }
            let pref = default_ua_sid(peer);
            let chosen = if !occupied.contains(&pref) {
                Some(pref)
            } else {
                (crate::sid_space::UA_MIN..=crate::sid_space::UA_MAX)
                    .find(|s| !occupied.contains(s))
            };
            if let Some(slot) = chosen {
                self.active.insert(peer, slot);
                occupied.insert(slot);
                self.dirty = true;
            }
        }

        &self.active
    }

    /// Returns whether the persisted state is stale, and clears the flag.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// Serializes bindings and holds. Hold deadlines are written as wall-clock seconds because the
    /// monotonic clock restarts at boot.
    pub fn encode_state(&self, me: NodeId, mono_s: u64, unix_s: u64) -> String {
        let mut out = format!("{UA_STATE_MAGIC} {}\n", me.get());
        for (peer, slot) in &self.active {
            out.push_str(&format!("a {} {slot}\n", peer.get()));
        }
        for (slot, &(peer, until_s)) in &self.held {
            if until_s > mono_s {
                let until_unix = unix_s.saturating_add(until_s - mono_s);
                out.push_str(&format!("h {slot} {} {until_unix}\n", peer.get()));
            }
        }
        out
    }

    /// Restores state written by `encode_state` for node `me`. Each remaining hold is capped at
    /// `hold_s`, so a wall-clock step cannot extend it without bound; a capped hold marks the
    /// state dirty so the stale deadline is replaced on disk.
    pub fn decode_state(
        text: &str,
        me: NodeId,
        hold_s: u64,
        mono_s: u64,
        unix_s: u64,
    ) -> Result<Self, String> {
        fn num<T: std::str::FromStr>(field: Option<&str>) -> Result<T, String> {
            field
                .and_then(|f| f.parse().ok())
                .ok_or_else(|| "missing or invalid numeric field".to_string())
        }
        let mut lines = text.lines();
        let header = format!("{UA_STATE_MAGIC} {}", me.get());
        if lines.next() != Some(header.as_str()) {
            return Err(format!(
                "header is not '{header}' (corrupt or another node's file)"
            ));
        }
        let mut alloc = Self::new(hold_s);
        let mut slots = std::collections::BTreeSet::new();
        for (idx, line) in lines.enumerate() {
            if idx >= UA_STATE_MAX_RECORDS {
                return Err("too many records".to_string());
            }
            let mut f = line.split_whitespace();
            let (slot, peer, until_unix) = match f.next() {
                Some("a") => {
                    let peer = NodeId::new(num(f.next())?)?;
                    (num::<u16>(f.next())?, peer, None)
                }
                Some("h") => {
                    let slot = num::<u16>(f.next())?;
                    let peer = NodeId::new(num(f.next())?)?;
                    (slot, peer, Some(num::<u64>(f.next())?))
                }
                _ => return Err("unknown record".to_string()),
            };
            if f.next().is_some() {
                return Err("unexpected trailing fields".to_string());
            }
            if !(crate::sid_space::UA_MIN..=crate::sid_space::UA_MAX).contains(&slot)
                || !slots.insert(slot)
            {
                return Err(format!("out-of-range or duplicate slot {slot}"));
            }
            match until_unix {
                None => {
                    if alloc.active.insert(peer, slot).is_some()
                        || alloc.active.len() > MAX_STRUCTURE_ADJS
                    {
                        return Err("duplicate peer or too many active bindings".to_string());
                    }
                }
                Some(until_unix) => {
                    let saved = until_unix.saturating_sub(unix_s);
                    alloc.dirty |= saved > hold_s;
                    let remaining = saved.min(hold_s);
                    if remaining > 0 {
                        alloc
                            .held
                            .insert(slot, (peer, mono_s.saturating_add(remaining)));
                    }
                }
            }
        }
        Ok(alloc)
    }

    #[inline]
    pub fn slot_for(&self, peer: NodeId) -> Option<u16> {
        self.active.get(&peer).copied()
    }

    #[inline]
    pub fn active_map(&self) -> &BTreeMap<NodeId, u16> {
        &self.active
    }
}

/// Verified `(origin, peer) -> uA` adjacency SID table built from `StructureDb` plus local
/// `UaAllocator` bindings (Wave 5 PR 11). Missing or colliding entries are omitted (fail-closed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UaTable {
    entries: BTreeMap<(NodeId, NodeId), u16>,
    digest: [u8; 32],
}

impl UaTable {
    pub fn from_entries(entries: BTreeMap<(NodeId, NodeId), u16>) -> Self {
        let mut clean = BTreeMap::new();
        let mut used_per_origin: BTreeMap<NodeId, std::collections::BTreeSet<u16>> =
            BTreeMap::new();
        let mut h = blake3::Hasher::new_derive_key("veer/v07/ua-table/v1");
        for ((u, v), sid) in entries {
            if !(crate::sid_space::UA_MIN..=crate::sid_space::UA_MAX).contains(&sid) {
                continue;
            }
            if !used_per_origin.entry(u).or_default().insert(sid) {
                // Fail closed on duplicate uA advertised by the same origin.
                continue;
            }
            clean.insert((u, v), sid);
            h.update(&u.get().to_be_bytes());
            h.update(&v.get().to_be_bytes());
            h.update(&sid.to_be_bytes());
        }
        Self {
            entries: clean,
            digest: *h.finalize().as_bytes(),
        }
    }

    /// Builds a `UaTable` from all live `StructureLsa`s in `db`, overriding `local_origin` with
    /// authoritative `local_slots` so local installs never lag behind `StructureLsa` origination.
    pub fn from_structure_db(
        db: &StructureDb,
        local_origin: NodeId,
        local_slots: &BTreeMap<NodeId, u16>,
    ) -> Self {
        let mut entries = BTreeMap::new();
        for (&origin, stored) in db.entries.iter() {
            if origin == local_origin {
                continue;
            }
            let mut seen_slots = std::collections::BTreeSet::new();
            let mut valid = true;
            for adj in &stored.packet.entries {
                if !(crate::sid_space::UA_MIN..=crate::sid_space::UA_MAX).contains(&adj.ua_sid)
                    || !seen_slots.insert(adj.ua_sid)
                {
                    valid = false;
                    break;
                }
            }
            if !valid {
                continue;
            }
            for adj in &stored.packet.entries {
                entries.insert((origin, adj.peer_id), adj.ua_sid);
            }
        }
        for (&peer, &sid) in local_slots {
            entries.insert((local_origin, peer), sid);
        }
        Self::from_entries(entries)
    }

    /// Resolves the verified advertised `uA` slot for directed adjacency `(u -> v)`.
    #[inline]
    pub fn resolve(&self, u: NodeId, v: NodeId) -> Option<u16> {
        self.entries.get(&(u, v)).copied()
    }

    /// Stable BLAKE3 digest of all verified `(u, v) -> uA` bindings (for Flex memoization).
    #[inline]
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Returns `true` iff Joint Stage 0 cases `S0-6` (2-container `encap.red` + `End` shift) and
/// `S0-9` (`seg6_lwt_headroom` = 64/80/96 B) have archived PASS evidence for the running kernel
/// major.minor (`bench/stage0/results/v0.6.0/`: Linux `6.12` LTS and `7.0`).
pub fn stage0_multi_container_verified_for_kernel(kernel_release: &str) -> bool {
    let mut parts = kernel_release.trim().split('.');
    let major: u32 = match parts.next().and_then(|s| s.parse().ok()) {
        Some(v) => v,
        None => return false,
    };
    let minor_raw = parts.next().unwrap_or("");
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor: u32 = match minor_digits.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    matches!((major, minor), (6, 12) | (7, 0))
}

/// Returns `true` iff Route C L2 `End.DX2` + `te_l2_pw` TCX encapsulation have archived
/// Stage 0 PASS evidence for the running kernel major.minor (Linux `6.12` LTS and `7.0`).
#[inline]
pub fn stage0_end_dx2_verified_for_kernel(kernel_release: &str) -> bool {
    stage0_multi_container_verified_for_kernel(kernel_release)
}

/// Returns the local Linux kernel release string (from `/proc/sys/kernel/osrelease`) or empty on non-Linux.
pub fn running_kernel_release() -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

/// Per-transport descriptor embedded inside a `StructureAdjEntry` (4 B on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructureTransportEntry {
    pub tx_id: TransportId,
    pub flags: u8,
    pub effective_mtu: u16,
}

/// Per-adjacency structural state advertised in `StructureLsa` (`MsgType 10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructureAdjEntry {
    pub peer_id: NodeId,
    pub ua_sid: u16,
    pub flags: u8,
    pub effective_mtu: u16,
    pub capacity_mbps_x10: u32,
    pub transports: Vec<StructureTransportEntry>,
}

/// Encodes `structure_refresh_s` (`30..=3600`) into `StructureLsa` reserved byte `payload[3]`
/// (`ceil(s / 30)` in `1..=120`; `0` means unknown / `v0.6.0` origin, Rule E5).
#[inline]
pub const fn encode_structure_refresh_hint(refresh_s: u64) -> u8 {
    if refresh_s == 0 {
        return 0;
    }
    let v = refresh_s.saturating_add(29) / 30;
    if v < 1 {
        1
    } else if v > 120 {
        120
    } else {
        v as u8
    }
}

/// Decodes `StructureLsa` `refresh_hint_30s` to seconds (`0` -> `None`; `1..=120` -> `Some(h * 30)`).
/// Values `> 120` clamp to `120` (3600 s max).
#[inline]
pub const fn decode_structure_refresh_hint_s(hint: u8) -> Option<u64> {
    if hint == 0 {
        None
    } else {
        let h = if hint > 120 { 120 } else { hint };
        Some((h as u64) * 30)
    }
}

/// Encodes `metric_refresh_s` (`5..=300`) into `MetricLsa` reserved byte `payload[1]`
/// (`ceil(s / 2)` in `3..=150`; `0` means unknown / `v0.6.0` origin, Rule E5).
#[inline]
pub const fn encode_metric_refresh_hint(refresh_s: u64) -> u8 {
    if refresh_s == 0 {
        return 0;
    }
    let v = refresh_s.saturating_add(1) / 2;
    if v < 3 {
        3
    } else if v > 150 {
        150
    } else {
        v as u8
    }
}

/// Decodes `MetricLsa` `refresh_hint_2s` to seconds (`0` -> `None`; nonzero -> `Some(clamped * 2)`).
#[inline]
pub const fn decode_metric_refresh_hint_s(hint: u8) -> Option<u64> {
    if hint == 0 {
        None
    } else {
        let h = if hint < 3 {
            3
        } else if hint > 150 {
            150
        } else {
            hint
        };
        Some((h as u64) * 2)
    }
}

/// Computes lengthen-only receiver TTL in seconds for a `MetricLsa` (`W5 #1` / Rule W3):
/// `max(3 * max(local_metric_refresh_s, advertised_refresh_s), local_lsa_ttl_s)`.
#[inline]
pub const fn effective_metric_lsa_ttl_s(
    local_metric_refresh_s: u64,
    local_lsa_ttl_s: u64,
    refresh_hint_2s: u8,
) -> u64 {
    let eff_refresh = match decode_metric_refresh_hint_s(refresh_hint_2s) {
        Some(adv) if adv > local_metric_refresh_s => adv,
        _ => local_metric_refresh_s,
    };
    let t = eff_refresh.saturating_mul(3);
    if t > local_lsa_ttl_s {
        t
    } else {
        local_lsa_ttl_s
    }
}

/// `MsgType 10` (`StructureLsa`): slow-changing topology, uA slots, transports, caps16, `attr_gen16`,
/// and verified MTU. Flooded with Ed25519 signature and acked per hop (`StructureAck` + `Csnp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructureLsaPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u32,
    pub caps16: u16,
    pub attr_gen16: u16,
    /// `W5 #1` (Rule E5): `payload[3] = ceil(structure_refresh_s / 30)` (`1..=120`; `0` = v0.6 unknown).
    pub refresh_hint_30s: u8,
    pub entries: Vec<StructureAdjEntry>,
}

/// Per-adjacency live telemetry entry in `MetricLsa` (`MsgType 11`, 59 B on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricAdjEntry {
    pub peer_id: NodeId,
    pub flags: u8,
    pub peer_epoch: u64,
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    /// Linear drift slope of `baseline_offset_ns` in ns/s (clamped to `i32` ~ +/-2.14 s/s).
    pub baseline_slope_ns_per_s: i32,
    pub p95_offset_ns: i64,
    pub jitter_us: u32,
    pub loss_long_ppm: u32,
    pub loss_short_ppm: u32,
    pub residual_mbps_x10: u32,
    pub indep_rtt_us: u32,
}

impl MetricAdjEntry {
    /// Extrapolates `baseline_offset_ns + baseline_slope_ns_per_s * dt_s` with clamping (`A2`).
    #[inline]
    pub fn extrapolated_baseline_ns(&self, dt_s: i64) -> i64 {
        extrapolate_metric_offset(self.baseline_offset_ns, self.baseline_slope_ns_per_s, dt_s)
    }

    /// Extrapolates `raw_offset_ns + baseline_slope_ns_per_s * dt_s` with clamping (`A2`).
    #[inline]
    pub fn extrapolated_raw_ns(&self, dt_s: i64) -> i64 {
        extrapolate_metric_offset(self.raw_offset_ns, self.baseline_slope_ns_per_s, dt_s)
    }

    /// Extrapolates `p95_offset_ns + baseline_slope_ns_per_s * dt_s` with clamping (`A2`).
    #[inline]
    pub fn extrapolated_p95_ns(&self, dt_s: i64) -> i64 {
        extrapolate_metric_offset(self.p95_offset_ns, self.baseline_slope_ns_per_s, dt_s)
    }

    /// Returns `true` if any advertised offset diverges from its drift prediction by at least the
    /// absolute 5 ms significance threshold. The threshold deliberately does not scale with the
    /// absolute clock offset, which is unrelated to the delay change being advertised.
    #[inline]
    pub fn exceeds_metric_significance(&self, actual: &Self, dt_s: i64) -> bool {
        const SIGNIFICANCE_NS: i128 = 5_000_000;
        [
            (actual.raw_offset_ns as i128) - (self.extrapolated_raw_ns(dt_s) as i128),
            (actual.baseline_offset_ns as i128) - (self.extrapolated_baseline_ns(dt_s) as i128),
            (actual.p95_offset_ns as i128) - (self.extrapolated_p95_ns(dt_s) as i128),
            ((actual.raw_offset_ns as i128) - (actual.baseline_offset_ns as i128))
                - ((self.extrapolated_raw_ns(dt_s) as i128)
                    - (self.extrapolated_baseline_ns(dt_s) as i128)),
        ]
        .into_iter()
        .any(|diff| diff.abs() >= SIGNIFICANCE_NS)
    }
}

/// Largest drift between two clocks that a baseline slope may stand for: 500 ppm.
pub const MAX_DRIFT_SLOPE_NS_PER_S: i32 = 500_000;

/// The slope to extrapolate with. One outside the drift envelope is a delay step that an origin up
/// to `v0.8.0` advertised as drift (its slope is bounded by `i32` only): it predicts nothing.
///
/// A pair right at the bound measures a little over it now and then (the sampling interval is
/// counted in whole seconds): up to 5 % over still counts, as the bound itself.
#[inline]
pub fn usable_drift_slope(slope_ns_per_s: i32) -> i32 {
    let max = MAX_DRIFT_SLOPE_NS_PER_S;
    if slope_ns_per_s.unsigned_abs() > (max + max / 20) as u32 {
        0
    } else {
        slope_ns_per_s.clamp(-max, max)
    }
}

#[inline]
fn extrapolate_metric_offset(offset_ns: i64, slope_ns_per_s: i32, dt_s: i64) -> i64 {
    let slope_ns_per_s = usable_drift_slope(slope_ns_per_s);
    let clamped_dt = dt_s.clamp(0, 600) as i128;
    let pred = (offset_ns as i128) + (slope_ns_per_s as i128) * clamped_dt;
    pred.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// `MsgType 11` (`MetricLsa`): unacked soft-state delay/jitter/loss/drift telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricLsaPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u32,
    pub caps16: u16,
    pub frag_idx: u8,
    pub frag_cnt: u8,
    /// `W5 #1` (Rule E5): `payload[1] = ceil(metric_refresh_s / 2)` (`3..=150`; `0` = v0.6 unknown).
    pub refresh_hint_2s: u8,
    pub entries: Vec<MetricAdjEntry>,
}

/// Single origin version digest carried in `Csnp` (`MsgType 12`, 14 B on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsnpEntry {
    pub origin: NodeId,
    pub boot_epoch: u64,
    pub seq: u32,
}

/// `MsgType 12` (`Csnp`): per-adjacency periodic summary of live `StructureLsa` versions (p2p).
/// Carries an explicit inclusive `[range_start, range_end]` origin range so multi-chunk CSNPs
/// at `N > 64` never trigger cross-chunk repair storms (`P0-2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsnpPacket {
    pub src: NodeId,
    pub dst: NodeId,
    pub boot_epoch: u64,
    pub seq: u32,
    pub range_start: u16,
    pub range_end: u16,
    pub entries: Vec<CsnpEntry>,
}

/// `MsgType 13` (`StructureAck`): per-hop explicit acknowledgement for a `StructureLsa` (p2p).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructureAckPacket {
    pub src: NodeId,
    pub dst: NodeId,
    pub boot_epoch: u64,
    pub seq: u32,
    pub acked_origin: NodeId,
    pub acked_boot_epoch: u64,
    pub acked_seq: u32,
}

/// `MsgType 14` (`DynFloodTopo`): RFC 9667 dynamic flooding topology placeholder (format-defined
/// only in `v0.6.0`; behavior deferred to `v0.8.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynFloodTopoPacket {
    pub origin: NodeId,
    pub ttl: u8,
    pub boot_epoch: u64,
    pub seq: u32,
    pub area_leader: NodeId,
    pub topo_gen: u32,
    pub enabled_edges: Vec<(NodeId, NodeId)>,
}

// ---- Wire Encoders & Decoders ----

pub fn encode_structure_lsa_payload(pkt: &StructureLsaPacket) -> Result<Vec<u8>, WireError> {
    if pkt.entries.len() > MAX_STRUCTURE_ADJS {
        return Err(WireError::TooManyEntries(pkt.entries.len()));
    }
    let mut out = Vec::with_capacity(4 + pkt.entries.len() * 16);
    out.extend_from_slice(&pkt.attr_gen16.to_be_bytes());
    out.push(pkt.entries.len() as u8);
    out.push(pkt.refresh_hint_30s); // W5 #1 Rule E5 (0 on v0.6.0)
    for e in &pkt.entries {
        if e.transports.len() > 4 {
            return Err(WireError::TooManyEntries(e.transports.len()));
        }
        out.extend_from_slice(&e.peer_id.get().to_be_bytes());
        out.extend_from_slice(&e.ua_sid.to_be_bytes());
        out.push(e.flags);
        out.push(e.transports.len() as u8);
        out.extend_from_slice(&e.effective_mtu.to_be_bytes());
        out.extend_from_slice(&e.capacity_mbps_x10.to_be_bytes());
        for t in &e.transports {
            out.push(t.tx_id.get());
            out.push(t.flags);
            out.extend_from_slice(&t.effective_mtu.to_be_bytes());
        }
    }
    Ok(out)
}

pub fn decode_structure_lsa_payload(
    hdr: &V3Header,
    payload: &[u8],
) -> Result<StructureLsaPacket, WireError> {
    if hdr.msg_type != MsgType::StructureLsa || payload.len() < 4 {
        return Err(WireError::BadLength);
    }
    let attr_gen16 = u16::from_be_bytes([payload[0], payload[1]]);
    let count = payload[2] as usize;
    let refresh_hint_30s = payload[3];
    if count > MAX_STRUCTURE_ADJS {
        return Err(WireError::TooManyEntries(count));
    }
    let mut off = 4usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 12 > payload.len() {
            return Err(WireError::BadLength);
        }
        let peer_id = NodeId::new(u16::from_be_bytes([payload[off], payload[off + 1]]))
            .map_err(WireError::BadNodeId)?;
        let ua_sid = u16::from_be_bytes([payload[off + 2], payload[off + 3]]);
        let flags = payload[off + 4];
        let n_tx = payload[off + 5] as usize;
        if n_tx > 4 {
            return Err(WireError::TooManyEntries(n_tx));
        }
        let effective_mtu = u16::from_be_bytes([payload[off + 6], payload[off + 7]]);
        let capacity_mbps_x10 = u32::from_be_bytes(payload[off + 8..off + 12].try_into().unwrap());
        off += 12;
        if off + n_tx * 4 > payload.len() {
            return Err(WireError::BadLength);
        }
        let mut transports = Vec::with_capacity(n_tx);
        for _ in 0..n_tx {
            let tx_id = TransportId::new(payload[off]).map_err(|_| WireError::BadLength)?;
            let tflags = payload[off + 1];
            let tmtu = u16::from_be_bytes([payload[off + 2], payload[off + 3]]);
            off += 4;
            transports.push(StructureTransportEntry {
                tx_id,
                flags: tflags,
                effective_mtu: tmtu,
            });
        }
        entries.push(StructureAdjEntry {
            peer_id,
            ua_sid,
            flags,
            effective_mtu,
            capacity_mbps_x10,
            transports,
        });
    }
    if off != payload.len() {
        return Err(WireError::BadLength);
    }
    Ok(StructureLsaPacket {
        origin: hdr.node_id,
        ttl: hdr.ttl,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        caps16: hdr.caps16,
        attr_gen16,
        refresh_hint_30s,
        entries,
    })
}

pub fn encode_v3_structure_lsa(
    pkt: &StructureLsaPacket,
    identity: &NodeIdentity,
) -> Result<Vec<u8>, WireError> {
    let payload = encode_structure_lsa_payload(pkt)?;
    let hdr = V3Header {
        ttl: pkt.ttl,
        msg_type: MsgType::StructureLsa,
        ttl_init: pkt.ttl,
        node_id: pkt.origin,
        caps16: pkt.caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: 0,
        payload_len: 0,
    };
    encode_v3_flooded_frame(hdr, &payload, identity)
}

pub fn encode_metric_lsa_payload(pkt: &MetricLsaPacket) -> Result<Vec<u8>, WireError> {
    if pkt.entries.len() > MAX_METRIC_ADJS {
        return Err(WireError::TooManyEntries(pkt.entries.len()));
    }
    let mut out = Vec::with_capacity(2 + pkt.entries.len() * METRIC_ADJ_ENTRY_LEN);
    out.push(pkt.entries.len() as u8);
    out.push(pkt.refresh_hint_2s); // W5 #1 Rule E5 (0 on v0.6.0)
    for e in &pkt.entries {
        out.extend_from_slice(&e.peer_id.get().to_be_bytes());
        out.push(e.flags);
        out.extend_from_slice(&e.peer_epoch.to_be_bytes());
        out.extend_from_slice(&e.raw_offset_ns.to_be_bytes());
        out.extend_from_slice(&e.baseline_offset_ns.to_be_bytes());
        out.extend_from_slice(&e.baseline_slope_ns_per_s.to_be_bytes());
        out.extend_from_slice(&e.p95_offset_ns.to_be_bytes());
        out.extend_from_slice(&e.jitter_us.to_be_bytes());
        out.extend_from_slice(&e.loss_long_ppm.to_be_bytes());
        out.extend_from_slice(&e.loss_short_ppm.to_be_bytes());
        out.extend_from_slice(&e.residual_mbps_x10.to_be_bytes());
        out.extend_from_slice(&e.indep_rtt_us.to_be_bytes());
    }
    Ok(out)
}

pub fn decode_metric_lsa_payload(
    hdr: &V3Header,
    payload: &[u8],
) -> Result<MetricLsaPacket, WireError> {
    if hdr.msg_type != MsgType::MetricLsa || payload.len() < 2 {
        return Err(WireError::BadLength);
    }
    let count = payload[0] as usize;
    let refresh_hint_2s = payload[1];
    if count > MAX_METRIC_ADJS || payload.len() != 2 + count * METRIC_ADJ_ENTRY_LEN {
        return Err(WireError::BadLength);
    }
    let mut off = 2usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let peer_id = NodeId::new(u16::from_be_bytes([payload[off], payload[off + 1]]))
            .map_err(WireError::BadNodeId)?;
        let flags = payload[off + 2];
        let peer_epoch = u64::from_be_bytes(payload[off + 3..off + 11].try_into().unwrap());
        let raw_offset_ns = i64::from_be_bytes(payload[off + 11..off + 19].try_into().unwrap());
        let baseline_offset_ns =
            i64::from_be_bytes(payload[off + 19..off + 27].try_into().unwrap());
        let baseline_slope_ns_per_s =
            i32::from_be_bytes(payload[off + 27..off + 31].try_into().unwrap());
        let p95_offset_ns = i64::from_be_bytes(payload[off + 31..off + 39].try_into().unwrap());
        let jitter_us = u32::from_be_bytes(payload[off + 39..off + 43].try_into().unwrap());
        let loss_long_ppm = u32::from_be_bytes(payload[off + 43..off + 47].try_into().unwrap());
        let loss_short_ppm = u32::from_be_bytes(payload[off + 47..off + 51].try_into().unwrap());
        let residual_mbps_x10 = u32::from_be_bytes(payload[off + 51..off + 55].try_into().unwrap());
        let indep_rtt_us = u32::from_be_bytes(payload[off + 55..off + 59].try_into().unwrap());
        off += METRIC_ADJ_ENTRY_LEN;
        entries.push(MetricAdjEntry {
            peer_id,
            flags,
            peer_epoch,
            raw_offset_ns,
            baseline_offset_ns,
            baseline_slope_ns_per_s,
            p95_offset_ns,
            jitter_us,
            loss_long_ppm,
            loss_short_ppm,
            residual_mbps_x10,
            indep_rtt_us,
        });
    }
    Ok(MetricLsaPacket {
        origin: hdr.node_id,
        ttl: hdr.ttl,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        caps16: hdr.caps16,
        frag_idx: hdr.frag_idx(),
        frag_cnt: hdr.frag_cnt(),
        refresh_hint_2s,
        entries,
    })
}

pub fn encode_v3_metric_lsa(
    pkt: &MetricLsaPacket,
    caps16: u16,
    identity: &NodeIdentity,
) -> Result<Vec<u8>, WireError> {
    let payload = encode_metric_lsa_payload(pkt)?;
    let hdr = V3Header {
        ttl: pkt.ttl,
        msg_type: MsgType::MetricLsa,
        ttl_init: pkt.ttl,
        node_id: pkt.origin,
        caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: V3Header::pack_frag(pkt.frag_idx, pkt.frag_cnt),
        payload_len: 0,
    };
    encode_v3_flooded_frame(hdr, &payload, identity)
}

pub fn encode_csnp_payload(pkt: &CsnpPacket) -> Result<Vec<u8>, WireError> {
    if pkt.entries.len() > MAX_CSNP_ENTRIES
        || pkt.range_start == 0
        || pkt.range_start > pkt.range_end
    {
        return Err(WireError::BadLength);
    }
    let mut out = Vec::with_capacity(8 + pkt.entries.len() * CSNP_ENTRY_LEN);
    out.extend_from_slice(&pkt.dst.get().to_be_bytes());
    out.push(pkt.entries.len() as u8);
    out.push(0); // flags (reserved)
    out.extend_from_slice(&pkt.range_start.to_be_bytes());
    out.extend_from_slice(&pkt.range_end.to_be_bytes());
    for e in &pkt.entries {
        out.extend_from_slice(&e.origin.get().to_be_bytes());
        out.extend_from_slice(&e.boot_epoch.to_be_bytes());
        out.extend_from_slice(&e.seq.to_be_bytes());
    }
    Ok(out)
}

pub fn decode_csnp_payload(hdr: &V3Header, payload: &[u8]) -> Result<CsnpPacket, WireError> {
    if hdr.msg_type != MsgType::Csnp || payload.len() < 8 {
        return Err(WireError::BadLength);
    }
    let dst =
        NodeId::new(u16::from_be_bytes([payload[0], payload[1]])).map_err(WireError::BadNodeId)?;
    let count = payload[2] as usize;
    let range_start = u16::from_be_bytes([payload[4], payload[5]]);
    let range_end = u16::from_be_bytes([payload[6], payload[7]]);
    if count > MAX_CSNP_ENTRIES
        || range_start == 0
        || range_start > range_end
        || payload.len() != 8 + count * CSNP_ENTRY_LEN
    {
        return Err(WireError::BadLength);
    }
    let mut off = 8usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let origin = NodeId::new(u16::from_be_bytes([payload[off], payload[off + 1]]))
            .map_err(WireError::BadNodeId)?;
        let boot_epoch = u64::from_be_bytes(payload[off + 2..off + 10].try_into().unwrap());
        let seq = u32::from_be_bytes(payload[off + 10..off + 14].try_into().unwrap());
        off += CSNP_ENTRY_LEN;
        entries.push(CsnpEntry {
            origin,
            boot_epoch,
            seq,
        });
    }
    Ok(CsnpPacket {
        src: hdr.node_id,
        dst,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        range_start,
        range_end,
        entries,
    })
}

pub fn encode_v3_csnp(
    pkt: &CsnpPacket,
    caps16: u16,
    pair_mac_key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    let payload = encode_csnp_payload(pkt)?;
    let hdr = V3Header {
        ttl: 1,
        msg_type: MsgType::Csnp,
        ttl_init: 1,
        node_id: pkt.src,
        caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: 0,
        payload_len: 0,
    };
    encode_v3_p2p_frame(hdr, &payload, pair_mac_key)
}

pub fn encode_structure_ack_payload(pkt: &StructureAckPacket) -> [u8; STRUCTURE_ACK_PAYLOAD_LEN] {
    let mut out = [0u8; STRUCTURE_ACK_PAYLOAD_LEN];
    out[0..2].copy_from_slice(&pkt.dst.get().to_be_bytes());
    out[2..4].copy_from_slice(&pkt.acked_origin.get().to_be_bytes());
    out[4..12].copy_from_slice(&pkt.acked_boot_epoch.to_be_bytes());
    out[12..16].copy_from_slice(&pkt.acked_seq.to_be_bytes());
    out
}

pub fn decode_structure_ack_payload(
    hdr: &V3Header,
    payload: &[u8],
) -> Result<StructureAckPacket, WireError> {
    if hdr.msg_type != MsgType::StructureAck || payload.len() != STRUCTURE_ACK_PAYLOAD_LEN {
        return Err(WireError::BadLength);
    }
    let dst =
        NodeId::new(u16::from_be_bytes([payload[0], payload[1]])).map_err(WireError::BadNodeId)?;
    let acked_origin =
        NodeId::new(u16::from_be_bytes([payload[2], payload[3]])).map_err(WireError::BadNodeId)?;
    let acked_boot_epoch = u64::from_be_bytes(payload[4..12].try_into().unwrap());
    let acked_seq = u32::from_be_bytes(payload[12..16].try_into().unwrap());
    Ok(StructureAckPacket {
        src: hdr.node_id,
        dst,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        acked_origin,
        acked_boot_epoch,
        acked_seq,
    })
}

pub fn encode_v3_structure_ack(
    pkt: &StructureAckPacket,
    caps16: u16,
    pair_mac_key: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    let payload = encode_structure_ack_payload(pkt);
    let hdr = V3Header {
        ttl: 1,
        msg_type: MsgType::StructureAck,
        ttl_init: 1,
        node_id: pkt.src,
        caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: 0,
        payload_len: 0,
    };
    encode_v3_p2p_frame(hdr, &payload, pair_mac_key)
}

pub fn encode_dyn_flood_topo_payload(pkt: &DynFloodTopoPacket) -> Result<Vec<u8>, WireError> {
    if pkt.enabled_edges.len() > MAX_DYN_FLOOD_EDGES {
        return Err(WireError::TooManyEntries(pkt.enabled_edges.len()));
    }
    let mut out = Vec::with_capacity(8 + pkt.enabled_edges.len() * 4);
    out.extend_from_slice(&pkt.area_leader.get().to_be_bytes());
    out.extend_from_slice(&pkt.topo_gen.to_be_bytes());
    out.extend_from_slice(&(pkt.enabled_edges.len() as u16).to_be_bytes());
    for &(u, v) in &pkt.enabled_edges {
        out.extend_from_slice(&u.get().to_be_bytes());
        out.extend_from_slice(&v.get().to_be_bytes());
    }
    Ok(out)
}

pub fn decode_dyn_flood_topo_payload(
    hdr: &V3Header,
    payload: &[u8],
) -> Result<DynFloodTopoPacket, WireError> {
    if hdr.msg_type != MsgType::DynFloodTopo || payload.len() < 8 {
        return Err(WireError::BadLength);
    }
    let area_leader =
        NodeId::new(u16::from_be_bytes([payload[0], payload[1]])).map_err(WireError::BadNodeId)?;
    let topo_gen = u32::from_be_bytes(payload[2..6].try_into().unwrap());
    let count = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if count > MAX_DYN_FLOOD_EDGES || payload.len() != 8 + count * 4 {
        return Err(WireError::BadLength);
    }
    let mut off = 8usize;
    let mut enabled_edges = Vec::with_capacity(count);
    for _ in 0..count {
        let u = NodeId::new(u16::from_be_bytes([payload[off], payload[off + 1]]))
            .map_err(WireError::BadNodeId)?;
        let v = NodeId::new(u16::from_be_bytes([payload[off + 2], payload[off + 3]]))
            .map_err(WireError::BadNodeId)?;
        off += 4;
        enabled_edges.push((u, v));
    }
    Ok(DynFloodTopoPacket {
        origin: hdr.node_id,
        ttl: hdr.ttl,
        boot_epoch: hdr.boot_epoch,
        seq: hdr.seq,
        area_leader,
        topo_gen,
        enabled_edges,
    })
}

pub fn encode_v3_dyn_flood_topo(
    pkt: &DynFloodTopoPacket,
    caps16: u16,
    identity: &NodeIdentity,
) -> Result<Vec<u8>, WireError> {
    let payload = encode_dyn_flood_topo_payload(pkt)?;
    let hdr = V3Header {
        ttl: pkt.ttl,
        msg_type: MsgType::DynFloodTopo,
        ttl_init: pkt.ttl,
        node_id: pkt.origin,
        caps16,
        boot_epoch: pkt.boot_epoch,
        seq: pkt.seq,
        probe_interval_log2: 0,
        frag: 0,
        payload_len: 0,
    };
    encode_v3_flooded_frame(hdr, &payload, identity)
}

// ---- Reliable StructureLSA DB + CSNP + Per-Hop Ack State Machine (A3) ----

/// Stored verified `StructureLsa` together with its original signed wire bytes (so CSNP repair
/// and per-hop retransmit replay the origin's authentic Ed25519 signature without re-signing).
#[derive(Debug, Clone)]
pub struct StoredStructureLsa {
    pub packet: StructureLsaPacket,
    pub signed_wire: Vec<u8>,
    pub received_raw_ns: i64,
    /// Per-entry lengthen-only TTL in nanoseconds (`W5 #1` / Rule W3: `3 * max(local, advertised)`).
    pub ttl_ns: i64,
}

#[derive(Debug, Clone)]
struct PendingAck {
    boot_epoch: u64,
    seq: u32,
    next_retry_raw_ns: i64,
    retries: u8,
    wire: std::sync::Arc<[u8]>,
}

/// Reliable `StructureLsa` database with per-hop `StructureAck` retransmission (`2*RTT + 50 ms`),
/// per-peer ack high-water marks, per-peer retransmit budgets (max 16/call oldest-first), and
/// periodic/targeted `Csnp` summary reconciliation (`A3` + `W5 #1/#2`).
#[derive(Debug)]
pub struct StructureDb {
    entries: BTreeMap<NodeId, StoredStructureLsa>,
    /// `origin -> (boot_epoch, seq, last_seen_raw_ns)` (Gate W1 P1-5: aged out after expiry).
    highest_seen: BTreeMap<NodeId, (u64, u32, i64)>,
    pending_acks: BTreeMap<(NodeId, NodeId), PendingAck>,
    /// Per-peer acknowledged version high-water marks `(peer_id, origin) -> (boot_epoch, seq)` (`W5 #2`).
    acked_hw: BTreeMap<(NodeId, NodeId), (u64, u32)>,
    max_origins: usize,
    ttl_ns: i64,
}

impl StructureDb {
    pub fn new(ttl_s: u64, max_origins: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            highest_seen: BTreeMap::new(),
            pending_acks: BTreeMap::new(),
            acked_hw: BTreeMap::new(),
            max_origins: max_origins.max(2),
            ttl_ns: (ttl_s.max(30) as i64).saturating_mul(1_000_000_000),
        }
    }

    pub fn would_reject_stale_or_dup(&self, origin: NodeId, boot_epoch: u64, seq: u32) -> bool {
        self.highest_seen
            .get(&origin)
            .is_some_and(|&(ep, sq, _)| (boot_epoch, seq) <= (ep, sq))
    }

    /// Accepts a verified `StructureLsa` (or updates local origin's entry), returning `true` iff
    /// strictly newer than `highest_seen`. Applies lengthen-only per-entry TTL (`W5 #1` / Rule W3).
    pub fn accept(
        &mut self,
        packet: StructureLsaPacket,
        signed_wire: Vec<u8>,
        now_raw_ns: i64,
    ) -> bool {
        let origin = packet.origin;
        let ver = (packet.boot_epoch, packet.seq);
        if self
            .highest_seen
            .get(&origin)
            .is_some_and(|&(ep, sq, _)| ver <= (ep, sq))
        {
            return false;
        }
        if !self.entries.contains_key(&origin) && self.entries.len() >= self.max_origins {
            return false;
        }
        let adv_ttl_ns = decode_structure_refresh_hint_s(packet.refresh_hint_30s)
            .map(|s| (s.saturating_mul(3) as i64).saturating_mul(1_000_000_000))
            .unwrap_or(0);
        let entry_ttl_ns = self.ttl_ns.max(adv_ttl_ns);
        self.highest_seen
            .insert(origin, (packet.boot_epoch, packet.seq, now_raw_ns));
        self.entries.insert(
            origin,
            StoredStructureLsa {
                packet,
                signed_wire,
                received_raw_ns: now_raw_ns,
                ttl_ns: entry_ttl_ns,
            },
        );
        true
    }

    /// Removes all stored entries, replay high-water marks, pending acks, and peer ack watermarks
    /// referencing `origin` (used on registry revocation reload, W5 #6).
    pub fn purge_origin(&mut self, origin: NodeId) {
        self.entries.remove(&origin);
        self.highest_seen.remove(&origin);
        self.pending_acks
            .retain(|&(peer, orig), _| peer != origin && orig != origin);
        self.acked_hw
            .retain(|&(peer, orig), _| peer != origin && orig != origin);
    }

    pub fn get(&self, origin: NodeId) -> Option<&StoredStructureLsa> {
        self.entries.get(&origin)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` iff every node in `nodes` (other than `me`, which is checked locally)
    /// advertises all bits in `cap_mask` via its live `StructureLsa`.
    pub fn all_nodes_advertise_caps16(
        &self,
        nodes: &[NodeId],
        me: NodeId,
        local_caps16: u16,
        cap_mask: u16,
    ) -> bool {
        if (local_caps16 & cap_mask) != cap_mask {
            return false;
        }
        for &n in nodes {
            if n == me {
                continue;
            }
            let Some(st) = self.entries.get(&n) else {
                return false;
            };
            if (st.packet.caps16 & cap_mask) != cap_mask {
                return false;
            }
        }
        true
    }

    /// Records that `peer_id` has acknowledged (or delivered) `(origin, boot_epoch, seq)` (`W5 #2`),
    /// monotonically advancing `acked_hw[(peer_id, origin)]` and clearing any covered pending ack.
    pub fn record_peer_acked(
        &mut self,
        peer_id: NodeId,
        origin: NodeId,
        boot_epoch: u64,
        seq: u32,
    ) {
        let ver = (boot_epoch, seq);
        let key = (peer_id, origin);
        let global_cap = self.max_origins.saturating_mul(64).max(4096);
        match self.acked_hw.get_mut(&key) {
            Some(existing) => {
                if ver > *existing {
                    *existing = ver;
                }
            }
            None => {
                if self.acked_hw.len() < global_cap {
                    self.acked_hw.insert(key, ver);
                }
            }
        }
        if let Some(pa) = self.pending_acks.get(&key) {
            if ver >= (pa.boot_epoch, pa.seq) {
                self.pending_acks.remove(&key);
            }
        }
    }

    /// Records a transmitted `StructureLsa` awaiting per-hop `StructureAck` from `peer_id`.
    /// Skips tracking if `(peer_id, origin)` is already acked at an equal or newer version (`W5 #2`).
    /// Retransmit deadline is `now + 2 * rtt_ms + 50 ms` (`A3`).
    #[allow(clippy::too_many_arguments)]
    pub fn track_pending_ack(
        &mut self,
        peer_id: NodeId,
        origin: NodeId,
        boot_epoch: u64,
        seq: u32,
        wire: std::sync::Arc<[u8]>,
        rtt_ms: f64,
        now_raw_ns: i64,
    ) {
        if self
            .acked_hw
            .get(&(peer_id, origin))
            .is_some_and(|&acked| (boot_epoch, seq) <= acked)
        {
            return;
        }
        if let Some(existing) = self.pending_acks.get(&(peer_id, origin)) {
            if (boot_epoch, seq) <= (existing.boot_epoch, existing.seq) {
                return;
            }
        }
        let global_cap = self.max_origins.saturating_mul(64).max(4096);
        if self.pending_acks.len() >= global_cap
            && !self.pending_acks.contains_key(&(peer_id, origin))
        {
            return;
        }
        let lo = NodeId::new(crate::types::MIN_NODE_ID).unwrap();
        let hi = NodeId::new(crate::types::MAX_NODE_ID).unwrap();
        let peer_count = self
            .pending_acks
            .range((peer_id, lo)..=(peer_id, hi))
            .count();
        if peer_count >= self.max_origins && !self.pending_acks.contains_key(&(peer_id, origin)) {
            return;
        }
        let rto_ms = (2.0 * rtt_ms.clamp(1.0, 2000.0) + 50.0) as i64;
        self.pending_acks.insert(
            (peer_id, origin),
            PendingAck {
                boot_epoch,
                seq,
                next_retry_raw_ns: now_raw_ns.saturating_add(rto_ms.saturating_mul(1_000_000)),
                retries: 0,
                wire,
            },
        );
    }

    /// Records the peer's ack watermark (including acks originating from the `DuplicateV3` path)
    /// and clears matching or older pending ack state. Returns `true` iff a pending entry cleared.
    pub fn on_ack(&mut self, ack: &StructureAckPacket) -> bool {
        let had_covered_pending = self
            .pending_acks
            .get(&(ack.src, ack.acked_origin))
            .is_some_and(|pa| (ack.acked_boot_epoch, ack.acked_seq) >= (pa.boot_epoch, pa.seq));
        self.record_peer_acked(
            ack.src,
            ack.acked_origin,
            ack.acked_boot_epoch,
            ack.acked_seq,
        );
        had_covered_pending
    }

    /// Collects due retransmissions (`now_raw_ns >= next_retry_raw_ns`), capping retries at 5
    /// and limiting output to at most 16 frames per peer per call, oldest deadline first (`W5 #2`).
    /// Excess due frames remain untouched and due for subsequent calls.
    pub fn poll_retransmits(
        &mut self,
        now_raw_ns: i64,
        rtt_ms_for: impl Fn(NodeId) -> f64,
    ) -> Vec<(NodeId, std::sync::Arc<[u8]>)> {
        const MAX_PER_PEER_PER_CALL: usize = 16;
        let mut drop_keys = Vec::new();
        let mut due_candidates: Vec<(NodeId, i64, NodeId)> = Vec::new();
        for (&(peer_id, origin), pa) in &self.pending_acks {
            if now_raw_ns >= pa.next_retry_raw_ns {
                if pa.retries >= 5 {
                    drop_keys.push((peer_id, origin));
                } else {
                    due_candidates.push((peer_id, pa.next_retry_raw_ns, origin));
                }
            }
        }
        for k in drop_keys {
            self.pending_acks.remove(&k);
        }
        due_candidates.sort_unstable();

        let mut out = Vec::new();
        let mut cur_peer: Option<NodeId> = None;
        let mut peer_emitted = 0usize;
        for (peer_id, _deadline, origin) in due_candidates {
            if cur_peer != Some(peer_id) {
                cur_peer = Some(peer_id);
                peer_emitted = 0;
            }
            if peer_emitted >= MAX_PER_PEER_PER_CALL {
                continue;
            }
            if let Some(pa) = self.pending_acks.get_mut(&(peer_id, origin)) {
                pa.retries += 1;
                let rto_ms = (2.0 * rtt_ms_for(peer_id).clamp(1.0, 2000.0) + 50.0) as i64;
                let backoff_ms = rto_ms.saturating_mul(1i64 << (pa.retries.min(4) - 1));
                pa.next_retry_raw_ns =
                    now_raw_ns.saturating_add(backoff_ms.saturating_mul(1_000_000));
                out.push((peer_id, std::sync::Arc::clone(&pa.wire)));
                peer_emitted += 1;
            }
        }
        out
    }

    /// Builds a targeted single-origin ranged `CsnpPacket` (`range_start = range_end = origin`)
    /// carrying either our stored stale version of `origin` or an empty entry list if absent.
    /// `v0.6.0` responders repair ONLY `origin` via unchanged `diff_csnp_missing_for_peer` (`W5 #2`).
    pub fn build_targeted_csnp_packet(
        &self,
        src: NodeId,
        dst: NodeId,
        boot_epoch: u64,
        seq_counter: &mut u32,
        target_origin: NodeId,
    ) -> CsnpPacket {
        *seq_counter = seq_counter.wrapping_add(1).max(1);
        let entries = match self.entries.get(&target_origin) {
            Some(st) => vec![CsnpEntry {
                origin: st.packet.origin,
                boot_epoch: st.packet.boot_epoch,
                seq: st.packet.seq,
            }],
            None => Vec::new(),
        };
        CsnpPacket {
            src,
            dst,
            boot_epoch,
            seq: *seq_counter,
            range_start: target_origin.get(),
            range_end: target_origin.get(),
            entries,
        }
    }

    /// Builds ranged `CsnpPacket` chunks summarizing all live `StructureLsa` versions for `dst`.
    /// Each chunk covers an explicit disjoint inclusive origin range `[range_start, range_end]`
    /// partitioning `1..=0xFFFF` so `N > 64` never causes cross-chunk repair storms (`P0-2`).
    pub fn build_csnp_packets(
        &self,
        src: NodeId,
        dst: NodeId,
        boot_epoch: u64,
        seq_counter: &mut u32,
    ) -> Vec<CsnpPacket> {
        let all: Vec<CsnpEntry> = self
            .entries
            .values()
            .map(|st| CsnpEntry {
                origin: st.packet.origin,
                boot_epoch: st.packet.boot_epoch,
                seq: st.packet.seq,
            })
            .collect();
        if all.is_empty() {
            *seq_counter = seq_counter.wrapping_add(1).max(1);
            return vec![CsnpPacket {
                src,
                dst,
                boot_epoch,
                seq: *seq_counter,
                range_start: 1,
                range_end: u16::MAX,
                entries: Vec::new(),
            }];
        }
        let chunks: Vec<&[CsnpEntry]> = all.chunks(MAX_CSNP_ENTRIES).collect();
        let n_chunks = chunks.len();
        let mut out = Vec::with_capacity(n_chunks);
        for (i, chunk) in chunks.iter().enumerate() {
            *seq_counter = seq_counter.wrapping_add(1).max(1);
            let range_start = if i == 0 { 1u16 } else { chunk[0].origin.get() };
            let range_end = if i + 1 == n_chunks {
                u16::MAX
            } else {
                chunks[i + 1][0]
                    .origin
                    .get()
                    .saturating_sub(1)
                    .max(range_start)
            };
            out.push(CsnpPacket {
                src,
                dst,
                boot_epoch,
                seq: *seq_counter,
                range_start,
                range_end,
                entries: chunk.to_vec(),
            });
        }
        out
    }

    /// Compares a peer's ranged `CsnpPacket` against our live `StructureDb`, repairing ONLY
    /// origins inside `[peer_csnp.range_start, peer_csnp.range_end]` where we hold a newer version.
    pub fn diff_csnp_missing_for_peer(&self, peer_csnp: &CsnpPacket) -> Vec<Vec<u8>> {
        let mut peer_versions: BTreeMap<NodeId, (u64, u32)> = BTreeMap::new();
        for e in &peer_csnp.entries {
            peer_versions.insert(e.origin, (e.boot_epoch, e.seq));
        }
        let mut repair_wires = Vec::new();
        for (&origin, st) in &self.entries {
            let oid = origin.get();
            if oid < peer_csnp.range_start || oid > peer_csnp.range_end {
                continue;
            }
            let my_ver = (st.packet.boot_epoch, st.packet.seq);
            let peer_has = peer_versions.get(&origin).copied();
            if peer_has.is_none_or(|pv| pv < my_ver) {
                repair_wires.push(st.signed_wire.clone());
            }
        }
        repair_wires
    }

    pub fn expire(&mut self, now_raw_ns: i64) {
        self.entries
            .retain(|_, st| now_raw_ns.saturating_sub(st.received_raw_ns) <= st.ttl_ns);
        let ttl_ns = self.ttl_ns;
        self.highest_seen.retain(|origin, &mut (_, _, last_ns)| {
            self.entries.contains_key(origin) || now_raw_ns.saturating_sub(last_ns) <= ttl_ns
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A slope outside the 500 ppm drift envelope is a delay step sent as drift by an origin up to
    /// v0.8.0: it must not move the predicted offsets.
    #[test]
    fn a_slope_outside_the_drift_envelope_predicts_nothing() {
        assert_eq!(usable_drift_slope(500_000), 500_000);
        assert_eq!(usable_drift_slope(-500_000), -500_000);
        assert_eq!(usable_drift_slope(525_000), 500_000);
        assert_eq!(usable_drift_slope(-525_000), -500_000);
        for s in [525_001, -525_001, i32::MAX, i32::MIN] {
            assert_eq!(usable_drift_slope(s), 0);
            assert_eq!(extrapolate_metric_offset(10_000_000, s, 600), 10_000_000);
        }
        assert_eq!(
            extrapolate_metric_offset(10_000_000, 50_000, 10),
            10_500_000
        );
    }
    use crate::identity::{
        encode_hex, IdentityVerifyCounters, MeshRegistry, OriginVerifyLimiter, RegistryNodeRecord,
        VerifiedRegistry,
    };
    use crate::wire_v3::{
        verify_v3_flooded_frame, verify_v3_p2p_frame, V3FloodVerifyResult, CAP16_FAD_SEMANTICS_2,
        CAP16_MULTI_CONTAINER, CAP16_UA_ADVERT, CAP16_V3,
    };

    fn mk_pair() -> (
        NodeIdentity,
        NodeIdentity,
        VerifiedRegistry,
        VerifiedRegistry,
    ) {
        let admin_seed = [0xAA; 32];
        let admin = NodeIdentity::from_seed(admin_seed).unwrap();
        let id1 = NodeIdentity::from_seed([0x11; 32]).unwrap();
        let id2 = NodeIdentity::from_seed([0x22; 32]).unwrap();
        let mut reg = MeshRegistry {
            generation: 1,
            admin_sig: String::new(),
            nodes: vec![
                RegistryNodeRecord {
                    node_id: 1,
                    ed25519_pk: encode_hex(&id1.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
                RegistryNodeRecord {
                    node_id: 2,
                    ed25519_pk: encode_hex(&id2.ed25519_pk()),
                    roles: vec!["node".into()],
                    revoked: false,
                },
            ],
        };
        reg.sign_with_admin(admin_seed).unwrap();
        let vr1 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(1).unwrap(), &id1)
            .unwrap();
        let vr2 = VerifiedRegistry::build(&reg, &admin.ed25519_pk(), NodeId::new(2).unwrap(), &id2)
            .unwrap();
        (id1, id2, vr1, vr2)
    }

    #[test]
    fn v3_structure_metric_csnp_ack_dynflood_kats() {
        let (id1, _id2, _vr1, vr2) = mk_pair();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let caps = CAP16_V3 | CAP16_UA_ADVERT | CAP16_MULTI_CONTAINER | CAP16_FAD_SEMANTICS_2;
        let mut lim = OriginVerifyLimiter::default();
        let mut cnt = IdentityVerifyCounters::default();

        // 1) StructureLsa (type 10)
        let sp = StructureLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            seq: 7,
            caps16: caps,
            attr_gen16: 3,
            refresh_hint_30s: encode_structure_refresh_hint(300),
            entries: vec![StructureAdjEntry {
                peer_id: n2,
                ua_sid: default_ua_sid(n2),
                flags: 2,
                effective_mtu: 1420,
                capacity_mbps_x10: 10_000,
                transports: vec![
                    StructureTransportEntry {
                        tx_id: TransportId::PRIMARY,
                        flags: 1,
                        effective_mtu: 1420,
                    },
                    StructureTransportEntry {
                        tx_id: TransportId::new(2).unwrap(),
                        flags: 1,
                        effective_mtu: 1400,
                    },
                ],
            }],
        };
        assert_eq!(sp.entries[0].ua_sid, 0xE002);
        let swire = encode_v3_structure_lsa(&sp, &id1).unwrap();
        let V3FloodVerifyResult::Accepted { hdr, payload } =
            verify_v3_flooded_frame(&swire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("StructureLsa verify failed");
        };
        assert_eq!(decode_structure_lsa_payload(&hdr, payload).unwrap(), sp);

        // 2) MetricLsa (type 11) + drift extrapolation
        let mp = MetricLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            seq: 8,
            caps16: caps,
            frag_idx: 0,
            frag_cnt: 0,
            refresh_hint_2s: encode_metric_refresh_hint(30),
            entries: vec![MetricAdjEntry {
                peer_id: n2,
                flags: 2,
                peer_epoch: 200,
                raw_offset_ns: 15_000_000,
                baseline_offset_ns: 12_000_000,
                baseline_slope_ns_per_s: 50_000, // +50 us/s drift
                p95_offset_ns: 16_000_000,
                jitter_us: 250,
                loss_long_ppm: 100,
                loss_short_ppm: 0,
                residual_mbps_x10: 8500,
                indep_rtt_us: 24_000,
            }],
        };
        assert_eq!(mp.entries[0].extrapolated_baseline_ns(10), 12_500_000);
        let mut actual = mp.entries[0];
        actual.raw_offset_ns = 14_000_000;
        actual.baseline_offset_ns = 14_000_000;
        actual.p95_offset_ns = 18_000_000;
        assert!(!mp.entries[0].exceeds_metric_significance(&actual, 10)); // baseline +1.5 ms < 5 ms
        actual.raw_offset_ns = 18_000_000;
        actual.baseline_offset_ns = 18_000_000;
        assert!(mp.entries[0].exceeds_metric_significance(&actual, 10)); // baseline +5.5 ms >= 5 ms

        let mut large_clock_offset = mp.entries[0];
        let ten_days_ns = 10_i64 * 24 * 60 * 60 * 1_000_000_000;
        large_clock_offset.raw_offset_ns = ten_days_ns + 12_000_000;
        large_clock_offset.baseline_offset_ns = ten_days_ns + 12_000_000;
        large_clock_offset.p95_offset_ns = ten_days_ns + 16_000_000;
        let mut changed_at_large_offset = large_clock_offset;
        changed_at_large_offset.raw_offset_ns += 6_000_000;
        changed_at_large_offset.baseline_offset_ns += 6_000_000;
        changed_at_large_offset.p95_offset_ns += 6_000_000;
        assert!(large_clock_offset.exceeds_metric_significance(&changed_at_large_offset, 10));
        let mwire = encode_v3_metric_lsa(&mp, caps, &id1).unwrap();
        let V3FloodVerifyResult::Accepted { hdr, payload } =
            verify_v3_flooded_frame(&mwire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("MetricLsa verify failed");
        };
        assert_eq!(decode_metric_lsa_payload(&hdr, payload).unwrap(), mp);

        // 3) Csnp (type 12) + StructureAck (type 13) p2p pair-MAC
        let pair_key = vr2.pair_mac_key(n1).unwrap();
        let csnp = CsnpPacket {
            src: n1,
            dst: n2,
            boot_epoch: 100,
            seq: 1,
            range_start: 1,
            range_end: u16::MAX,
            entries: vec![CsnpEntry {
                origin: n1,
                boot_epoch: 100,
                seq: 7,
            }],
        };
        let cwire = encode_v3_csnp(&csnp, caps, &pair_key).unwrap();
        let (ch, cp) = verify_v3_p2p_frame(&cwire, &vr2, &mut cnt).unwrap();
        assert_eq!(decode_csnp_payload(&ch, cp).unwrap(), csnp);

        let ack = StructureAckPacket {
            src: n1,
            dst: n2,
            boot_epoch: 100,
            seq: 2,
            acked_origin: n2,
            acked_boot_epoch: 200,
            acked_seq: 11,
        };
        let awire = encode_v3_structure_ack(&ack, caps, &pair_key).unwrap();
        let (ah, ap) = verify_v3_p2p_frame(&awire, &vr2, &mut cnt).unwrap();
        assert_eq!(decode_structure_ack_payload(&ah, ap).unwrap(), ack);

        // 4) DynFloodTopo (type 14) format-defined only
        let df = DynFloodTopoPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            seq: 9,
            area_leader: n1,
            topo_gen: 1,
            enabled_edges: vec![(n1, n2)],
        };
        let dwire = encode_v3_dyn_flood_topo(&df, caps, &id1).unwrap();
        let V3FloodVerifyResult::Accepted { hdr, payload } =
            verify_v3_flooded_frame(&dwire, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("DynFloodTopo verify failed");
        };
        assert_eq!(decode_dyn_flood_topo_payload(&hdr, payload).unwrap(), df);
    }

    #[test]
    fn csnp_repairs_lost_structure_lsa() {
        let (id1, _id2, _vr1, vr2) = mk_pair();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut db1 = StructureDb::new(300, 64);
        let mut db2 = StructureDb::new(300, 64);

        let sp = StructureLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 50,
            seq: 3,
            caps16: CAP16_V3 | CAP16_UA_ADVERT,
            attr_gen16: 1,
            refresh_hint_30s: 10,
            entries: vec![StructureAdjEntry {
                peer_id: n2,
                ua_sid: default_ua_sid(n2),
                flags: 2,
                effective_mtu: 1420,
                capacity_mbps_x10: 5000,
                transports: vec![],
            }],
        };
        let wire = encode_v3_structure_lsa(&sp, &id1).unwrap();
        assert!(db1.accept(sp.clone(), wire, 1_000_000_000));
        // Simulate lost flood packet: db2 does NOT have n1's StructureLsa.
        assert!(db2.get(n1).is_none());

        // Node 2 sends periodic CSNP (empty summary of n1) -> Node 1 diffs and sends repair frame!
        let mut seq2 = 0u32;
        let peer_csnp = CsnpPacket {
            src: n2,
            dst: n1,
            boot_epoch: 60,
            seq: 1,
            range_start: 1,
            range_end: u16::MAX,
            entries: vec![],
        };
        let _ = db2.build_csnp_packets(n2, n1, 60, &mut seq2);
        let repairs = db1.diff_csnp_missing_for_peer(&peer_csnp);
        assert_eq!(repairs.len(), 1);

        // Node 2 verifies the replayed origin-signed wire and repairs its StructureDb!
        let mut lim = OriginVerifyLimiter::default();
        let mut cnt = IdentityVerifyCounters::default();
        let V3FloodVerifyResult::Accepted { hdr, payload } =
            verify_v3_flooded_frame(&repairs[0], &vr2, &mut lim, &mut cnt, 2_000_000_000, |_| {
                false
            })
        else {
            panic!("repair frame failed Ed25519 verify");
        };
        let dec = decode_structure_lsa_payload(&hdr, payload).unwrap();
        assert!(db2.accept(dec, repairs[0].clone(), 2_000_000_000));
        assert_eq!(db2.get(n1).unwrap().packet, sp);

        // Next CSNP from Node 2 now includes n1@(50, 3) -> diff produces 0 repairs!
        let csnps = db2.build_csnp_packets(n2, n1, 60, &mut seq2);
        assert_eq!(csnps.len(), 1);
        assert!(db1.diff_csnp_missing_for_peer(&csnps[0]).is_empty());
    }

    #[test]
    fn multi_container_disabled_without_stage0_pass() {
        assert!(stage0_multi_container_verified_for_kernel(
            "6.12.117+deb13-cloud-amd64"
        ));
        assert!(stage0_multi_container_verified_for_kernel("7.0.14-34-pve"));
        assert!(!stage0_multi_container_verified_for_kernel("6.6.44-lts"));
        assert!(!stage0_multi_container_verified_for_kernel(
            "6.1.0-28-amd64"
        ));
        assert!(!stage0_multi_container_verified_for_kernel(""));
    }

    /// P0-2 gate: multi-chunk CSNP at N=300 (5 chunks) produces 0 repairs when synced and
    /// repairs ONLY the 1 missing origin when a single entry is deleted.
    #[test]
    fn csnp_multi_chunk_n300_zero_repairs_when_synced() {
        let mut db1 = StructureDb::new(300, 512);
        let mut db2 = StructureDb::new(300, 512);
        for i in 1u16..=300 {
            let orig = NodeId::new(i).unwrap();
            let sp = StructureLsaPacket {
                origin: orig,
                ttl: 4,
                boot_epoch: 10,
                seq: 1,
                caps16: CAP16_V3,
                attr_gen16: 0,
                refresh_hint_30s: 10,
                entries: Vec::new(),
            };
            db1.accept(sp.clone(), vec![i as u8], 1_000_000_000);
            if i != 137 {
                db2.accept(sp, vec![i as u8], 1_000_000_000);
            }
        }
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let mut seq = 0u32;
        let chunks = db2.build_csnp_packets(n2, n1, 10, &mut seq);
        assert_eq!(chunks.len(), 5);
        let mut repairs = Vec::new();
        for c in &chunks {
            repairs.extend(db1.diff_csnp_missing_for_peer(c));
        }
        assert_eq!(
            repairs.len(),
            1,
            "expected exactly 1 repair for missing origin 137"
        );
        assert_eq!(repairs[0], vec![137u8]);

        // Once origin 137 is present in db2, all 5 chunks produce 0 repairs.
        db2.accept(
            db1.get(NodeId::new(137).unwrap()).unwrap().packet.clone(),
            vec![137],
            2_000_000_000,
        );
        let synced_chunks = db2.build_csnp_packets(n2, n1, 10, &mut seq);
        assert_eq!(synced_chunks.len(), 5);
        for c in &synced_chunks {
            assert!(db1.diff_csnp_missing_for_peer(c).is_empty());
        }
    }

    /// Rule E5 KAT: verbatim v0.6.0 decoders never read `StructureLsa` `payload[3]` or
    /// `MetricLsa` `payload[1]`, and both bytes sit inside the Ed25519 signature.
    #[test]
    fn v06_decoder_ignores_refresh_hint() {
        let (id1, _id2, _vr1, vr2) = mk_pair();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let caps = CAP16_V3 | CAP16_UA_ADVERT;

        let sp = StructureLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 77,
            seq: 3,
            caps16: caps,
            attr_gen16: 9,
            refresh_hint_30s: encode_structure_refresh_hint(1200), // 40 (nonzero)
            entries: vec![StructureAdjEntry {
                peer_id: n2,
                ua_sid: default_ua_sid(n2),
                flags: 2,
                effective_mtu: 1420,
                capacity_mbps_x10: 10_000,
                transports: vec![],
            }],
        };
        let sp_zero = StructureLsaPacket {
            refresh_hint_30s: 0,
            ..sp.clone()
        };
        let wire_nz = encode_v3_structure_lsa(&sp, &id1).unwrap();
        let wire_z = encode_v3_structure_lsa(&sp_zero, &id1).unwrap();

        let mut lim = OriginVerifyLimiter::default();
        let mut cnt = IdentityVerifyCounters::default();
        let V3FloodVerifyResult::Accepted {
            hdr: h_nz,
            payload: p_nz,
        } = verify_v3_flooded_frame(&wire_nz, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("nonzero structure hint failed verify");
        };
        let V3FloodVerifyResult::Accepted {
            hdr: h_z,
            payload: p_z,
        } = verify_v3_flooded_frame(&wire_z, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("zero structure hint failed verify");
        };
        assert_eq!(p_nz[3], 40);
        assert_eq!(p_z[3], 0);
        // Verbatim v0.6.0 decoder ignores payload[3]: bytes [0..3] and [4..] are identical.
        assert_eq!(&p_nz[..3], &p_z[..3]);
        assert_eq!(&p_nz[4..], &p_z[4..]);
        let dec_nz = decode_structure_lsa_payload(&h_nz, p_nz).unwrap();
        let dec_z = decode_structure_lsa_payload(&h_z, p_z).unwrap();
        assert_eq!(dec_nz.attr_gen16, dec_z.attr_gen16);
        assert_eq!(dec_nz.entries, dec_z.entries);
        assert_eq!(dec_nz.refresh_hint_30s, 40);

        // Tampering payload[3] MUST invalidate the Ed25519 signature (Rule E5(c)).
        let mut tampered_s = wire_nz.clone();
        tampered_s[crate::wire_v3::V3_HEADER_LEN + 3] ^= 0x01;
        assert_eq!(
            verify_v3_flooded_frame(&tampered_s, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| {
                false
            }),
            V3FloodVerifyResult::BadSig
        );

        let mp = MetricLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 77,
            seq: 4,
            caps16: caps,
            frag_idx: 0,
            frag_cnt: 0,
            refresh_hint_2s: encode_metric_refresh_hint(150), // 75 (nonzero)
            entries: vec![MetricAdjEntry {
                peer_id: n2,
                flags: 2,
                peer_epoch: 10,
                raw_offset_ns: 5_000_000,
                baseline_offset_ns: 5_000_000,
                baseline_slope_ns_per_s: 0,
                p95_offset_ns: 5_000_000,
                jitter_us: 100,
                loss_long_ppm: 0,
                loss_short_ppm: 0,
                residual_mbps_x10: 10_000,
                indep_rtt_us: 10_000,
            }],
        };
        let mp_zero = MetricLsaPacket {
            refresh_hint_2s: 0,
            ..mp.clone()
        };
        let mwire_nz = encode_v3_metric_lsa(&mp, caps, &id1).unwrap();
        let mwire_z = encode_v3_metric_lsa(&mp_zero, caps, &id1).unwrap();
        let V3FloodVerifyResult::Accepted {
            hdr: mh_nz,
            payload: mp_nz,
        } = verify_v3_flooded_frame(&mwire_nz, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| {
            false
        })
        else {
            panic!("nonzero metric hint failed verify");
        };
        let V3FloodVerifyResult::Accepted {
            hdr: mh_z,
            payload: mp_z,
        } = verify_v3_flooded_frame(&mwire_z, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| false)
        else {
            panic!("zero metric hint failed verify");
        };
        assert_eq!(mp_nz[1], 75);
        assert_eq!(mp_z[1], 0);
        // Verbatim v0.6.0 decoder ignores payload[1]: byte 0 and [2..] are identical.
        assert_eq!(mp_nz[0], mp_z[0]);
        assert_eq!(&mp_nz[2..], &mp_z[2..]);
        let mdec_nz = decode_metric_lsa_payload(&mh_nz, mp_nz).unwrap();
        let mdec_z = decode_metric_lsa_payload(&mh_z, mp_z).unwrap();
        assert_eq!(mdec_nz.entries, mdec_z.entries);
        assert_eq!(mdec_nz.refresh_hint_2s, 75);

        let mut tampered_m = mwire_nz.clone();
        tampered_m[crate::wire_v3::V3_HEADER_LEN + 1] ^= 0x01;
        assert_eq!(
            verify_v3_flooded_frame(&tampered_m, &vr2, &mut lim, &mut cnt, 1_000_000_000, |_| {
                false
            }),
            V3FloodVerifyResult::BadSig
        );
    }

    /// Rule E5(b) KAT: zero refresh hint yields a wire frame byte-identical to v0.6.0.
    #[test]
    fn refresh_hint_zero_frame_byte_identical_to_v06() {
        let (id1, _, _, _) = mk_pair();
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let sp = StructureLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 10,
            seq: 1,
            caps16: CAP16_V3,
            attr_gen16: 0x1234,
            refresh_hint_30s: 0,
            entries: vec![],
        };
        let spay = encode_structure_lsa_payload(&sp).unwrap();
        assert_eq!(spay, vec![0x12, 0x34, 0x00, 0x00]);
        let swire = encode_v3_structure_lsa(&sp, &id1).unwrap();
        let expected_s = encode_v3_flooded_frame(
            V3Header {
                ttl: 4,
                msg_type: MsgType::StructureLsa,
                ttl_init: 4,
                node_id: n1,
                caps16: CAP16_V3,
                boot_epoch: 10,
                seq: 1,
                probe_interval_log2: 0,
                frag: 0,
                payload_len: 0,
            },
            &[0x12, 0x34, 0x00, 0x00],
            &id1,
        )
        .unwrap();
        assert_eq!(swire, expected_s);

        let mp = MetricLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 10,
            seq: 2,
            caps16: CAP16_V3,
            frag_idx: 0,
            frag_cnt: 0,
            refresh_hint_2s: 0,
            entries: vec![],
        };
        let mpay = encode_metric_lsa_payload(&mp).unwrap();
        assert_eq!(mpay, vec![0x00, 0x00]);
        let mwire = encode_v3_metric_lsa(&mp, CAP16_V3, &id1).unwrap();
        let expected_m = encode_v3_flooded_frame(
            V3Header {
                ttl: 4,
                msg_type: MsgType::MetricLsa,
                ttl_init: 4,
                node_id: n1,
                caps16: CAP16_V3,
                boot_epoch: 10,
                seq: 2,
                probe_interval_log2: 0,
                frag: 0,
                payload_len: 0,
            },
            &[0x00, 0x00],
            &id1,
        )
        .unwrap();
        assert_eq!(mwire, expected_m);
        let _ = n2;
    }

    /// Rule W3 (`W5 #1`): received refresh hints only ever lengthen TTL, never shorten below local.
    #[test]
    fn ttl_max_rule_never_shortens() {
        // MetricLsa lengthen-only TTL
        assert_eq!(effective_metric_lsa_ttl_s(30, 10, 0), 90);
        assert_eq!(
            effective_metric_lsa_ttl_s(30, 10, encode_metric_refresh_hint(10)),
            90
        );
        assert_eq!(
            effective_metric_lsa_ttl_s(30, 10, encode_metric_refresh_hint(120)),
            360
        );
        assert_eq!(
            effective_metric_lsa_ttl_s(5, 30, encode_metric_refresh_hint(6)),
            30
        );

        // StructureDb lengthen-only per-entry TTL (local floor = 900 s = 3 * 300 s)
        let mut db = StructureDb::new(900, 16);
        let mk = |id: u16, hint: u8| StructureLsaPacket {
            origin: NodeId::new(id).unwrap(),
            ttl: 4,
            boot_epoch: 1,
            seq: 1,
            caps16: CAP16_V3,
            attr_gen16: 0,
            refresh_hint_30s: hint,
            entries: vec![],
        };
        let t0 = 1_000_000_000i64;
        // Origin 1: v0.6 unknown (0) -> 900 s
        db.accept(mk(1, 0), vec![1], t0);
        // Origin 2: advertised 30 s (< local 300 s) -> MUST NOT shorten below 900 s
        db.accept(mk(2, encode_structure_refresh_hint(30)), vec![2], t0);
        // Origin 3: advertised 600 s (> local 300 s) -> lengthens to 1800 s
        db.accept(mk(3, encode_structure_refresh_hint(600)), vec![3], t0);

        assert_eq!(
            db.get(NodeId::new(1).unwrap()).unwrap().ttl_ns,
            900_000_000_000
        );
        assert_eq!(
            db.get(NodeId::new(2).unwrap()).unwrap().ttl_ns,
            900_000_000_000
        );
        assert_eq!(
            db.get(NodeId::new(3).unwrap()).unwrap().ttl_ns,
            1_800_000_000_000
        );

        // At t0 + 500 s: all 3 still live (origin 2 was not shortened to 90 s!).
        db.expire(t0 + 500_000_000_000);
        assert_eq!(db.len(), 3);
        // At t0 + 1000 s: origins 1 & 2 expired (> 900 s), origin 3 still live (<= 1800 s).
        db.expire(t0 + 1_000_000_000_000);
        assert!(db.get(NodeId::new(1).unwrap()).is_none());
        assert!(db.get(NodeId::new(2).unwrap()).is_none());
        assert!(db.get(NodeId::new(3).unwrap()).is_some());
        // At t0 + 1900 s: origin 3 expired.
        db.expire(t0 + 1_900_000_000_000);
        assert!(db.is_empty());
    }

    /// W5 #2: targeted ranged CSNP `[o, o]` repairs ONLY the requested origin under the
    /// unchanged `v0.6.0` `diff_csnp_missing_for_peer` responder code path.
    #[test]
    fn targeted_csnp_request_repairs_single_origin() {
        let mut responder = StructureDb::new(300, 64);
        let mut requester = StructureDb::new(300, 64);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
        for orig in [n1, n2, n3, n4] {
            let sp = StructureLsaPacket {
                origin: orig,
                ttl: 4,
                boot_epoch: 10,
                seq: 5,
                caps16: CAP16_V3,
                attr_gen16: 0,
                refresh_hint_30s: 10,
                entries: vec![],
            };
            responder.accept(sp, vec![orig.get() as u8], 1_000_000_000);
        }
        // Requester is missing n2 AND n4, and only asks for n2 via targeted CSNP [2, 2].
        for orig in [n1, n3] {
            let st = responder.get(orig).unwrap();
            requester.accept(st.packet.clone(), st.signed_wire.clone(), 1_000_000_000);
        }
        let mut seq = 10u32;
        let req_csnp = requester.build_targeted_csnp_packet(n1, n2, 99, &mut seq, n2);
        assert_eq!(req_csnp.range_start, 2);
        assert_eq!(req_csnp.range_end, 2);
        assert!(req_csnp.entries.is_empty());
        assert_eq!(seq, 11);

        let repairs = responder.diff_csnp_missing_for_peer(&req_csnp);
        assert_eq!(
            repairs,
            vec![vec![2u8]],
            "must repair ONLY origin 2, not origin 4"
        );

        // Also test stale version repair: requester holds n4@(10, 2) while responder has (10, 5).
        let stale_n4 = StructureLsaPacket {
            origin: n4,
            ttl: 4,
            boot_epoch: 10,
            seq: 2,
            caps16: CAP16_V3,
            attr_gen16: 0,
            refresh_hint_30s: 10,
            entries: vec![],
        };
        requester.accept(stale_n4, vec![40], 1_000_000_000);
        let req_n4 = requester.build_targeted_csnp_packet(n1, n2, 99, &mut seq, n4);
        assert_eq!(req_n4.entries.len(), 1);
        assert_eq!(req_n4.entries[0].seq, 2);
        assert_eq!(
            responder.diff_csnp_missing_for_peer(&req_n4),
            vec![vec![4u8]]
        );
    }

    /// W5 #2: `poll_retransmits` enforces max 16 frames per peer per call (oldest deadline first)
    /// and `acked_hw` suppresses redundant `track_pending_ack` (including from `DuplicateV3` acks).
    #[test]
    fn per_peer_retransmit_budget_16() {
        let mut db = StructureDb::new(300, 128);
        let p2 = NodeId::new(2).unwrap();
        let p3 = NodeId::new(3).unwrap();
        // Enqueue 40 pending acks for peer 2 with distinct staggered deadlines (origins 101..=140).
        // Reverse insertion order to prove oldest-deadline-first ordering rather than NodeId order!
        for i in (1u16..=40).rev() {
            let orig = NodeId::new(100 + i).unwrap();
            let now_i = (i as i64) * 1_000_000; // earlier i => earlier deadline
            let wire: std::sync::Arc<[u8]> = std::sync::Arc::from([i as u8].as_slice());
            db.track_pending_ack(p2, orig, 1, 1, wire, 10.0, now_i);
        }
        // Enqueue 20 pending acks for peer 3.
        for i in 1u16..=20 {
            let orig = NodeId::new(200 + i).unwrap();
            let now_i = (i as i64) * 1_000_000;
            let wire: std::sync::Arc<[u8]> = std::sync::Arc::from([i as u8].as_slice());
            db.track_pending_ack(p3, orig, 1, 1, wire, 10.0, now_i);
        }

        // At t = 10 s, all 60 entries are due. First call returns 16 oldest for p2 + 16 oldest for p3.
        let t_poll = 10_000_000_000i64;
        let batch1 = db.poll_retransmits(t_poll, |_| 10.0);
        let b1_p2: Vec<u8> = batch1
            .iter()
            .filter(|(p, _)| *p == p2)
            .map(|(_, w)| w[0])
            .collect();
        let b1_p3: Vec<u8> = batch1
            .iter()
            .filter(|(p, _)| *p == p3)
            .map(|(_, w)| w[0])
            .collect();
        assert_eq!(b1_p2, (1u8..=16).collect::<Vec<_>>());
        assert_eq!(b1_p3, (1u8..=16).collect::<Vec<_>>());

        // Second call at same timestamp returns the next 16 oldest for p2 (17..=32) and remaining 4 for p3 (17..=20).
        let batch2 = db.poll_retransmits(t_poll, |_| 10.0);
        let b2_p2: Vec<u8> = batch2
            .iter()
            .filter(|(p, _)| *p == p2)
            .map(|(_, w)| w[0])
            .collect();
        let b2_p3: Vec<u8> = batch2
            .iter()
            .filter(|(p, _)| *p == p3)
            .map(|(_, w)| w[0])
            .collect();
        assert_eq!(b2_p2, (17u8..=32).collect::<Vec<_>>());
        assert_eq!(b2_p3, (17u8..=20).collect::<Vec<_>>());

        // Third call returns remaining 8 for p2 (33..=40) and 0 for p3.
        let batch3 = db.poll_retransmits(t_poll, |_| 10.0);
        let b3_p2: Vec<u8> = batch3
            .iter()
            .filter(|(p, _)| *p == p2)
            .map(|(_, w)| w[0])
            .collect();
        assert_eq!(b3_p2, (33u8..=40).collect::<Vec<_>>());
        assert_eq!(batch3.iter().filter(|(p, _)| *p == p3).count(), 0);

        // Ack watermark (including DuplicateV3 ack with no pending entry) suppresses future tracking.
        let mut db_ack = StructureDb::new(300, 16);
        let orig_x = NodeId::new(500).unwrap();
        let dup_ack = StructureAckPacket {
            src: p2,
            dst: NodeId::new(1).unwrap(),
            boot_epoch: 1,
            seq: 1,
            acked_origin: orig_x,
            acked_boot_epoch: 10,
            acked_seq: 7,
        };
        assert!(!db_ack.on_ack(&dup_ack)); // no pending entry yet, still records acked_hw!
        db_ack.track_pending_ack(
            p2,
            orig_x,
            10,
            7,
            std::sync::Arc::from([0xAA].as_slice()),
            10.0,
            t_poll,
        );
        db_ack.track_pending_ack(
            p2,
            orig_x,
            10,
            6,
            std::sync::Arc::from([0xAB].as_slice()),
            10.0,
            t_poll,
        );
        assert!(db_ack
            .poll_retransmits(t_poll + 1_000_000_000, |_| 10.0)
            .is_empty());
        // Strictly newer version (10, 8) IS tracked and returned when due.
        db_ack.track_pending_ack(
            p2,
            orig_x,
            10,
            8,
            std::sync::Arc::from([0xAC].as_slice()),
            10.0,
            t_poll,
        );
        let batch4 = db_ack.poll_retransmits(t_poll + 5_000_000_000, |_| 10.0);
        assert_eq!(batch4.len(), 1);
        assert_eq!(batch4[0].0, p2);
        assert_eq!(batch4[0].1.as_ref(), &[0xAC]);
    }

    #[test]
    fn ua_first_fit_equals_default_without_collision() {
        let mut alloc = UaAllocator::new(60);
        let p1 = NodeId::new(1).unwrap();
        let p7 = NodeId::new(7).unwrap();
        let p4095 = NodeId::new(0x0FFF).unwrap();

        // 1. Without low-12-bit collisions, every slot equals legacy default_ua_sid(peer).
        alloc.sync_peers(&[p4095, p7, p1], 10);
        assert_eq!(alloc.slot_for(p1), Some(default_ua_sid(p1)));
        assert_eq!(alloc.slot_for(p7), Some(default_ua_sid(p7)));
        assert_eq!(alloc.slot_for(p4095), Some(default_ua_sid(p4095)));

        // 2. Adding a colliding high NodeId (0x1001 & 0x0FFF == 1 == p1) gets next free slot in 0xE000..=0xEFFF
        //    while keeping p1's existing sticky binding intact!
        let p_hi = NodeId::new(0x1001).unwrap();
        alloc.sync_peers(&[p1, p7, p4095, p_hi], 20);
        assert_eq!(alloc.slot_for(p1), Some(0xE001));
        assert_eq!(alloc.slot_for(p_hi), Some(0xE000)); // lowest free slot in 0xE000..=0xEFFF

        // 3. Removing p1 puts 0xE001 into 60 s withdrawal hold; a new colliding peer 0x2001 MUST NOT
        //    steal 0xE001 during hold (gets 0xE002 instead), and p1 returning during hold reclaims 0xE001!
        let p_hi2 = NodeId::new(0x2001).unwrap();
        alloc.sync_peers(&[p7, p4095, p_hi, p_hi2], 30);
        assert_eq!(alloc.slot_for(p1), None);
        assert_eq!(alloc.slot_for(p_hi), Some(0xE000)); // sticky across churn!
        assert_eq!(alloc.slot_for(p_hi2), Some(0xE002)); // 0xE001 still held!

        alloc.sync_peers(&[p1, p7, p4095, p_hi, p_hi2], 40);
        assert_eq!(alloc.slot_for(p1), Some(0xE001)); // reclaimed own held slot!

        // 4. After withdrawal hold expires (t = 100 >= 40 + 60), freed slot becomes reusable.
        alloc.sync_peers(&[p7, p4095, p_hi, p_hi2], 45); // p1 withdrawn until 105
        let p_hi3 = NodeId::new(0x3001).unwrap();
        alloc.sync_peers(&[p7, p4095, p_hi, p_hi2, p_hi3], 106);
        assert_eq!(alloc.slot_for(p_hi3), Some(0xE001)); // now free after hold expired
    }

    const T_UNIX: u64 = 1_700_000_000;

    fn nid(v: u16) -> NodeId {
        NodeId::new(v).unwrap()
    }

    #[test]
    fn ua_state_roundtrip_preserves_sticky_and_holds() {
        let me = nid(9);
        let mut a = UaAllocator::default();
        a.sync_peers(&[nid(1), nid(2)], 100);
        a.sync_peers(&[nid(2), nid(0x1001)], 110); // 0xE001 held until 170
        let text = a.encode_state(me, 120, T_UNIX);

        let mut b = UaAllocator::decode_state(&text, me, 60, 5, T_UNIX).unwrap();
        assert_eq!(b.active_map(), a.active_map());
        assert!(!b.take_dirty(), "an unchanged restore needs no rewrite");
        // 50 s of hold remain: still reserved at t = 54, free at t = 55.
        b.sync_peers(&[nid(2), nid(0x1001), nid(0x2001)], 54);
        assert_ne!(b.slot_for(nid(0x2001)), Some(0xE001));
        b.sync_peers(&[nid(2), nid(0x1001)], 54);
        b.sync_peers(&[nid(2), nid(0x1001), nid(0x3001)], 55);
        assert_eq!(b.slot_for(nid(0x3001)), Some(0xE001));

        // The withdrawn peer itself reclaims its slot after a restart.
        let mut c = UaAllocator::decode_state(&text, me, 60, 5, T_UNIX).unwrap();
        c.sync_peers(&[nid(1), nid(2), nid(0x1001)], 6);
        assert_eq!(c.slot_for(nid(1)), Some(0xE001));
    }

    #[test]
    fn ua_restart_with_removed_peer_holds_slot_against_colliding_newcomer() {
        let me = nid(9);
        let mut a = UaAllocator::default();
        a.sync_peers(&[nid(1)], 100);
        let text = a.encode_state(me, 100, T_UNIX);

        // The adjacency edit happens while stopped; the 60 s start when first observed.
        let mut b = UaAllocator::decode_state(&text, me, 60, 500, T_UNIX + 3600).unwrap();
        b.sync_peers(&[nid(0x1001)], 500);
        assert!(b.take_dirty());
        assert_ne!(b.slot_for(nid(0x1001)), Some(0xE001));
        b.sync_peers(&[nid(0x1001), nid(0x2001)], 559);
        assert_ne!(b.slot_for(nid(0x2001)), Some(0xE001));
        b.sync_peers(&[nid(0x1001)], 559);
        b.sync_peers(&[nid(0x1001), nid(0x3001)], 560);
        assert_eq!(b.slot_for(nid(0x3001)), Some(0xE001));
    }

    #[test]
    fn ua_restart_colliding_lower_id_does_not_steal_sticky_slot() {
        let me = nid(9);
        let mut a = UaAllocator::default();
        a.sync_peers(&[nid(0x1001)], 100);
        let text = a.encode_state(me, 100, T_UNIX);

        let mut b = UaAllocator::decode_state(&text, me, 60, 1, T_UNIX).unwrap();
        b.sync_peers(&[nid(1), nid(0x1001)], 1);
        assert_eq!(b.slot_for(nid(0x1001)), Some(0xE001));
        assert_eq!(b.slot_for(nid(1)), Some(0xE000));
    }

    #[test]
    fn ua_state_hold_deadline_clamped_on_clock_step() {
        let me = nid(9);
        let mut a = UaAllocator::default();
        a.sync_peers(&[nid(1)], 100);
        a.sync_peers(&[], 100);
        let text = a.encode_state(me, 100, T_UNIX);
        let slot_of_newcomer = |alloc: &mut UaAllocator, at: u64| {
            alloc.sync_peers(&[nid(0x1001)], at);
            let s = alloc.slot_for(nid(0x1001));
            alloc.sync_peers(&[], at);
            s
        };

        // Backward step: the remainder is capped at one hold, and the capped deadline is rewritten
        // so repeated restarts cannot re-arm it from the stale one.
        let mut back = UaAllocator::decode_state(&text, me, 60, 10, T_UNIX - 86_400).unwrap();
        assert!(back.take_dirty());
        assert!(back
            .encode_state(me, 10, T_UNIX - 86_400)
            .contains(&format!("h 57345 1 {}\n", T_UNIX - 86_400 + 60)));
        assert_ne!(slot_of_newcomer(&mut back.clone(), 69), Some(0xE001));
        assert_eq!(slot_of_newcomer(&mut back, 70), Some(0xE001));

        // Forward step: the hold expires early.
        let mut fwd = UaAllocator::decode_state(&text, me, 60, 10, T_UNIX + 10_000).unwrap();
        assert_eq!(slot_of_newcomer(&mut fwd, 10), Some(0xE001));
    }

    #[test]
    fn ua_state_rejects_corrupt_foreign_node_and_duplicate_slot() {
        let me = nid(9);
        let ok = "veer-ua-v1 9\na 1 57345\nh 57346 2 1700000030\n";
        assert!(UaAllocator::decode_state(ok, me, 60, 0, T_UNIX).is_ok());
        let too_many_active: String = std::iter::once("veer-ua-v1 9\n".to_string())
            .chain((1..=65u16).map(|p| format!("a {p} {}\n", 0xE000 + p)))
            .collect();
        let too_many_records = format!("veer-ua-v1 9\n{}", "h 57345 1 1\n".repeat(4097));
        for bad in [
            "",
            "garbage",
            "veer-ua-v2 9\n",
            "veer-ua-v1 8\na 1 57345\n",
            "veer-ua-v1 9 extra\n",
            "veer-ua-v1 9\na 1 100\n",
            "veer-ua-v1 9\na 0 57345\n",
            "veer-ua-v1 9\na 1\n",
            "veer-ua-v1 9\na 1 57345 7\n",
            "veer-ua-v1 9\nx 1 57345\n",
            "veer-ua-v1 9\na 1 57345\na 2 57345\n",
            "veer-ua-v1 9\na 1 57345\na 1 57346\n",
            "veer-ua-v1 9\na 1 57345\nh 57345 2 1700000030\n",
            "veer-ua-v1 9\nh 57345 2 soon\n",
            too_many_active.as_str(),
            too_many_records.as_str(),
        ] {
            assert!(
                UaAllocator::decode_state(bad, me, 60, 0, T_UNIX).is_err(),
                "accepted {:?}",
                &bad[..bad.len().min(60)]
            );
        }
    }

    #[test]
    fn ua_dirty_only_on_binding_change() {
        let mut a = UaAllocator::default();
        assert!(!a.take_dirty());
        a.sync_peers(&[nid(1), nid(2)], 10);
        assert!(a.take_dirty());
        a.sync_peers(&[nid(2), nid(1)], 11);
        assert!(!a.take_dirty());
        a.sync_peers(&[nid(2)], 12); // removal
        assert!(a.take_dirty());
        a.sync_peers(&[nid(1), nid(2)], 13); // reclaim
        assert!(a.take_dirty());
        a.sync_peers(&[nid(2)], 14);
        assert!(a.take_dirty());
        a.sync_peers(&[nid(2)], 200); // expiry alone
        assert!(!a.take_dirty());
    }
}
