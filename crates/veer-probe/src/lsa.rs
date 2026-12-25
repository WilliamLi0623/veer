// SPDX-License-Identifier: MIT OR Apache-2.0
use std::collections::BTreeMap;
use veer_common::{
    EdgeLsaPacket, FloodAcceptOutcome, NodeId, StructureLsaPacket, LSA_CAP_V3_READY,
    LSA_FLAG_MTU_VERIFIED,
};

pub const MAX_LSA_ORIGINS: usize = 256;
/// Largest accepted `frag_cnt`: 256 adjacencies at `MAX_LSA_ENTRIES` (16) per fragment. It bounds
/// live fragments per origin and is not derived from local config, so peers cannot disagree on it.
pub const MAX_LSA_FRAGMENTS: u8 = 16;

#[derive(Debug, Clone)]
pub struct StoredLsa {
    pub packet: EdgeLsaPacket,
    pub received_raw_ns: i64,
    /// Per-fragment expiry TTL in nanoseconds (`P1-3`): `EdgeLsa` uses `lsa_ttl_s`, while
    /// `veer/v3` `MetricLsa` uses `3 * metric_refresh_s` so E3 `V3 -> V2` transitions never
    /// prematurely expire live V3 origins.
    pub ttl_ns: i64,
    /// Optional per-entry linear baseline drift slopes (ns/s, `A2`/`P1-4`, empty for `v2`).
    pub baseline_slopes: Vec<i32>,
    /// True iff this fragment was synthesized from a `veer/v3` `MetricLsa` (where `StructureLsa`
    /// is authoritative for MTU/capacity/attr_gen16); false for `EdgeLsa` (Gate W4 P2-12).
    pub from_metric_lsa: bool,
}

/// Metric offsets extrapolated from one received `MetricLsa` using its advertised baseline
/// drift slope. The wire entry remains borrowed so the normal LSA database stays allocation-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtrapolatedMetricOffsets {
    pub raw_offset_ns: i64,
    pub baseline_offset_ns: i64,
    pub p95_offset_ns: i64,
}

/// Strictly ordered `(boot_epoch, lsa_seq)` fragmented LSA database (Mythos Stage 1 C3/M5 + Stage 6 P2-3).
/// Supports multi-fragment LSAs (> 16 adjacencies per node) while remaining backward-compatible with
/// single-packet `frag_cnt == 0 | 1` v2 LSAs. Never accepts a lower `boot_epoch`.
/// Eviction of dead `highest_seen_epoch` origins uses local `CLOCK_MONOTONIC_RAW` last-accept
/// timestamps and never `boot_epoch` wall-clock age.
#[derive(Debug)]
pub struct LsaDb {
    by_origin_frag: BTreeMap<(NodeId, u8), StoredLsa>,
    /// Tracks `(boot_epoch, lsa_seq, frag_cnt, seen_frag_bitmap, last_accept_raw_ns)` independently
    /// of TTL expiry (P1-2 + v0.5.0 silence eviction).
    highest_seen_epoch: BTreeMap<NodeId, (u64, u64, u8, [u64; 4], i64)>,
    ttl_ns: i64,
    evict_after_ns: Option<i64>,
    max_origins: usize,
    last_cap_sweep_raw_ns: i64,
    pub evictions_silence: u64,
    pub evictions_capacity: u64,
    pub rejects_duplicate: u64,
    pub rejects_older: u64,
    pub rejects_capacity: u64,
    /// Monotonic generation bumped on every content mutation (accept, expire, evict) (H9).
    gen: u64,
    /// Monotonic generation bumped only when any origin's `attr_gen16`, `caps` or boot epoch changes
    /// (H6-X4).
    flex_meta_gen: u64,
}

impl Default for LsaDb {
    fn default() -> Self {
        Self::new(10)
    }
}

impl LsaDb {
    /// Legacy constructor preserving v0.4.1 behavior (256 origins, no silence eviction).
    pub fn new(ttl_s: u64) -> Self {
        Self::with_limits(ttl_s, MAX_LSA_ORIGINS, 0)
    }

    /// Creates an `LsaDb` with bounded origin capacity and monotonic silence-window eviction.
    pub fn with_limits(ttl_s: u64, max_origins: usize, evict_after_s: u64) -> Self {
        let ttl_ns = (ttl_s as i64).saturating_mul(1_000_000_000);
        let evict_after_ns = if evict_after_s == 0 {
            None
        } else {
            let eff_s = evict_after_s.max(ttl_s.saturating_mul(3));
            Some((eff_s as i64).saturating_mul(1_000_000_000))
        };
        Self {
            by_origin_frag: BTreeMap::new(),
            highest_seen_epoch: BTreeMap::new(),
            ttl_ns,
            evict_after_ns,
            max_origins: max_origins.max(1),
            last_cap_sweep_raw_ns: i64::MIN,
            evictions_silence: 0,
            evictions_capacity: 0,
            rejects_duplicate: 0,
            rejects_older: 0,
            rejects_capacity: 0,
            gen: 0,
            flex_meta_gen: 0,
        }
    }

    /// Updates the live-fragment expiration TTL (used when transitioning `v2 <-> v3` so
    /// `MetricLsa` refresh cadence `metric_refresh_s` never prematurely expires healthy origins).
    pub fn set_ttl_s(&mut self, ttl_s: u64) {
        self.ttl_ns = (ttl_s.max(1) as i64).saturating_mul(1_000_000_000);
    }

    /// Monotonic generation counter bumped whenever `LsaDb` content changes (H9).
    #[inline]
    pub fn gen(&self) -> u64 {
        self.gen
    }

    /// Monotonic generation bumped whenever any origin's `attr_gen16`, `caps`, boot epoch, or live
    /// fragment membership changes (used by Flex-Algo memoization to skip redundant `LsaDb` scans).
    #[inline]
    pub fn flex_meta_gen(&self) -> u64 {
        self.flex_meta_gen
    }

    /// O(1) check whether any live fragment belongs to an origin other than `me`.
    pub fn has_remote_origins(&self, me: NodeId) -> bool {
        self.by_origin_frag
            .keys()
            .next()
            .is_some_and(|&(o, _)| o != me)
            || self
                .by_origin_frag
                .keys()
                .next_back()
                .is_some_and(|&(o, _)| o != me)
    }

    fn has_live_origin(&self, origin: NodeId) -> bool {
        self.by_origin_frag
            .range((origin, 0)..=(origin, u8::MAX))
            .next()
            .is_some()
    }

    fn try_evict_one_dead_origin(&mut self, now_raw_ns: i64) -> bool {
        if self.evict_after_ns.is_none() {
            return false;
        }
        if self.last_cap_sweep_raw_ns != i64::MIN
            && now_raw_ns.saturating_sub(self.last_cap_sweep_raw_ns) < 1_000_000_000
        {
            return false;
        }
        let min_dead_ns = self.ttl_ns.saturating_mul(3);
        let candidate = self
            .highest_seen_epoch
            .iter()
            .filter(|(&origin, &(_, _, _, _, last_accept))| {
                !self.has_live_origin(origin)
                    && now_raw_ns.saturating_sub(last_accept) >= min_dead_ns
            })
            .min_by_key(|(_, &(_, _, _, _, last_accept))| last_accept)
            .map(|(&origin, _)| origin);
        if let Some(victim) = candidate {
            self.highest_seen_epoch.remove(&victim);
            self.evictions_capacity = self.evictions_capacity.saturating_add(1);
            self.gen = self.gen.wrapping_add(1);
            true
        } else {
            self.last_cap_sweep_raw_ns = now_raw_ns;
            false
        }
    }

    /// Inserts `lsa` if `(boot_epoch, lsa_seq)` is strictly newer, OR if it is an unseen
    /// fragment of the current `(boot_epoch, lsa_seq)`.
    pub fn accept(&mut self, lsa: EdgeLsaPacket, now_raw_ns: i64) -> bool {
        self.accept_detailed(lsa, now_raw_ns).is_accepted()
    }

    /// Detailed acceptance returning `FloodAcceptOutcome` and updating reject/eviction counters.
    pub fn accept_detailed(&mut self, lsa: EdgeLsaPacket, now_raw_ns: i64) -> FloodAcceptOutcome {
        self.accept_detailed_with_meta(lsa, now_raw_ns, self.ttl_ns, Vec::new())
    }

    /// Detailed acceptance with explicit per-fragment TTL (`P1-3`) and optional A2 linear drift
    /// slopes (`P1-4`, `baseline_slopes` aligned 1:1 with `lsa.entries`).
    pub fn accept_detailed_with_meta(
        &mut self,
        lsa: EdgeLsaPacket,
        now_raw_ns: i64,
        frag_ttl_ns: i64,
        baseline_slopes: Vec<i32>,
    ) -> FloodAcceptOutcome {
        self.accept_detailed_inner(lsa, now_raw_ns, frag_ttl_ns, baseline_slopes, false)
    }

    /// Detailed acceptance for a fragment synthesized from `veer/v3` `MetricLsa` (`Gate W4 P2-12`).
    pub fn accept_v3_metric_lsa(
        &mut self,
        lsa: EdgeLsaPacket,
        now_raw_ns: i64,
        frag_ttl_ns: i64,
        baseline_slopes: Vec<i32>,
    ) -> FloodAcceptOutcome {
        self.accept_detailed_inner(lsa, now_raw_ns, frag_ttl_ns, baseline_slopes, true)
    }

    fn accept_detailed_inner(
        &mut self,
        lsa: EdgeLsaPacket,
        now_raw_ns: i64,
        frag_ttl_ns: i64,
        baseline_slopes: Vec<i32>,
        from_metric_lsa: bool,
    ) -> FloodAcceptOutcome {
        let fcnt = lsa.frag_cnt.max(1);
        let fidx = if fcnt == 1 { 0 } else { lsa.frag_idx };
        if fidx >= fcnt || fcnt > MAX_LSA_FRAGMENTS {
            self.rejects_older = self.rejects_older.saturating_add(1);
            return FloodAcceptOutcome::Older;
        }
        let incoming_ver = (lsa.boot_epoch, lsa.lsa_seq);
        let word = (fidx / 64) as usize;
        let bit = 1u64 << (fidx % 64);
        let mut bitmap = [0u64; 4];

        if let Some(&(seen_ep, seen_seq, seen_fcnt, seen_bm, _)) =
            self.highest_seen_epoch.get(&lsa.origin)
        {
            let seen_ver = (seen_ep, seen_seq);
            if incoming_ver < seen_ver {
                self.rejects_older = self.rejects_older.saturating_add(1);
                return FloodAcceptOutcome::Older;
            }
            if incoming_ver == seen_ver {
                if fcnt != seen_fcnt || (seen_bm[word] & bit) != 0 {
                    self.rejects_duplicate = self.rejects_duplicate.saturating_add(1);
                    return FloodAcceptOutcome::Duplicate;
                }
                bitmap = seen_bm;
            } else {
                // Strictly newer version: drop stale trailing fragments in O(frags) (Opus W3 P2-1/N5).
                // EdgeAttr acceptance depends on the boot epoch even when the generation does not move.
                if lsa.boot_epoch != seen_ep {
                    self.flex_meta_gen = self.flex_meta_gen.wrapping_add(1);
                }
                let origin = lsa.origin;
                let stale_keys: Vec<(NodeId, u8)> = self
                    .by_origin_frag
                    .range((origin, fcnt)..=(origin, u8::MAX))
                    .map(|(&k, _)| k)
                    .collect();
                if !stale_keys.is_empty() {
                    for k in stale_keys {
                        self.by_origin_frag.remove(&k);
                    }
                    self.flex_meta_gen = self.flex_meta_gen.wrapping_add(1);
                }
            }
        } else if self.highest_seen_epoch.len() >= self.max_origins
            && !self.try_evict_one_dead_origin(now_raw_ns)
        {
            self.rejects_capacity = self.rejects_capacity.saturating_add(1);
            return FloodAcceptOutcome::CapacityRejected;
        }

        bitmap[word] |= bit;
        self.highest_seen_epoch.insert(
            lsa.origin,
            (lsa.boot_epoch, lsa.lsa_seq, fcnt, bitmap, now_raw_ns),
        );
        let new_attr_gen = lsa
            .entries
            .iter()
            .find(|e| e.attr_gen16 != 0)
            .map(|e| e.attr_gen16)
            .unwrap_or(0);
        let new_caps = lsa.caps;
        let prev_meta = self.by_origin_frag.get(&(lsa.origin, fidx)).map(|s| {
            let ag = s
                .packet
                .entries
                .iter()
                .find(|e| e.attr_gen16 != 0)
                .map(|e| e.attr_gen16)
                .unwrap_or(0);
            (s.packet.caps, ag)
        });
        self.by_origin_frag.insert(
            (lsa.origin, fidx),
            StoredLsa {
                packet: lsa,
                received_raw_ns: now_raw_ns,
                ttl_ns: frag_ttl_ns.max(1_000_000_000),
                baseline_slopes,
                from_metric_lsa,
            },
        );
        self.gen = self.gen.wrapping_add(1);
        if prev_meta != Some((new_caps, new_attr_gen)) {
            self.flex_meta_gen = self.flex_meta_gen.wrapping_add(1);
        }
        FloodAcceptOutcome::Accepted
    }

    pub fn expire(&mut self, now_raw_ns: i64) {
        let before = self.by_origin_frag.len();
        self.by_origin_frag
            .retain(|_, s| now_raw_ns.saturating_sub(s.received_raw_ns) <= s.ttl_ns);
        if self.by_origin_frag.len() != before {
            self.gen = self.gen.wrapping_add(1);
            self.flex_meta_gen = self.flex_meta_gen.wrapping_add(1);
        }
    }

    /// Removes all live fragments and replay watermarks belonging to `origin`
    /// (used on registry revocation reload, W5 #6).
    pub fn purge_origin(&mut self, origin: NodeId) {
        let before_live = self.by_origin_frag.len();
        self.by_origin_frag.retain(|&(o, _), _| o != origin);
        let removed_ver = self.highest_seen_epoch.remove(&origin).is_some();
        if self.by_origin_frag.len() != before_live || removed_ver {
            self.gen = self.gen.wrapping_add(1);
            self.flex_meta_gen = self.flex_meta_gen.wrapping_add(1);
        }
    }

    /// Evicts dead `highest_seen_epoch` origins that have no live fragments and have not had an
    /// accepted update within `evict_after_ns`. Never evicts origins with live fragments.
    pub fn evict_silent(&mut self, now_raw_ns: i64) -> usize {
        let Some(evict_after_ns) = self.evict_after_ns else {
            return 0;
        };
        let before = self.highest_seen_epoch.len();
        let by_origin_frag = &self.by_origin_frag;
        self.highest_seen_epoch
            .retain(|&origin, &mut (_, _, _, _, last_accept)| {
                let live = by_origin_frag
                    .range((origin, 0)..=(origin, u8::MAX))
                    .next()
                    .is_some();
                live || now_raw_ns.saturating_sub(last_accept) < evict_after_ns
            });
        let removed = before.saturating_sub(self.highest_seen_epoch.len());
        if removed > 0 {
            self.evictions_silence = self.evictions_silence.saturating_add(removed as u64);
            self.gen = self.gen.wrapping_add(1);
        }
        removed
    }

    pub fn live_fragments_len(&self) -> usize {
        self.by_origin_frag.len()
    }

    pub fn versions_len(&self) -> usize {
        self.highest_seen_epoch.len()
    }

    pub fn all_entries(&self) -> impl Iterator<Item = (NodeId, &veer_common::EdgeLsaEntry)> {
        self.by_origin_frag
            .values()
            .flat_map(|s| s.packet.entries.iter().map(move |e| (s.packet.origin, e)))
    }

    /// Iterates live `(origin, entry, extrapolated_offsets)` applying A2 linear drift
    /// extrapolation to raw, baseline and p95 offsets (clamped `0..=600 s`) for `MetricLsa`
    /// fragments (`P1-4`).
    pub fn all_entries_extrapolated(
        &self,
        now_raw_ns: i64,
    ) -> impl Iterator<
        Item = (
            NodeId,
            &veer_common::EdgeLsaEntry,
            ExtrapolatedMetricOffsets,
        ),
    > {
        self.by_origin_frag.values().flat_map(move |s| {
            let dt_s = now_raw_ns.saturating_sub(s.received_raw_ns).max(0) / 1_000_000_000;
            s.packet.entries.iter().enumerate().map(move |(idx, e)| {
                // The slope is projected for up to 600 s, so bound it here as well: a peer up to
                // `v0.8.0` advertises one derived from a step in its offset, bounded by `i32` only.
                // Such a slope predicts nothing: clamped to the limit it would still add up to
                // 300 ms to the link delay. One just over the limit is a pair at the limit whose
                // sampling interval was counted in whole seconds.
                let limit = veer_common::limits::MAX_BASELINE_SLOPE_NS_PER_S;
                let slope = s.baseline_slopes.get(idx).copied().unwrap_or(0);
                let slope = if slope.unsigned_abs() > (limit + limit / 20) as u32 {
                    0
                } else {
                    slope.clamp(-limit, limit)
                };
                let dt = dt_s.clamp(0, 600) as i128;
                let extrapolate = |offset_ns: i64| {
                    ((offset_ns as i128) + (slope as i128) * dt)
                        .clamp(i64::MIN as i128, i64::MAX as i128) as i64
                };
                (
                    s.packet.origin,
                    e,
                    ExtrapolatedMetricOffsets {
                        raw_offset_ns: extrapolate(e.raw_offset_ns),
                        baseline_offset_ns: extrapolate(e.baseline_offset_ns),
                        p95_offset_ns: extrapolate(e.p95_offset_ns),
                    },
                )
            })
        })
    }

    /// Iterates live `EdgeLsaEntry` items belonging strictly to `origin` (O(frags), H9).
    pub fn entries_for_origin(
        &self,
        origin: NodeId,
    ) -> impl Iterator<Item = &veer_common::EdgeLsaEntry> {
        self.by_origin_frag
            .range((origin, 0)..=(origin, u8::MAX))
            .flat_map(|(_, s)| s.packet.entries.iter())
    }

    /// Returns the previous clock-free excursion (`raw_offset_ns - baseline_offset_ns`)
    /// advertised by `origin` for `peer_id`, if present across active fragments.
    pub fn prev_entry_excursion_ns(&self, origin: NodeId, peer_id: NodeId) -> Option<i128> {
        for (_, stored) in self.by_origin_frag.range((origin, 0)..=(origin, u8::MAX)) {
            if let Some(e) = stored.packet.entries.iter().find(|e| e.peer_id == peer_id) {
                return Some(e.raw_offset_ns as i128 - e.baseline_offset_ns as i128);
            }
        }
        None
    }

    /// Returns the previously stored `EdgeLsaEntry` for `(origin, peer_id)`, if live.
    pub fn latest_entry(
        &self,
        origin: NodeId,
        peer_id: NodeId,
    ) -> Option<&veer_common::EdgeLsaEntry> {
        for (_, stored) in self.by_origin_frag.range((origin, 0)..=(origin, u8::MAX)) {
            if let Some(e) = stored.packet.entries.iter().find(|e| e.peer_id == peer_id) {
                return Some(e);
            }
        }
        None
    }

    /// Returns the previously stored `EdgeLsaEntry::flags` for `(origin, peer_id)`, if live.
    pub fn prev_entry_flags(&self, origin: NodeId, peer_id: NodeId) -> Option<u16> {
        self.latest_entry(origin, peer_id).map(|e| e.flags)
    }

    pub fn current_epoch(&self, node: NodeId) -> Option<u64> {
        self.highest_seen_epoch
            .get(&node)
            .map(|&(ep, _, _, _, _)| ep)
    }

    /// Returns the capability bitmask (`buf[7]`) advertised by active LSA fragments of `node`.
    pub fn origin_caps(&self, node: NodeId) -> u8 {
        self.by_origin_frag
            .range((node, 0)..=(node, u8::MAX))
            .next()
            .map(|(_, s)| s.packet.caps)
            .unwrap_or(0)
    }

    /// Returns the maximum live per-fragment TTL (ns) currently stored for `origin`, or `0`.
    /// Used when an exempt v3-wrapped `EdgeLsa` updates a `veer/v3` origin so it never shortens
    /// a longer `MetricLsa` TTL advertised via `refresh_hint_2s`.
    pub fn origin_max_ttl_ns(&self, origin: NodeId) -> i64 {
        self.by_origin_frag
            .range((origin, 0)..=(origin, u8::MAX))
            .map(|(_, s)| s.ttl_ns)
            .max()
            .unwrap_or(0)
    }

    /// Carries over existing per-peer A2 linear drift slopes for `origin` aligned 1:1 with
    /// `entries` so exempt v3-wrapped `EdgeLsa` updates never erase active drift extrapolation
    /// (`Gate W4 P2-11`).
    pub fn existing_slopes_for_entries(
        &self,
        origin: NodeId,
        entries: &[veer_common::EdgeLsaEntry],
    ) -> Vec<i32> {
        let mut any_nonzero = false;
        let mut slopes = Vec::with_capacity(entries.len());
        for e in entries {
            let mut found = 0i32;
            'outer: for (_, stored) in self.by_origin_frag.range((origin, 0)..=(origin, u8::MAX)) {
                for (idx, prev) in stored.packet.entries.iter().enumerate() {
                    if prev.peer_id == e.peer_id {
                        // A slope measured against the peer's previous boot says nothing now.
                        if prev.peer_epoch == e.peer_epoch {
                            found = stored.baseline_slopes.get(idx).copied().unwrap_or(0);
                        }
                        break 'outer;
                    }
                }
            }
            if found != 0 {
                any_nonzero = true;
            }
            slopes.push(found);
        }
        if any_nonzero {
            slopes
        } else {
            Vec::new()
        }
    }

    /// Synchronizes structural metadata (`effective_mtu`, `LSA_FLAG_MTU_VERIFIED`,
    /// `capacity_mbps_x10`, `attr_gen16`, and `caps`) from a newly accepted `veer/v3`
    /// `StructureLsa` into any already-stored fragments for `sp.origin`.
    ///
    /// Prevents `MetricLsa`-before-`StructureLsa` or post-PMTU `StructureLsa` races from
    /// leaving `LsaDb` pinned at conservative `1280 B` / unverified MTU or stale `attr_gen16`
    /// until the next `metric_refresh_s` cycle.
    ///
    /// Gate W4 P2-12 invariants:
    /// - Requires strict `stored.packet.boot_epoch == sp.boot_epoch` (never cross-epoch patch).
    /// - For exempt `EdgeLsa` fragments (`!from_metric_lsa`), never lets a delayed older
    ///   `StructureLsa` raise `effective_mtu` above a verified `EdgeLsa` `MtuDecrease`.
    pub fn apply_structure_metadata(&mut self, sp: &StructureLsaPacket) -> bool {
        let new_caps = ((sp.caps16 & 0x000f) as u8) | LSA_CAP_V3_READY;
        let mut any_changed = false;
        let mut meta_changed = false;
        for (_, stored) in self
            .by_origin_frag
            .range_mut((sp.origin, 0)..=(sp.origin, u8::MAX))
        {
            if stored.packet.boot_epoch != sp.boot_epoch {
                continue;
            }
            if stored.packet.caps != new_caps {
                stored.packet.caps = new_caps;
                meta_changed = true;
                any_changed = true;
            }
            let from_metric = stored.from_metric_lsa;
            for entry in &mut stored.packet.entries {
                if from_metric && entry.attr_gen16 != sp.attr_gen16 {
                    entry.attr_gen16 = sp.attr_gen16;
                    meta_changed = true;
                    any_changed = true;
                }
                if let Some(se) = sp.entries.iter().find(|e| e.peer_id == entry.peer_id) {
                    let new_cap = if from_metric || entry.capacity_mbps_x10 == 0 {
                        se.capacity_mbps_x10.min(u16::MAX as u32) as u16
                    } else {
                        entry.capacity_mbps_x10
                    };
                    let se_verified = (u16::from(se.flags) & LSA_FLAG_MTU_VERIFIED) != 0;
                    let cur_verified = (entry.flags & LSA_FLAG_MTU_VERIFIED) != 0;
                    // For MetricLsa-synthesized fragments, StructureLsa owns MTU authoritatively.
                    // For exempt EdgeLsa fragments, allow upgrading from unverified or lowering MTU,
                    // but never raise above a verified EdgeLsa MTU (guards against delayed StructureLsa).
                    let allow_mtu_update = from_metric
                        || !cur_verified
                        || !se_verified
                        || se.effective_mtu <= entry.effective_mtu;
                    let (new_mtu, new_flags) = if allow_mtu_update {
                        (
                            se.effective_mtu,
                            (entry.flags & !LSA_FLAG_MTU_VERIFIED)
                                | (u16::from(se.flags) & LSA_FLAG_MTU_VERIFIED),
                        )
                    } else {
                        (entry.effective_mtu, entry.flags)
                    };
                    if entry.effective_mtu != new_mtu
                        || entry.capacity_mbps_x10 != new_cap
                        || entry.flags != new_flags
                    {
                        entry.effective_mtu = new_mtu;
                        entry.capacity_mbps_x10 = new_cap;
                        entry.flags = new_flags;
                        any_changed = true;
                    }
                }
            }
        }
        if any_changed {
            self.gen = self.gen.wrapping_add(1);
        }
        if meta_changed {
            self.flex_meta_gen = self.flex_meta_gen.wrapping_add(1);
        }
        any_changed
    }

    /// Returns the non-zero `attr_gen16` advertised by active LSA fragments of `origin`, or `0`.
    pub fn origin_attr_gen16(&self, origin: NodeId) -> u16 {
        for (_, stored) in self.by_origin_frag.range((origin, 0)..=(origin, u8::MAX)) {
            if let Some(e) = stored.packet.entries.iter().find(|e| e.attr_gen16 != 0) {
                return e.attr_gen16;
            }
        }
        0
    }

    /// Returns `true` iff at least one active origin exists and every active origin advertises
    /// all bits in `cap_mask` (prevents enabling v0.2 control-plane features over v0.1 relays).
    pub fn all_origins_support(&self, cap_mask: u8) -> bool {
        let mut seen_any = false;
        for s in self.by_origin_frag.values() {
            seen_any = true;
            if (s.packet.caps & cap_mask) != cap_mask {
                return false;
            }
        }
        seen_any
    }

    /// Returns `true` iff every active remote origin advertises `cap_mask` AND satisfies `pred(origin)`.
    /// Used by E3 `WireEpochController` to verify every live origin is V3-ready and in `VerifiedRegistry`.
    pub fn all_origins_satisfy<F>(&self, cap_mask: u8, mut pred: F) -> bool
    where
        F: FnMut(NodeId) -> bool,
    {
        let mut seen_any = false;
        for s in self.by_origin_frag.values() {
            seen_any = true;
            if (s.packet.caps & cap_mask) != cap_mask || !pred(s.packet.origin) {
                return false;
            }
        }
        seen_any
    }

    /// O(log N) read-only dedup-before-verify peek for `EdgeLsa` (`O5`): returns `true` iff
    /// `(origin, boot_epoch, lsa_seq, frag_idx, frag_cnt)` would be rejected as duplicate/stale.
    pub fn would_reject_stale_or_dup(
        &self,
        origin: NodeId,
        boot_epoch: u64,
        lsa_seq: u64,
        frag_idx: u8,
        frag_cnt: u8,
    ) -> bool {
        let fcnt = frag_cnt.max(1);
        let fidx = if fcnt == 1 { 0 } else { frag_idx };
        if fidx >= fcnt || fcnt > MAX_LSA_FRAGMENTS {
            return true;
        }
        let Some(&(seen_ep, seen_seq, seen_fcnt, seen_bm, _)) =
            self.highest_seen_epoch.get(&origin)
        else {
            return false;
        };
        let incoming_ver = (boot_epoch, lsa_seq);
        let seen_ver = (seen_ep, seen_seq);
        if incoming_ver < seen_ver {
            return true;
        }
        if incoming_ver == seen_ver {
            let word = (fidx / 64) as usize;
            let bit = 1u64 << (fidx % 64);
            return fcnt != seen_fcnt || (seen_bm[word] & bit) != 0;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_common::EdgeLsaEntry;

    fn mk_entry(pid: u16) -> EdgeLsaEntry {
        EdgeLsaEntry {
            peer_id: NodeId::new(pid).unwrap(),
            flags: 0,
            peer_epoch: 1,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 11_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm: 0,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 900,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 20_000,
        }
    }

    #[test]
    fn lsa_rejects_old_epoch_replay_even_after_expiry() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let l_old = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 5,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![],
        };
        assert!(db.accept(l_old.clone(), 0));
        assert!(!db.accept(l_old.clone(), 1_000)); // duplicate

        let mut l_new = l_old.clone();
        l_new.boot_epoch = 200;
        l_new.lsa_seq = 1;
        assert!(db.accept(l_new, 2_000)); // strictly higher epoch

        // Replaying old epoch must be REJECTED forever!
        assert!(!db.accept(l_old.clone(), 3_000));

        // Even after TTL expiry, old epoch stays rejected!
        db.expire(20_000_000_000);
        assert!(db.by_origin_frag.is_empty());
        assert!(!db.accept(l_old, 21_000_000_000));
    }

    #[test]
    fn lsa_db_reassembles_multi_fragment_and_prunes_shrunk_tail() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let f0 = EdgeLsaPacket {
            origin: n1,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 2,
            caps: 0,
            entries: (2u16..=17u16).map(mk_entry).collect(),
        };
        let f1 = EdgeLsaPacket {
            origin: n1,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 1,
            frag_idx: 1,
            frag_cnt: 2,
            caps: 0,
            entries: (18u16..=21u16).map(mk_entry).collect(),
        };
        assert!(db.accept(f0, 0));
        assert!(db.accept(f1.clone(), 100));
        assert!(!db.accept(f1, 200)); // duplicate fragment rejected
        assert_eq!(db.all_entries().count(), 20);

        // Newer unfragmented LSA must prune old frag 1!
        let f_new = EdgeLsaPacket {
            origin: n1,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 2,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(2)],
        };
        assert!(db.accept(f_new, 300));
        assert_eq!(db.all_entries().count(), 1);
    }

    #[test]
    fn lsa_rejects_same_version_replay_after_expiry() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let single = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 200,
            lsa_seq: 5,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(2)],
        };
        assert!(db.accept(single.clone(), 0));
        db.expire(11_000_000_000);
        assert!(db.all_entries().next().is_none());
        // Replay of exact same (boot_epoch, lsa_seq) after expiry must be rejected (P1-2).
        assert!(!db.accept(single, 12_000_000_000));

        // Multi-fragment: unseen frag 1 accepted, already-seen frag 0 rejected after expiry.
        let n2 = NodeId::new(2).unwrap();
        let f0 = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 200,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 2,
            caps: 0,
            entries: vec![mk_entry(3)],
        };
        let f1 = EdgeLsaPacket {
            frag_idx: 1,
            entries: vec![mk_entry(4)],
            ..f0.clone()
        };
        assert!(db.accept(f0.clone(), 0));
        db.expire(11_000_000_000);
        assert!(!db.accept(f0, 12_000_000_000));
        assert!(db.accept(f1, 12_000_000_000));
    }

    #[test]
    fn capability_gating_detects_mixed_cluster() {
        use veer_common::LSA_CAP_FLEX_ALGO;
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        assert!(!db.all_origins_support(LSA_CAP_FLEX_ALGO));

        let l1 = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 1,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: LSA_CAP_FLEX_ALGO,
            entries: vec![],
        };
        assert!(db.accept(l1, 0));
        assert_eq!(db.origin_caps(n1), LSA_CAP_FLEX_ALGO);
        assert!(db.all_origins_support(LSA_CAP_FLEX_ALGO));

        // Introducing a v0.1 node (caps = 0) gates off cluster-wide feature enablement.
        let l2 = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 1,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![],
        };
        assert!(db.accept(l2, 0));
        assert_eq!(db.origin_caps(n2), 0);
        assert!(!db.all_origins_support(LSA_CAP_FLEX_ALGO));
    }

    #[test]
    fn prev_entry_excursion_ns_handles_single_multi_frag_and_missing() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let n4 = NodeId::new(4).unwrap();
        assert_eq!(db.prev_entry_excursion_ns(n1, n2), None);
        assert_eq!(db.prev_entry_flags(n1, n2), None);

        let mut e2 = mk_entry(2);
        e2.flags = veer_common::LSA_FLAG_LINK_DOWN;
        e2.raw_offset_ns = 35_000_000;
        e2.baseline_offset_ns = 10_000_000;
        let mut e3 = mk_entry(3);
        e3.raw_offset_ns = 8_000_000;
        e3.baseline_offset_ns = 10_000_000;

        let f0 = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 10,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 2,
            caps: 0,
            entries: vec![e2],
        };
        let f1 = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: 10,
            lsa_seq: 1,
            frag_idx: 1,
            frag_cnt: 2,
            caps: 0,
            entries: vec![e3],
        };
        assert!(db.accept(f0, 0));
        assert!(db.accept(f1, 100));
        assert_eq!(db.prev_entry_excursion_ns(n1, n2), Some(25_000_000));
        assert_eq!(
            db.prev_entry_flags(n1, n2),
            Some(veer_common::LSA_FLAG_LINK_DOWN)
        );
        assert_eq!(db.prev_entry_excursion_ns(n1, n3), Some(-2_000_000));
        assert_eq!(db.prev_entry_flags(n1, n3), Some(0));
        assert_eq!(db.prev_entry_excursion_ns(n1, n4), None);
        assert_eq!(db.prev_entry_excursion_ns(n2, n3), None);
    }

    #[test]
    fn lsa_db_never_evicts_long_uptime_origin_and_bounds_lockout_and_churn() {
        let sec = 1_000_000_000i64;
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        let mut db = LsaDb::with_limits(10, 2, 3600);

        // I3: Origin booted 40 days ago (old boot_epoch) refreshing every 4 s for 100,000 s
        // must NEVER be evicted, and old-seq replays must stay rejected.
        let boot_unix_40d_ago = 1_700_000_000u64;
        let old_boot_epoch = (boot_unix_40d_ago << 20) | 0x42;
        let mut captured_seq1 = None;
        for step in 0..25_000u64 {
            let now_ns = (step as i64) * 4 * sec;
            let pkt = EdgeLsaPacket {
                origin: n1,
                ttl: 4,
                boot_epoch: old_boot_epoch,
                lsa_seq: step + 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: 0,
                entries: vec![mk_entry(2)],
            };
            if step == 0 {
                captured_seq1 = Some(pkt.clone());
            }
            assert!(db.accept(pkt, now_ns));
            db.expire(now_ns);
            if step % 3 == 0 {
                assert_eq!(db.evict_silent(now_ns), 0);
            }
        }
        assert_eq!(db.evictions_silence, 0);
        // Replaying seq=1 after 100,000 s is still rejected because live origin was never evicted.
        assert_eq!(
            db.accept_detailed(captured_seq1.clone().unwrap(), 100_000 * sec),
            FloodAcceptOutcome::Older
        );
        // Contrast: a broken boot_epoch-age rule (now_unix - (epoch >> 20) > 3600) would evict n1
        // and wrongly accept captured_seq1!
        let fake_now_unix = boot_unix_40d_ago + 40 * 86_400;
        assert!(fake_now_unix - (old_boot_epoch >> 20) > 3600);

        // I4: Higher epoch restart > 1 s later is always admitted.
        let restarted = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: ((boot_unix_40d_ago + 40 * 86_400) << 20) | 1,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(2)],
        };
        assert!(db.accept(restarted, 100_004 * sec));

        // I6: Capacity fallback evicts only dead origins (live n1 & n2 cannot be evicted).
        let live_n2 = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 500,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(1)],
        };
        assert!(db.accept(live_n2, 100_004 * sec));
        let n3_pkt = EdgeLsaPacket {
            origin: n3,
            ttl: 4,
            boot_epoch: 500,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(1)],
        };
        assert_eq!(
            db.accept_detailed(n3_pkt.clone(), 100_005 * sec),
            FloodAcceptOutcome::CapacityRejected
        );

        // Let n2 expire (> 3*10s dead) while keeping n1 fresh -> dead-only LRU evicts n2 and admits n3.
        let n1_keep = EdgeLsaPacket {
            origin: n1,
            ttl: 4,
            boot_epoch: ((boot_unix_40d_ago + 40 * 86_400) << 20) | 1,
            lsa_seq: 2,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(2)],
        };
        assert!(db.accept(n1_keep, 100_040 * sec));
        db.expire(100_040 * sec);
        assert_eq!(
            db.accept_detailed(n3_pkt, 100_040 * sec),
            FloodAcceptOutcome::Accepted
        );
        assert_eq!(db.evictions_capacity, 1);

        // I5: Epoch regression lockout is bounded by evict_after_s (rejected frames do not refresh last_accept).
        let regressed_n3 = EdgeLsaPacket {
            origin: n3,
            ttl: 4,
            boot_epoch: 100, // lower than 500
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_entry(1)],
        };
        assert_eq!(
            db.accept_detailed(regressed_n3.clone(), 102_000 * sec),
            FloodAcceptOutcome::Older
        );
        db.expire(103_645 * sec);
        assert_eq!(db.evict_silent(103_645 * sec), 2); // both silent > 3600 s evicted
        assert_eq!(
            db.accept_detailed(regressed_n3, 103_646 * sec),
            FloodAcceptOutcome::Accepted
        );
    }

    #[test]
    fn origin_caps_range_equals_scan() {
        let mut db = LsaDb::new(10);
        for origin_id in [2u16, 5, 11, 42] {
            let origin = NodeId::new(origin_id).unwrap();
            let caps = (origin_id as u8) & 0x0F;
            for frag in 0u8..3u8 {
                let pkt = EdgeLsaPacket {
                    origin,
                    ttl: 4,
                    boot_epoch: 100,
                    lsa_seq: 1,
                    frag_idx: frag,
                    frag_cnt: 3,
                    caps,
                    entries: vec![mk_entry(origin_id + 1 + frag as u16)],
                };
                assert!(db.accept(pkt, 1_000_000_000));
            }
        }
        for id in 1u16..=50u16 {
            let nid = NodeId::new(id).unwrap();
            let linear = db
                .by_origin_frag
                .values()
                .find(|s| s.packet.origin == nid)
                .map(|s| s.packet.caps)
                .unwrap_or(0);
            assert_eq!(db.origin_caps(nid), linear);
        }
    }

    #[test]
    fn apply_structure_metadata_patches_out_of_order_metric_lsa() {
        let mut db = LsaDb::new(30);
        let n4 = NodeId::new(4).unwrap();
        let n5 = NodeId::new(5).unwrap();
        let mut e = mk_entry(5);
        e.effective_mtu = 1280;
        e.capacity_mbps_x10 = 0;
        e.attr_gen16 = 0;
        e.flags = 0; // unverified MTU
        let pkt = EdgeLsaPacket {
            origin: n4,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: LSA_CAP_V3_READY,
            entries: vec![e],
        };
        assert_eq!(
            db.accept_v3_metric_lsa(pkt, 1_000_000_000, 90_000_000_000, vec![250]),
            FloodAcceptOutcome::Accepted
        );
        let gen0 = db.gen();
        let fgen0 = db.flex_meta_gen();

        let sp = StructureLsaPacket {
            origin: n4,
            ttl: 8,
            boot_epoch: 100,
            seq: 2,
            caps16: 0x0003,
            attr_gen16: 4,
            refresh_hint_30s: 0,
            entries: vec![veer_common::StructureAdjEntry {
                peer_id: n5,
                ua_sid: 0xE005,
                flags: LSA_FLAG_MTU_VERIFIED as u8,
                effective_mtu: 1520,
                capacity_mbps_x10: 5000,
                transports: Vec::new(),
            }],
        };
        assert!(db.apply_structure_metadata(&sp));
        assert!(db.gen() > gen0);
        assert!(db.flex_meta_gen() > fgen0);
        let patched = db.latest_entry(n4, n5).unwrap();
        assert_eq!(patched.effective_mtu, 1520);
        assert_eq!(patched.capacity_mbps_x10, 5000);
        assert_eq!(patched.attr_gen16, 4);
        assert_ne!(patched.flags & LSA_FLAG_MTU_VERIFIED, 0);
        assert_eq!(db.origin_caps(n4), 0x03 | LSA_CAP_V3_READY);

        // Idempotent repeat does not churn generations.
        let gen1 = db.gen();
        let fgen1 = db.flex_meta_gen();
        assert!(!db.apply_structure_metadata(&sp));
        assert_eq!(db.gen(), gen1);
        assert_eq!(db.flex_meta_gen(), fgen1);

        // Gate W4 P2-12: Different boot_epoch (older OR newer) never cross-epoch patches stored fragment.
        let mut stale_sp = sp.clone();
        stale_sp.boot_epoch = 50;
        stale_sp.entries[0].effective_mtu = 1280;
        assert!(!db.apply_structure_metadata(&stale_sp));
        stale_sp.boot_epoch = 200;
        assert!(!db.apply_structure_metadata(&stale_sp));
        assert_eq!(db.latest_entry(n4, n5).unwrap().effective_mtu, 1520);

        // Gate W4 P2-11 + P2-12: Exempt v3 EdgeLsa carries over slopes and rejects delayed
        // StructureLsa raising MTU above a verified EdgeLsa MtuDecrease.
        let mut dec_e = mk_entry(5);
        dec_e.effective_mtu = 1380;
        dec_e.flags = LSA_FLAG_MTU_VERIFIED;
        dec_e.attr_gen16 = 5;
        let carried = db.existing_slopes_for_entries(n4, std::slice::from_ref(&dec_e));
        assert_eq!(carried, vec![250]);
        let dec_pkt = EdgeLsaPacket {
            origin: n4,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 3,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0x03 | LSA_CAP_V3_READY,
            entries: vec![dec_e],
        };
        assert_eq!(
            db.accept_detailed_with_meta(dec_pkt, 2_000_000_000, 90_000_000_000, carried),
            FloodAcceptOutcome::Accepted
        );
        // Delayed StructureLsa with old 1520 MTU must NOT raise above verified 1380 EdgeLsa!
        assert!(!db.apply_structure_metadata(&sp));
        assert_eq!(db.latest_entry(n4, n5).unwrap().effective_mtu, 1380);
        assert_eq!(db.latest_entry(n4, n5).unwrap().attr_gen16, 5);
    }

    #[test]
    fn a_received_slope_outside_the_drift_envelope_is_not_extrapolated() {
        let n4 = NodeId::new(4).unwrap();
        let limit = i64::from(veer_common::limits::MAX_BASELINE_SLOPE_NS_PER_S);
        for (advertised, applied) in [
            (i32::MAX, 0),
            (i32::MIN, 0),
            (525_001, 0),
            (525_000, limit),
            (-510_000, -limit),
            (20_000, 20_000),
        ] {
            let mut db = LsaDb::new(10);
            let pkt = EdgeLsaPacket {
                origin: n4,
                ttl: 8,
                boot_epoch: 100,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: LSA_CAP_V3_READY,
                entries: vec![mk_entry(5)],
            };
            db.accept_v3_metric_lsa(pkt, 0, 900_000_000_000, vec![advertised]);
            let base = mk_entry(5).baseline_offset_ns;
            let (_, _, ext) = db.all_entries_extrapolated(100_000_000_000).next().unwrap();
            assert_eq!(ext.baseline_offset_ns, base + applied * 100);
        }
    }

    #[test]
    fn v3_wrapped_edge_lsa_preserves_long_ttl() {
        let mut db = LsaDb::new(10);
        let n4 = NodeId::new(4).unwrap();
        let pkt1 = EdgeLsaPacket {
            origin: n4,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: LSA_CAP_V3_READY,
            entries: vec![mk_entry(5)],
        };
        let ttl_180 = 180_000_000_000i64;
        assert_eq!(
            db.accept_detailed_with_meta(pkt1, 1_000_000_000, ttl_180, Vec::new()),
            FloodAcceptOutcome::Accepted
        );
        assert_eq!(db.origin_max_ttl_ns(n4), ttl_180);

        // Exempt v3-wrapped EdgeLsa arrives with local_v3_ttl = 90s: preserves max(90s, 180s) = 180s.
        let pkt2 = EdgeLsaPacket {
            origin: n4,
            ttl: 8,
            boot_epoch: 100,
            lsa_seq: 2,
            frag_idx: 0,
            frag_cnt: 0,
            caps: LSA_CAP_V3_READY,
            entries: vec![mk_entry(5)],
        };
        let eff_ttl = 90_000_000_000i64.max(db.origin_max_ttl_ns(n4));
        assert_eq!(
            db.accept_detailed_with_meta(pkt2, 2_000_000_000, eff_ttl, Vec::new()),
            FloodAcceptOutcome::Accepted
        );
        // Must stay live well past the 10s v2 lsa_ttl_s and past 90s.
        db.expire(150_000_000_000);
        assert!(db.latest_entry(n4, NodeId::new(5).unwrap()).is_some());
    }

    fn mk_frag(origin: u16, seq: u64, frag_idx: u8, frag_cnt: u8) -> EdgeLsaPacket {
        EdgeLsaPacket {
            origin: NodeId::new(origin).unwrap(),
            ttl: 4,
            boot_epoch: 1,
            lsa_seq: seq,
            frag_idx,
            frag_cnt,
            caps: 0,
            entries: vec![mk_entry(2)],
        }
    }

    #[test]
    fn lsa_db_rejects_excess_fragment_counts_without_storing_state() {
        let mut db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        for cnt in [17u8, 255] {
            assert_eq!(
                db.accept_detailed(mk_frag(1, 1, 0, cnt), 0),
                FloodAcceptOutcome::Older
            );
            assert_eq!(
                db.accept_v3_metric_lsa(mk_frag(1, 1, 0, cnt), 0, 90_000_000_000, Vec::new()),
                FloodAcceptOutcome::Older
            );
            assert!(db.would_reject_stale_or_dup(n1, 1, 1, 0, cnt));
        }
        assert_eq!((db.live_fragments_len(), db.versions_len()), (0, 0));
        assert_eq!(db.rejects_older, 4);

        // Nor may it advance the watermark of a known origin.
        assert!(db.accept(mk_frag(1, 2, 0, 0), 0));
        assert!(!db.accept(mk_frag(1, 3, 0, 17), 0));
        assert!(db.accept(mk_frag(1, 3, 0, 0), 0));
    }

    #[test]
    fn lsa_db_live_fragments_are_bounded_per_origin() {
        // 16 fragments carry the 256 adjacencies a config may declare.
        assert_eq!(
            usize::from(MAX_LSA_FRAGMENTS) * veer_common::MAX_LSA_ENTRIES,
            256
        );
        let mut db = LsaDb::new(10);
        for origin in 1..=256u16 {
            for idx in 0..255u8 {
                db.accept(mk_frag(origin, 1, idx, 255), 0);
            }
            for idx in 0..16u8 {
                let got = if origin % 2 == 0 {
                    db.accept_detailed(mk_frag(origin, 1, idx, 16), 0)
                } else {
                    db.accept_v3_metric_lsa(
                        mk_frag(origin, 1, idx, 16),
                        0,
                        90_000_000_000,
                        Vec::new(),
                    )
                };
                assert_eq!(
                    got,
                    FloodAcceptOutcome::Accepted,
                    "origin {origin} frag {idx}"
                );
            }
        }
        assert_eq!(db.live_fragments_len(), 256 * 16);
        assert_eq!(
            db.accept_detailed(mk_frag(257, 1, 0, 16), 0),
            FloodAcceptOutcome::CapacityRejected
        );
    }
}
