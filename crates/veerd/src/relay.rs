// SPDX-License-Identifier: MIT OR Apache-2.0
//! Unified demand-driven flood relay policy (`RelayPolicy`, `RelayView`, `select_relay_peers`).
//!
//! Unilaterally reduces full-mesh flooding copies from `d^2` (blind) to `d * (1 + rho)`
//! without any wire-format or capability changes (`PROTOCOL_VERSION = 2` unchanged).
//! - Unknown or unhealthy direct edge `O -> Y` always falls back to relaying to `Y`.
//! - Urgent failure/delay-jump frames and NAT hole-punching frames are always relayed blind.
//! - Flex-Algo consistency frames (`FlexAlgo`, `EdgeAttr`) use `min(rho + 1, 8)`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use veer_common::limits::RELAY_LOSSY_PPM;
use veer_common::{
    AdjConfig, EdgeLsaEntry, EdgeLsaPacket, EdgeTransportPacket, NodeId, RelayMode,
    StructureLsaPacket, EDGE_TX_FLAG_DOWN, LSA_FLAG_IFACE_DOWN, LSA_FLAG_LINK_DOWN,
};
use veer_probe::lsa::LsaDb;

use crate::transport_runtime::EdgeTransportDb;

/// Semantic relay class of a received control-plane frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayClass {
    /// Newly down edge / transport or `>= 20 ms` excursion jump: always relayed blind.
    Urgent,
    /// Routine `EdgeLsa` or `EdgeTransport` telemetry update: uses `rho`.
    Telemetry,
    /// `FlexAlgo` or `EdgeAttr` consistency frame: uses `min(rho + 1, 8)`.
    FlexConsistency,
    /// `EndpointObserve` or `PunchCoord`: rare and needed when direct links are broken; always blind.
    NatSignal,
}

/// Per-target relay outcome (maps 1:1 to `te_flood_relay_frames_total{kind,decision}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum RelayDecision {
    Blind = 0,
    Urgent = 1,
    Fallback = 2,
    Designated = 3,
    Pruned = 4,
}

impl RelayDecision {
    #[inline]
    pub(crate) const fn should_send(self) -> bool {
        !matches!(self, Self::Pruned)
    }
}

/// Configured relay policy for a `veerd` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelayPolicy {
    pub(crate) mode: RelayMode,
    pub(crate) rho: u8,
}

/// Directed edge health in `RelayView` (packed 2 bits per directed edge `a -> b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum EdgeHealth {
    Unknown = 0,
    Unhealthy = 1,
    Healthy = 2,
}

impl EdgeHealth {
    #[inline]
    const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            1 => Self::Unhealthy,
            2 => Self::Healthy,
            _ => Self::Unknown,
        }
    }
}

/// Compact 2-bit directed-edge health matrix maintained from `LsaDb` + local `last_sent_entries` (H9).
/// At `N = 256` nodes, the matrix uses at most `256 * 256 / 4 = 16 KiB`.
/// Maximum entries retained in the H15 demand-relay LRU memoization table.
pub(crate) const RELAY_MEMO_CAPACITY: usize = 512;

/// Keyed by `(origin, from_peer, origin_epoch, class)`; `RelayView` clears the entire LRU
/// whenever `generation` advances, so the generation word does not need to be stored per entry.
type RelayMemoKey = (NodeId, NodeId, u64, u8);

#[derive(Debug, Clone)]
struct RelayMemoNode {
    key: RelayMemoKey,
    val: Arc<[(u16, RelayDecision)]>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// H15: Compact bounded O(1) LRU cache for demand-relay `select_relay_peers` decisions.
/// Keyed by `(origin, from_peer, origin_epoch, class)` within the current `RelayView` generation.
/// Cleared in O(1) whenever `RelayView` mutates (`rebuild` or `apply_origin`).
#[derive(Debug, Clone, Default)]
struct RelayMemo {
    index: HashMap<RelayMemoKey, usize>,
    nodes: Vec<RelayMemoNode>,
    head: Option<usize>, // MRU
    tail: Option<usize>, // LRU
}

impl RelayMemo {
    fn clear(&mut self) {
        self.index.clear();
        self.nodes.clear();
        self.head = None;
        self.tail = None;
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.index.len()
    }

    fn detach(&mut self, idx: usize) {
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        match prev {
            Some(p) => self.nodes[p].next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].prev = prev,
            None => self.tail = prev,
        }
        self.nodes[idx].prev = None;
        self.nodes[idx].next = None;
    }

    fn push_front(&mut self, idx: usize) {
        self.nodes[idx].prev = None;
        self.nodes[idx].next = self.head;
        match self.head {
            Some(h) => self.nodes[h].prev = Some(idx),
            None => self.tail = Some(idx),
        }
        self.head = Some(idx);
    }

    fn get(&mut self, key: &RelayMemoKey) -> Option<Arc<[(u16, RelayDecision)]>> {
        let &idx = self.index.get(key)?;
        if self.head != Some(idx) {
            self.detach(idx);
            self.push_front(idx);
        }
        Some(Arc::clone(&self.nodes[idx].val))
    }

    fn insert(&mut self, key: RelayMemoKey, val: Arc<[(u16, RelayDecision)]>) {
        if let Some(&idx) = self.index.get(&key) {
            self.nodes[idx].val = val;
            if self.head != Some(idx) {
                self.detach(idx);
                self.push_front(idx);
            }
            return;
        }
        if self.nodes.len() < RELAY_MEMO_CAPACITY {
            let idx = self.nodes.len();
            self.nodes.push(RelayMemoNode {
                key,
                val,
                prev: None,
                next: None,
            });
            self.index.insert(key, idx);
            self.push_front(idx);
        } else if let Some(evict_idx) = self.tail {
            self.detach(evict_idx);
            let old_key = self.nodes[evict_idx].key;
            self.index.remove(&old_key);
            self.nodes[evict_idx].key = key;
            self.nodes[evict_idx].val = val;
            self.index.insert(key, evict_idx);
            self.push_front(evict_idx);
        }
    }
}

/// Supports incremental per-origin updates (`apply_origin`) and generation-guarded `rebuild_if_changed`.
#[derive(Debug, Clone, Default)]
pub(crate) struct RelayView {
    nodes: Vec<NodeId>,
    index: BTreeMap<NodeId, usize>,
    /// 2 bits per `(a_idx * n + b_idx)` directed edge `a -> b`.
    matrix: Vec<u8>,
    /// Last seen `lsa_db.current_epoch(origin)` per remote origin (epoch bump forces full rebuild).
    origin_epochs: BTreeMap<NodeId, u64>,
    /// Per-origin list of peers toward which that origin currently advertises `LSA_FLAG_IFACE_DOWN`.
    iface_down_by_origin: BTreeMap<NodeId, Vec<NodeId>>,
    /// Generation tracking for skipping redundant `sec_tick` rebuilds (H9) and H15 memo invalidation.
    initialized: bool,
    generation: u64,
    last_lsa_gen: u64,
    last_local_hash: [u8; 32],
    memo: RelayMemo,
}

fn hash_local_entries(entries: &[EdgeLsaEntry]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for e in entries {
        h.update(&e.peer_id.get().to_le_bytes());
        h.update(&e.flags.to_le_bytes());
        h.update(&e.peer_epoch.to_le_bytes());
        h.update(&e.loss_short_ppm.to_le_bytes());
    }
    *h.finalize().as_bytes()
}

impl RelayView {
    /// Rebuilds the directed health matrix ONLY when `lsa_db.gen()` or `last_sent_entries`
    /// health fields changed since the last build/update (H9). Returns `true` if rebuilt.
    pub(crate) fn rebuild_if_changed(
        &mut self,
        me: NodeId,
        last_sent_entries: &[EdgeLsaEntry],
        lsa_db: &LsaDb,
    ) -> bool {
        let lsa_gen = lsa_db.gen();
        let local_hash = hash_local_entries(last_sent_entries);
        if self.initialized && self.last_lsa_gen == lsa_gen && self.last_local_hash == local_hash {
            return false;
        }
        self.rebuild(me, last_sent_entries, lsa_db);
        true
    }

    /// Rebuilds the directed health matrix from `lsa_db` and the local node's `last_sent_entries`
    /// (matching what remote peers see for edges terminating at `me`).
    pub(crate) fn rebuild(
        &mut self,
        me: NodeId,
        last_sent_entries: &[EdgeLsaEntry],
        lsa_db: &LsaDb,
    ) {
        let old_nodes = std::mem::take(&mut self.nodes);
        let old_matrix = std::mem::take(&mut self.matrix);
        self.index.clear();
        self.origin_epochs.clear();
        self.iface_down_by_origin.clear();
        self.last_lsa_gen = lsa_db.gen();
        self.last_local_hash = hash_local_entries(last_sent_entries);
        self.initialized = true;

        self.insert_node(me);
        for e in last_sent_entries {
            self.insert_node(e.peer_id);
        }
        for (origin, e) in lsa_db.all_entries() {
            self.insert_node(origin);
            self.insert_node(e.peer_id);
        }
        self.nodes.sort_unstable();
        self.nodes.dedup();
        // Bound RelayView matrix memory (<= 64 KiB at 512 nodes); if an anomalous/spoofed
        // peer_id set exceeds the cap, clear the view so demand relay safely falls back to blind.
        const MAX_RELAY_VIEW_NODES: usize = 512;
        if self.nodes.len() > MAX_RELAY_VIEW_NODES {
            self.nodes.clear();
            if !old_nodes.is_empty() || !old_matrix.is_empty() {
                self.generation = self.generation.wrapping_add(1);
                self.memo.clear();
            }
            return;
        }
        for (idx, &nid) in self.nodes.iter().enumerate() {
            self.index.insert(nid, idx);
        }

        let n = self.nodes.len();
        let total_cells = n.saturating_mul(n);
        self.matrix.resize(total_cells.div_ceil(4), 0);

        let down_mask = LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;

        // Pass 1: populate columns from remote origins and local `last_sent_entries`.
        for (origin, e) in lsa_db.all_entries() {
            if origin == me {
                continue;
            }
            if let Some(ep) = lsa_db.current_epoch(origin) {
                self.origin_epochs.entry(origin).or_insert(ep);
            }
            let h = classify_entry_health(e, lsa_db, down_mask);
            let _ = self.set_health(e.peer_id, origin, h);
            if (e.flags & LSA_FLAG_IFACE_DOWN) != 0 {
                let list = self.iface_down_by_origin.entry(origin).or_default();
                if !list.contains(&e.peer_id) {
                    list.push(e.peer_id);
                }
            }
        }
        for e in last_sent_entries {
            let h = classify_entry_health(e, lsa_db, down_mask);
            let _ = self.set_health(e.peer_id, me, h);
            if (e.flags & LSA_FLAG_IFACE_DOWN) != 0 {
                let list = self.iface_down_by_origin.entry(me).or_default();
                if !list.contains(&e.peer_id) {
                    list.push(e.peer_id);
                }
            }
        }

        // Pass 2: apply order-independent `IFACE_DOWN` reverse overrides (`origin -> peer`).
        let overrides: Vec<(NodeId, Vec<NodeId>)> = self
            .iface_down_by_origin
            .iter()
            .map(|(&o, ps)| (o, ps.clone()))
            .collect();
        for (origin, peers) in overrides {
            for p in peers {
                let _ = self.set_health(origin, p, EdgeHealth::Unhealthy);
            }
        }
        // Gate W3 P2-14: Only invalidate H15 relay memo when the node set or health matrix actually changed!
        if self.nodes != old_nodes || self.matrix != old_matrix {
            self.generation = self.generation.wrapping_add(1);
            self.memo.clear();
        }
    }

    /// Incrementally updates `RelayView` for a single accepted remote `origin` LSA (H9).
    /// Rewrites column `origin` (`* -> origin`) and `origin`'s `IFACE_DOWN` reverse cells
    /// (`origin -> *`) in O(N), falling back to full [`Self::rebuild`] when the node set grows,
    /// `origin`'s boot epoch changed (affecting `classify_entry_health` on other columns), or
    /// `lsa_db.gen()` jumped by more than 1 since the last synced view (Opus W3 P1-1).
    pub(crate) fn apply_origin(
        &mut self,
        me: NodeId,
        origin: NodeId,
        last_sent_entries: &[EdgeLsaEntry],
        lsa_db: &LsaDb,
    ) {
        if origin == me
            || !self.initialized
            || self.nodes.is_empty()
            || lsa_db.gen() != self.last_lsa_gen.wrapping_add(1)
        {
            self.rebuild(me, last_sent_entries, lsa_db);
            return;
        }
        // Fallback if local entries changed or `origin` is new or epoch changed.
        let local_hash = hash_local_entries(last_sent_entries);
        let cur_ep = lsa_db.current_epoch(origin);
        let prev_ep = self.origin_epochs.get(&origin).copied();
        let Some(&oi) = self.index.get(&origin) else {
            self.rebuild(me, last_sent_entries, lsa_db);
            return;
        };
        if local_hash != self.last_local_hash || cur_ep != prev_ep {
            self.rebuild(me, last_sent_entries, lsa_db);
            return;
        }
        // Fallback if any peer in `origin`'s live fragments is not yet in `self.index`.
        for e in lsa_db.entries_for_origin(origin) {
            if !self.index.contains_key(&e.peer_id) {
                self.rebuild(me, last_sent_entries, lsa_db);
                return;
            }
        }

        let n = self.nodes.len();
        let down_mask = LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;

        // Gate W3 P2-14: Compute the new column `(* -> origin)` first and compare cell-by-cell so
        // steady-state periodic LSA refreshes that change ZERO health bits preserve `generation`
        // and keep H15 relay memoization hitting (>95% in steady state)!
        let mut new_col = vec![EdgeHealth::Unknown; n];
        let mut new_down: Vec<NodeId> = Vec::new();
        for e in lsa_db.entries_for_origin(origin) {
            if let Some(&pi) = self.index.get(&e.peer_id) {
                new_col[pi] = classify_entry_health(e, lsa_db, down_mask);
            }
            if (e.flags & LSA_FLAG_IFACE_DOWN) != 0 && !new_down.contains(&e.peer_id) {
                new_down.push(e.peer_id);
            }
        }
        // Re-apply any other origin `x`'s `IFACE_DOWN` override targeting `origin` (`x -> origin`).
        for (&other, peers) in &self.iface_down_by_origin {
            if other != origin && peers.contains(&origin) {
                if let Some(&other_i) = self.index.get(&other) {
                    new_col[other_i] = EdgeHealth::Unhealthy;
                }
            }
        }

        let mut matrix_changed = false;
        for (ai, &h) in new_col.iter().enumerate() {
            if self.set_health_idx(ai, oi, h) {
                matrix_changed = true;
            }
        }

        // 2) Update `origin`'s own `IFACE_DOWN` reverse overrides (`origin -> peer`).
        let prev_down = self
            .iface_down_by_origin
            .remove(&origin)
            .unwrap_or_default();
        for old_p in &prev_down {
            if !new_down.contains(old_p) {
                // Restore `(origin -> old_p)` from `old_p`'s own LSA / `last_sent_entries`.
                let restored = if *old_p == me {
                    last_sent_entries
                        .iter()
                        .find(|e| e.peer_id == origin)
                        .map(|e| classify_entry_health(e, lsa_db, down_mask))
                        .unwrap_or(EdgeHealth::Unknown)
                } else {
                    lsa_db
                        .latest_entry(*old_p, origin)
                        .map(|e| classify_entry_health(e, lsa_db, down_mask))
                        .unwrap_or(EdgeHealth::Unknown)
                };
                if self.set_health(origin, *old_p, restored) {
                    matrix_changed = true;
                }
            }
        }
        for &p in &new_down {
            if self.set_health(origin, p, EdgeHealth::Unhealthy) {
                matrix_changed = true;
            }
        }
        if !new_down.is_empty() {
            self.iface_down_by_origin.insert(origin, new_down);
        }

        if matrix_changed {
            self.generation = self.generation.wrapping_add(1);
            self.memo.clear();
        }
        self.last_lsa_gen = lsa_db.gen();
    }

    fn insert_node(&mut self, n: NodeId) {
        self.nodes.push(n);
    }

    #[inline]
    fn set_health(&mut self, a: NodeId, b: NodeId, h: EdgeHealth) -> bool {
        let (Some(&ai), Some(&bi)) = (self.index.get(&a), self.index.get(&b)) else {
            return false;
        };
        self.set_health_idx(ai, bi, h)
    }

    #[inline]
    fn set_health_idx(&mut self, ai: usize, bi: usize, h: EdgeHealth) -> bool {
        let n = self.nodes.len();
        let cell = ai * n + bi;
        let byte_idx = cell >> 2;
        let shift = (cell & 3) * 2;
        let old = self.matrix[byte_idx];
        let mask = !(0b11u8 << shift);
        let new = (old & mask) | ((h as u8) << shift);
        self.matrix[byte_idx] = new;
        new != old
    }

    #[inline]
    fn node_idx_fast(&self, id: NodeId) -> Option<usize> {
        self.nodes.binary_search(&id).ok()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn health(&self, a: NodeId, b: NodeId) -> EdgeHealth {
        let (Some(&ai), Some(&bi)) = (self.index.get(&a), self.index.get(&b)) else {
            return EdgeHealth::Unknown;
        };
        self.health_idx(ai, bi)
    }

    #[inline]
    fn health_idx(&self, ai: usize, bi: usize) -> EdgeHealth {
        let n = self.nodes.len();
        let cell = ai * n + bi;
        let byte_idx = cell >> 2;
        let shift = (cell & 3) * 2;
        EdgeHealth::from_bits(self.matrix[byte_idx] >> shift)
    }
}

#[inline]
fn classify_entry_health(e: &EdgeLsaEntry, lsa_db: &LsaDb, down_mask: u16) -> EdgeHealth {
    if let Some(cur_ep) = lsa_db.current_epoch(e.peer_id) {
        if e.peer_epoch < cur_ep {
            return EdgeHealth::Unknown;
        }
    }
    if (e.flags & down_mask) != 0 || e.loss_short_ppm >= RELAY_LOSSY_PPM {
        EdgeHealth::Unhealthy
    } else {
        EdgeHealth::Healthy
    }
}

/// Deterministic zero-clock SplitMix64 mixer (consolidated in `veer_common`).
pub(crate) use veer_common::splitmix64;

#[inline]
pub(crate) const fn relay_rank_key(
    origin_epoch: u64,
    origin: NodeId,
    target: NodeId,
    candidate: NodeId,
) -> (u64, NodeId) {
    let seed = origin_epoch
        ^ ((origin.get() as u64) << 32)
        ^ ((target.get() as u64) << 16)
        ^ (candidate.get() as u64);
    (splitmix64(seed), candidate)
}

/// Evaluates `EdgeLsa` urgency BEFORE `lsa_db.accept_detailed()` against the prior LSDB state.
/// Returns `true` iff any entry newly gained `LINK_DOWN`/`IFACE_DOWN` (including a missing prior
/// entry carrying down flags) OR `has_delay_jump` is true. Persistently-down refreshes return `false`.
pub(crate) fn is_edge_lsa_urgent(
    lsa: &EdgeLsaPacket,
    lsa_db: &LsaDb,
    has_delay_jump: bool,
) -> bool {
    if has_delay_jump {
        return true;
    }
    let down_mask = LSA_FLAG_LINK_DOWN | LSA_FLAG_IFACE_DOWN;
    lsa.entries.iter().any(|e| {
        if (e.flags & down_mask) == 0 {
            return false;
        }
        let prev = lsa_db.prev_entry_flags(lsa.origin, e.peer_id).unwrap_or(0);
        (prev & down_mask) == 0
    })
}

/// Evaluates `EdgeTransport` urgency BEFORE `edge_tx_db.accept_detailed()` against prior state.
/// Returns `true` iff any transport metric newly gained `EDGE_TX_FLAG_DOWN`.
pub(crate) fn is_edge_transport_urgent(
    et: &EdgeTransportPacket,
    edge_tx_db: &EdgeTransportDb,
) -> bool {
    et.entries.iter().any(|e| {
        e.transports.iter().any(|m| {
            if (m.flags & EDGE_TX_FLAG_DOWN) == 0 {
                return false;
            }
            let prev = edge_tx_db
                .prev_tx_flags(et.origin, e.peer_id, m.tx_id)
                .unwrap_or(0);
            (prev & EDGE_TX_FLAG_DOWN) == 0
        })
    })
}

/// True when `et`, not yet accepted into `edge_tx_db`, newly reports one of `me`'s outgoing
/// transports to `et.origin` as down, so the local selector should not wait for the next tick.
pub(crate) fn reports_new_tx_down_for(
    et: &EdgeTransportPacket,
    me: NodeId,
    edge_tx_db: &EdgeTransportDb,
) -> bool {
    et.entries.iter().filter(|e| e.peer_id == me).any(|e| {
        e.transports.iter().any(|m| {
            (m.flags & EDGE_TX_FLAG_DOWN) != 0
                && edge_tx_db
                    .prev_tx_flags(et.origin, me, m.tx_id)
                    .is_none_or(|prev| (prev & EDGE_TX_FLAG_DOWN) == 0)
        })
    })
}

/// A `StructureLsa` that only renews the copy already stored for its origin carries nothing a
/// pruned neighbor could act on, so it follows demand relay and leaves any loss to the periodic
/// CSNP. New content, a new boot epoch or an origin with no stored copy stays blind.
pub(crate) fn structure_lsa_relay_class(
    stored: Option<&StructureLsaPacket>,
    new: &StructureLsaPacket,
) -> RelayClass {
    let pure_refresh = stored.is_some_and(|old| {
        old.boot_epoch == new.boot_epoch
            && old.caps16 == new.caps16
            && old.attr_gen16 == new.attr_gen16
            && old.refresh_hint_30s == new.refresh_hint_30s
            && old.entries == new.entries
    });
    if pure_refresh {
        RelayClass::Telemetry
    } else {
        RelayClass::Urgent
    }
}

/// H15: Memoized demand-relay lookup keyed by `(origin, from_peer, origin_epoch, class)` within
/// the current `RelayView` generation (cleared automatically on every generation advance).
/// Compact `(u16, RelayDecision)` tuples keep each entry at `4 B` instead of `16 B`.
/// `Urgent` and `NatSignal` classes always bypass the memo (S2).
/// Returns `(decisions, Some(is_hit))` for memoized classes or `(decisions, None)` on bypass.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_relay_peers_memo(
    policy: RelayPolicy,
    view: &mut RelayView,
    me: NodeId,
    origin: NodeId,
    from_peer: NodeId,
    origin_epoch: u64,
    class: RelayClass,
    adjs: &[AdjConfig],
) -> (Arc<[(u16, RelayDecision)]>, Option<bool>) {
    let pack = |v: Vec<(usize, RelayDecision)>| -> Arc<[(u16, RelayDecision)]> {
        v.into_iter()
            .filter_map(|(i, d)| u16::try_from(i).ok().map(|i16| (i16, d)))
            .collect::<Vec<_>>()
            .into()
    };
    if matches!(class, RelayClass::Urgent | RelayClass::NatSignal) {
        let computed = select_relay_peers(
            policy,
            view,
            me,
            origin,
            from_peer,
            origin_epoch,
            class,
            adjs,
        );
        return (pack(computed), None);
    }
    let key: RelayMemoKey = (origin, from_peer, origin_epoch, class as u8);
    if let Some(hit) = view.memo.get(&key) {
        return (hit, Some(true));
    }
    let computed = pack(select_relay_peers(
        policy,
        view,
        me,
        origin,
        from_peer,
        origin_epoch,
        class,
        adjs,
    ));
    view.memo.insert(key, Arc::clone(&computed));
    (computed, Some(false))
}

/// Decides relay actions for all eligible neighbor adjacencies (`Y != from_peer && Y != origin`).
/// Returns `(adj_index, RelayDecision)` pairs (including `Pruned` entries for telemetry accounting).
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_relay_peers(
    policy: RelayPolicy,
    view: &RelayView,
    me: NodeId,
    origin: NodeId,
    from_peer: NodeId,
    origin_epoch: u64,
    class: RelayClass,
    adjs: &[AdjConfig],
) -> Vec<(usize, RelayDecision)> {
    let mut out = Vec::with_capacity(adjs.len());
    let rho_eff = match class {
        RelayClass::FlexConsistency => (policy.rho as usize).saturating_add(1).min(8),
        _ => policy.rho as usize,
    };

    let oi_opt = view.node_idx_fast(origin);
    let mi_opt = view.node_idx_fast(me);
    let origin_to_me_healthy = match (oi_opt, mi_opt) {
        (Some(oi), Some(mi)) => view.health_idx(oi, mi) == EdgeHealth::Healthy,
        _ => false,
    };

    for (idx, adj) in adjs.iter().enumerate() {
        let target = adj.peer_id;
        if target == from_peer || target == origin {
            continue;
        }
        if policy.mode == RelayMode::Blind {
            out.push((idx, RelayDecision::Blind));
            continue;
        }
        match class {
            RelayClass::Urgent => {
                out.push((idx, RelayDecision::Urgent));
                continue;
            }
            RelayClass::NatSignal => {
                out.push((idx, RelayDecision::Blind));
                continue;
            }
            RelayClass::Telemetry | RelayClass::FlexConsistency => {}
        }

        // Check direct edge `origin -> target`. Any non-Healthy status (Unknown or Unhealthy)
        // triggers unconditional Fallback relay (guarantees R1 lossless equivalence & R4 warm-up).
        let ti_opt = view.node_idx_fast(target);
        let direct_healthy = match (oi_opt, ti_opt) {
            (Some(oi), Some(ti)) => view.health_idx(oi, ti) == EdgeHealth::Healthy,
            _ => false,
        };
        if !direct_healthy {
            out.push((idx, RelayDecision::Fallback));
            continue;
        }
        if rho_eff == 0 {
            out.push((idx, RelayDecision::Pruned));
            continue;
        }
        // `me` can only be in Cand = { Z : health(O->Z)==Healthy && health(Z->Y)==Healthy }
        // if both `O->me` and `me->Y` are Healthy.
        let (Some(oi), Some(mi), Some(ti)) = (oi_opt, mi_opt, ti_opt) else {
            out.push((idx, RelayDecision::Pruned));
            continue;
        };
        if !origin_to_me_healthy || view.health_idx(mi, ti) != EdgeHealth::Healthy {
            out.push((idx, RelayDecision::Pruned));
            continue;
        }

        // Count how many other healthy candidates Z rank strictly before `me`.
        let my_key = relay_rank_key(origin_epoch, origin, target, me);
        let mut better = 0usize;
        for (zi, &z) in view.nodes.iter().enumerate() {
            if z == origin || z == target || z == me {
                continue;
            }
            if view.health_idx(oi, zi) == EdgeHealth::Healthy
                && view.health_idx(zi, ti) == EdgeHealth::Healthy
                && relay_rank_key(origin_epoch, origin, target, z) < my_key
            {
                better += 1;
                if better >= rho_eff {
                    break;
                }
            }
        }
        if better < rho_eff {
            out.push((idx, RelayDecision::Designated));
        } else {
            out.push((idx, RelayDecision::Pruned));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, VecDeque};
    use veer_common::{EdgeTransportEntry, EdgeTransportMetric};

    fn mk_adj(peer_id: u16) -> AdjConfig {
        AdjConfig {
            peer_id: NodeId::new(peer_id).unwrap(),
            peer_name: format!("n{peer_id}"),
            iface: format!("wg-{peer_id}"),
            local_addr: "10.98.0.1".parse().unwrap(),
            remote_addr: "10.98.0.2".parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 100.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: None,
            peer_nat_role: veer_common::NatRole::Disabled,
            transport_mode: veer_common::TransportMode::PrimaryOnly,
            underlay: veer_common::UnderlayFamily::Unknown,
            bias_ms: 0.0,
            transports: Vec::new(),
        }
    }

    fn mk_lsa_entry(peer_id: u16, flags: u16, loss_short_ppm: u32) -> EdgeLsaEntry {
        EdgeLsaEntry {
            peer_id: NodeId::new(peer_id).unwrap(),
            flags,
            peer_epoch: 100,
            raw_offset_ns: 10_000_000,
            baseline_offset_ns: 10_000_000,
            p95_offset_ns: 10_000_000,
            jitter_us: 100,
            loss_long_ppm: 0,
            loss_short_ppm,
            capacity_mbps_x10: 1000,
            residual_mbps_x10: 900,
            effective_mtu: 1420,
            attr_gen16: 0,
            indep_rtt_us: 20_000,
        }
    }

    /// Builds a consistent `RelayView` for `me` given a directed adjacency map `edges[a]` -> set of `b`
    /// where `down_edges` holds directed `(a, b)` pairs marked down.
    fn build_view_for_graph(
        me: NodeId,
        n: u16,
        edges: &BTreeMap<u16, Vec<u16>>,
        down_edges: &BTreeSet<(u16, u16)>,
    ) -> RelayView {
        let mut lsa_db = LsaDb::new(10);
        let mut my_sent = Vec::new();
        for dst in 1..=n {
            let mut entries = Vec::new();
            for (&src, nbrs) in edges {
                if nbrs.contains(&dst) {
                    let flags = if down_edges.contains(&(src, dst)) {
                        LSA_FLAG_LINK_DOWN
                    } else {
                        0
                    };
                    entries.push(mk_lsa_entry(src, flags, 0));
                }
            }
            if dst == me.get() {
                my_sent = entries;
            } else {
                lsa_db.accept(
                    EdgeLsaPacket {
                        origin: NodeId::new(dst).unwrap(),
                        ttl: 4,
                        boot_epoch: 100,
                        lsa_seq: 1,
                        frag_idx: 0,
                        frag_cnt: 0,
                        caps: 0,
                        entries,
                    },
                    1_000_000_000,
                );
            }
        }
        let mut view = RelayView::default();
        view.rebuild(me, &my_sent, &lsa_db);
        view
    }

    /// Simulates lossless hop-by-hop flooding of one packet from `origin` with `init_ttl` across
    /// nodes `1..=n`, returning `(total_transmissions, first_received_ttl_by_node)`.
    fn simulate_flood(
        n: u16,
        origin: u16,
        init_ttl: u8,
        epoch: u64,
        edges: &BTreeMap<u16, Vec<u16>>,
        down_edges: &BTreeSet<(u16, u16)>,
        policies: &BTreeMap<u16, RelayPolicy>,
    ) -> (usize, BTreeMap<u16, u8>) {
        simulate_flood_class(
            n,
            origin,
            init_ttl,
            epoch,
            RelayClass::Telemetry,
            edges,
            down_edges,
            policies,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn simulate_flood_class(
        n: u16,
        origin: u16,
        init_ttl: u8,
        epoch: u64,
        class: RelayClass,
        edges: &BTreeMap<u16, Vec<u16>>,
        down_edges: &BTreeSet<(u16, u16)>,
        policies: &BTreeMap<u16, RelayPolicy>,
    ) -> (usize, BTreeMap<u16, u8>) {
        let mut views = BTreeMap::new();
        let mut adjs_by_node = BTreeMap::new();
        for u in 1..=n {
            views.insert(
                u,
                build_view_for_graph(NodeId::new(u).unwrap(), n, edges, down_edges),
            );
            let mut a = Vec::new();
            if let Some(nbrs) = edges.get(&u) {
                for &v in nbrs {
                    a.push(mk_adj(v));
                }
            }
            adjs_by_node.insert(u, a);
        }

        let mut received_ttl: BTreeMap<u16, u8> = BTreeMap::new();
        received_ttl.insert(origin, init_ttl);
        let mut q: VecDeque<(u16, u16, u8)> = VecDeque::new(); // (from, to, ttl)
        let mut copies = 0usize;

        if let Some(nbrs) = edges.get(&origin) {
            for &v in nbrs {
                copies += 1;
                if !down_edges.contains(&(origin, v)) {
                    q.push_back((origin, v, init_ttl));
                }
            }
        }

        while let Some((from, u, ttl)) = q.pop_front() {
            if received_ttl.contains_key(&u) {
                continue;
            }
            received_ttl.insert(u, ttl);
            if ttl <= 1 {
                continue;
            }
            let next_ttl = ttl - 1;
            let pol = policies[&u];
            let decs = select_relay_peers(
                pol,
                &views[&u],
                NodeId::new(u).unwrap(),
                NodeId::new(origin).unwrap(),
                NodeId::new(from).unwrap(),
                epoch,
                class,
                &adjs_by_node[&u],
            );
            for (idx, dec) in decs {
                if dec.should_send() {
                    let target = adjs_by_node[&u][idx].peer_id.get();
                    copies += 1;
                    if !down_edges.contains(&(u, target)) {
                        q.push_back((u, target, next_ttl));
                    }
                }
            }
        }
        (copies, received_ttl)
    }

    #[test]
    fn blind_is_byte_identical_to_v041_loop() {
        let adjs: Vec<AdjConfig> = (2..=8).map(mk_adj).collect();
        let me = NodeId::new(1).unwrap();
        let origin = NodeId::new(2).unwrap();
        let from_peer = NodeId::new(3).unwrap();
        let view = RelayView::default();
        let pol = RelayPolicy {
            mode: RelayMode::Blind,
            rho: 2,
        };
        let decs = select_relay_peers(
            pol,
            &view,
            me,
            origin,
            from_peer,
            999,
            RelayClass::Telemetry,
            &adjs,
        );
        let legacy: Vec<NodeId> = adjs
            .iter()
            .filter(|a| a.peer_id != from_peer && a.peer_id != origin)
            .map(|a| a.peer_id)
            .collect();
        let picked: Vec<NodeId> = decs
            .iter()
            .filter(|(_, d)| d.should_send())
            .map(|&(i, _)| adjs[i].peer_id)
            .collect();
        assert_eq!(picked, legacy);
        assert!(decs.iter().all(|(_, d)| *d == RelayDecision::Blind));
    }

    #[test]
    fn full_mesh_copy_count_equals_d_times_1_plus_rho() {
        for n in [4u16, 10, 20, 50] {
            let mut edges = BTreeMap::new();
            for u in 1..=n {
                edges.insert(u, (1..=n).filter(|&v| v != u).collect());
            }
            let down = BTreeSet::new();
            let d = (n - 1) as usize;
            let rho = 2usize;

            let blind_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
                .map(|u| {
                    (
                        u,
                        RelayPolicy {
                            mode: RelayMode::Blind,
                            rho: 2,
                        },
                    )
                })
                .collect();
            let (blind_copies, blind_rx) = simulate_flood(n, 1, 4, 42, &edges, &down, &blind_pols);
            assert_eq!(blind_copies, d * d);
            assert_eq!(blind_rx.len(), n as usize);

            let demand_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
                .map(|u| {
                    (
                        u,
                        RelayPolicy {
                            mode: RelayMode::Demand,
                            rho: 2,
                        },
                    )
                })
                .collect();
            let (demand_copies, demand_rx) =
                simulate_flood(n, 1, 4, 42, &edges, &down, &demand_pols);
            let expected = d + d * rho.min(d - 1);
            assert_eq!(
                demand_copies, expected,
                "N={n}: demand copies {demand_copies} != expected {expected}"
            );
            assert_eq!(demand_rx, blind_rx);
        }
    }

    #[test]
    fn lossless_equivalence_random_graphs() {
        // Theorem R1: 1000 seeded random directed graphs (N in 3..=32) with random directed
        // link failures must produce the exact same delivery set and first-copy TTL as blind.
        let mut rng = 0x1234_5678_9abc_def0u64;
        let mut next_u64 = || {
            rng = splitmix64(rng);
            rng
        };

        for trial in 0..1000u64 {
            let n = 3 + (next_u64() % 30) as u16; // 3..=32
            let density_pct = 20 + (next_u64() % 81); // 20%..100%
            let fail_pct = next_u64() % 35; // 0%..34% directed failures
            let init_ttl = (2 + (next_u64() % 5)) as u8;
            let epoch = next_u64();

            let mut edges: BTreeMap<u16, Vec<u16>> = BTreeMap::new();
            let mut down = BTreeSet::new();
            for u in 1..=n {
                let mut nbrs = Vec::new();
                for v in 1..=n {
                    if u == v {
                        continue;
                    }
                    if (next_u64() % 100) < density_pct {
                        nbrs.push(v);
                        if (next_u64() % 100) < fail_pct {
                            down.insert((u, v));
                        }
                    }
                }
                edges.insert(u, nbrs);
            }

            let blind_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
                .map(|u| {
                    (
                        u,
                        RelayPolicy {
                            mode: RelayMode::Blind,
                            rho: 2,
                        },
                    )
                })
                .collect();
            let demand_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
                .map(|u| {
                    (
                        u,
                        RelayPolicy {
                            mode: RelayMode::Demand,
                            rho: 2,
                        },
                    )
                })
                .collect();

            let (bc, b_rx) = simulate_flood(n, 1, init_ttl, epoch, &edges, &down, &blind_pols);
            let (dc, d_rx) = simulate_flood(n, 1, init_ttl, epoch, &edges, &down, &demand_pols);
            assert_eq!(
                d_rx, b_rx,
                "trial {trial} (N={n}): demand delivery/TTL diverged from blind"
            );
            assert!(
                dc <= bc,
                "trial {trial} (N={n}): demand copies {dc} exceeded blind {bc}"
            );
        }
    }

    #[test]
    fn mixed_version_superset() {
        let n = 12u16;
        let mut edges = BTreeMap::new();
        for u in 1..=n {
            edges.insert(u, (1..=n).filter(|&v| v != u).collect());
        }
        let mut down = BTreeSet::new();
        down.insert((1, 5)); // asymmetric failure O->5

        let demand_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
            .map(|u| {
                (
                    u,
                    RelayPolicy {
                        mode: RelayMode::Demand,
                        rho: 2,
                    },
                )
            })
            .collect();
        let mixed_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
            .map(|u| {
                let mode = if u % 2 == 0 {
                    RelayMode::Blind // simulated v0.4.x nodes
                } else {
                    RelayMode::Demand
                };
                (u, RelayPolicy { mode, rho: 2 })
            })
            .collect();
        let blind_pols: BTreeMap<u16, RelayPolicy> = (1..=n)
            .map(|u| {
                (
                    u,
                    RelayPolicy {
                        mode: RelayMode::Blind,
                        rho: 2,
                    },
                )
            })
            .collect();

        let (dc, d_rx) = simulate_flood(n, 1, 4, 777, &edges, &down, &demand_pols);
        let (mc, m_rx) = simulate_flood(n, 1, 4, 777, &edges, &down, &mixed_pols);
        let (bc, b_rx) = simulate_flood(n, 1, 4, 777, &edges, &down, &blind_pols);
        assert_eq!(d_rx, b_rx);
        assert_eq!(m_rx, b_rx);
        assert!(mc >= dc && mc <= bc);
    }

    fn mk_structure(boot_epoch: u64, seq: u32) -> StructureLsaPacket {
        StructureLsaPacket {
            origin: NodeId::new(1).unwrap(),
            ttl: 4,
            boot_epoch,
            seq,
            caps16: 1,
            attr_gen16: 2,
            refresh_hint_30s: 10,
            entries: vec![veer_common::StructureAdjEntry {
                peer_id: NodeId::new(2).unwrap(),
                ua_sid: 0xd002,
                flags: 0,
                effective_mtu: 1420,
                capacity_mbps_x10: 1000,
                transports: Vec::new(),
            }],
        }
    }

    #[test]
    fn structure_relay_is_demand_only_for_a_pure_refresh() {
        let stored = mk_structure(100, 1);
        let mut refresh = mk_structure(100, 2);
        refresh.ttl = 3;
        assert_eq!(
            structure_lsa_relay_class(Some(&stored), &refresh),
            RelayClass::Telemetry
        );

        // A restarted origin and an origin never seen are flooded blind.
        assert_eq!(
            structure_lsa_relay_class(Some(&stored), &mk_structure(101, 1)),
            RelayClass::Urgent
        );
        assert_eq!(
            structure_lsa_relay_class(None, &refresh),
            RelayClass::Urgent
        );

        let changes: [fn(&mut StructureLsaPacket); 4] = [
            |p| p.caps16 ^= 2,
            |p| p.attr_gen16 += 1,
            |p| p.refresh_hint_30s += 1,
            |p| p.entries[0].effective_mtu = 1280,
        ];
        for change in changes {
            let mut changed = refresh.clone();
            change(&mut changed);
            assert_eq!(
                structure_lsa_relay_class(Some(&stored), &changed),
                RelayClass::Urgent
            );
        }
    }

    #[test]
    fn pure_structure_refresh_reaches_every_node_with_fewer_copies() {
        let n = 12u16;
        let mut edges = BTreeMap::new();
        for u in 1..=n {
            edges.insert(u, (1..=n).filter(|&v| v != u).collect());
        }
        let mut down = BTreeSet::new();
        down.insert((1, 5));
        let policies: BTreeMap<u16, RelayPolicy> = (1..=n)
            .map(|u| {
                (
                    u,
                    RelayPolicy {
                        mode: RelayMode::Demand,
                        rho: 2,
                    },
                )
            })
            .collect();

        let stored = mk_structure(100, 1);
        let run = |new: StructureLsaPacket| {
            let class = structure_lsa_relay_class(Some(&stored), &new);
            simulate_flood_class(n, 1, 4, new.boot_epoch, class, &edges, &down, &policies)
        };
        let (refresh_copies, refresh_rx) = run(mk_structure(100, 2));
        let mut changed = mk_structure(100, 2);
        changed.attr_gen16 += 1;
        let (changed_copies, changed_rx) = run(changed);
        let (restart_copies, _) = run(mk_structure(101, 1));

        assert_eq!(refresh_rx.len(), usize::from(n));
        assert_eq!(refresh_rx, changed_rx);
        assert!(refresh_copies < changed_copies);
        assert_eq!(restart_copies, changed_copies);
    }

    #[test]
    fn rank_identical_across_nodes() {
        let n = 10u16;
        let mut edges = BTreeMap::new();
        for u in 1..=n {
            edges.insert(u, (1..=n).filter(|&v| v != u).collect());
        }
        let down = BTreeSet::new();
        let origin = NodeId::new(1).unwrap();
        let target = NodeId::new(9).unwrap();
        let pol = RelayPolicy {
            mode: RelayMode::Demand,
            rho: 2,
        };
        let mut designated = Vec::new();
        for x in 2..=n {
            if x == target.get() {
                continue;
            }
            let me = NodeId::new(x).unwrap();
            let view = build_view_for_graph(me, n, &edges, &down);
            let adjs = vec![mk_adj(target.get())];
            let decs = select_relay_peers(
                pol,
                &view,
                me,
                origin,
                origin,
                12345,
                RelayClass::Telemetry,
                &adjs,
            );
            if decs[0].1 == RelayDecision::Designated {
                designated.push(x);
            }
        }
        assert_eq!(designated.len(), 2, "exactly rho=2 relays must self-select");
    }

    #[test]
    fn empty_lsdb_is_blind() {
        let view = RelayView::default();
        let adjs: Vec<AdjConfig> = (2..=6).map(mk_adj).collect();
        let decs = select_relay_peers(
            RelayPolicy {
                mode: RelayMode::Demand,
                rho: 2,
            },
            &view,
            NodeId::new(1).unwrap(),
            NodeId::new(2).unwrap(),
            NodeId::new(2).unwrap(),
            1,
            RelayClass::Telemetry,
            &adjs,
        );
        assert_eq!(decs.len(), 4);
        assert!(decs.iter().all(|(_, d)| *d == RelayDecision::Fallback));
    }

    #[test]
    fn urgent_new_vs_persistent_classification() {
        let mut lsa_db = LsaDb::new(10);
        let n2 = NodeId::new(2).unwrap();
        let up_lsa = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 1,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_lsa_entry(3, 0, 0)],
        };
        assert!(!is_edge_lsa_urgent(&up_lsa, &lsa_db, false));
        assert!(lsa_db.accept(up_lsa, 1_000_000_000));

        // Transitioning up -> LINK_DOWN is Urgent.
        let down_lsa = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 2,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_lsa_entry(3, LSA_FLAG_LINK_DOWN, 0)],
        };
        assert!(is_edge_lsa_urgent(&down_lsa, &lsa_db, false));
        assert!(lsa_db.accept(down_lsa, 2_000_000_000));

        // Subsequent periodic refresh while persistently down is NOT Urgent.
        let still_down = EdgeLsaPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 100,
            lsa_seq: 3,
            frag_idx: 0,
            frag_cnt: 0,
            caps: 0,
            entries: vec![mk_lsa_entry(3, LSA_FLAG_LINK_DOWN, 0)],
        };
        assert!(!is_edge_lsa_urgent(&still_down, &lsa_db, false));

        // Same new-vs-persistent rule for MsgType 9 EdgeTransport.
        let mut tx_db = EdgeTransportDb::new(10);
        let mk_et = |seq: u64, flags: u16| EdgeTransportPacket {
            origin: n2,
            ttl: 4,
            boot_epoch: 100,
            seq,
            entries: vec![EdgeTransportEntry {
                peer_id: NodeId::new(3).unwrap(),
                active_tx_echo: 1,
                transports: vec![EdgeTransportMetric {
                    tx_id: 2,
                    flags,
                    effective_mtu: 1400,
                    loss_short_ppm: 0,
                    loss_long_ppm: 0,
                    delta_ns_vs_ref: 0,
                    jitter_us: 100,
                }],
            }],
        };
        let et_up = mk_et(1, 0);
        assert!(!is_edge_transport_urgent(&et_up, &tx_db));
        assert!(tx_db.accept(&et_up, 1_000_000_000));

        let et_down = mk_et(2, EDGE_TX_FLAG_DOWN);
        assert!(is_edge_transport_urgent(&et_down, &tx_db));
        // Only the edge the frame describes toward this node is this node's outgoing one.
        let me = NodeId::new(3).unwrap();
        assert!(reports_new_tx_down_for(&et_down, me, &tx_db));
        assert!(!reports_new_tx_down_for(&et_down, n2, &tx_db));
        assert!(!reports_new_tx_down_for(&et_up, me, &tx_db));
        assert!(tx_db.accept(&et_down, 2_000_000_000));

        let et_still_down = mk_et(3, EDGE_TX_FLAG_DOWN);
        assert!(!is_edge_transport_urgent(&et_still_down, &tx_db));
        assert!(!reports_new_tx_down_for(&et_still_down, me, &tx_db));
    }

    #[test]
    fn iface_down_marks_origin_outbound_unhealthy_and_view_caps_at_512() {
        let mut lsa_db = LsaDb::new(10);
        let n1 = NodeId::new(1).unwrap();
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        // Node 2 reports local IFACE_DOWN toward node 3; even before node 3 reports,
        // `2 -> 3` must be marked Unhealthy so relays do not prune traffic to 3.
        assert!(lsa_db.accept(
            EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 10,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: 0,
                entries: vec![mk_lsa_entry(3, LSA_FLAG_IFACE_DOWN, 0)],
            },
            1_000_000_000,
        ));
        let mut view = RelayView::default();
        view.rebuild(n1, &[], &lsa_db);
        assert_eq!(view.health(n3, n2), EdgeHealth::Unhealthy);
        assert_eq!(view.health(n2, n3), EdgeHealth::Unhealthy);

        // Exceeding MAX_RELAY_VIEW_NODES (512) clears view so demand mode falls back to blind.
        let synthetic_local: Vec<EdgeLsaEntry> =
            (2u16..=515u16).map(|id| mk_lsa_entry(id, 0, 0)).collect();
        view.rebuild(n1, &synthetic_local, &lsa_db);
        assert_eq!(view.health(n2, n3), EdgeHealth::Unknown);
    }

    #[test]
    fn incremental_equals_full_rebuild() {
        // Property test (H9): random sequence of accepts (normal, lossy, LINK_DOWN, IFACE_DOWN
        // set/clear, epoch bumps, new origins), expirations, evictions, and local updates;
        // assert cell-by-cell equivalence AND identical `select_relay_peers` after every step.
        let n_nodes: u16 = 8;
        let me = NodeId::new(1).unwrap();
        let all_nodes: Vec<NodeId> = (1..=n_nodes).map(|i| NodeId::new(i).unwrap()).collect();
        let adjs: Vec<AdjConfig> = (2..=n_nodes).map(mk_adj).collect();
        let policy = RelayPolicy {
            mode: RelayMode::Demand,
            rho: 2,
        };

        let mut lsa_db = LsaDb::with_limits(5, 32, 15);
        let mut inc_view = RelayView::default();
        let mut ref_view = RelayView::default();
        let mut epochs = [100u64; 10];
        let mut seqs = [0u64; 10];
        let mut local_entries: Vec<EdgeLsaEntry> = (2..=6).map(|p| mk_lsa_entry(p, 0, 0)).collect();
        inc_view.rebuild(me, &local_entries, &lsa_db);

        let mut rng = 0xfeed_beef_cafe_0009u64;
        let mut next = || {
            rng = splitmix64(rng);
            rng
        };

        let mut now_ns: i64 = 1_000_000_000;
        let mut view_synced = true;
        for step in 0..400u64 {
            now_ns += 500_000_000;
            let op = next() % 10;
            if op < 7 {
                // Accept a remote LSA (possibly with epoch bump, IFACE_DOWN toggle, or new peer).
                let orig_u = 2 + (next() % (n_nodes as u64 - 1)) as u16;
                let origin = NodeId::new(orig_u).unwrap();
                if next() % 15 == 0 {
                    epochs[orig_u as usize] += 1;
                    seqs[orig_u as usize] = 0;
                }
                seqs[orig_u as usize] += 1;
                let mut entries = Vec::new();
                for p in 1..=n_nodes {
                    if p == orig_u || (next() % 5 == 0) {
                        continue;
                    }
                    let flags = match next() % 8 {
                        0 => LSA_FLAG_IFACE_DOWN,
                        1 => LSA_FLAG_LINK_DOWN,
                        _ => 0,
                    };
                    let loss_ppm = if next() % 6 == 0 { 150_000 } else { 0 };
                    let mut e = mk_lsa_entry(p, flags, loss_ppm);
                    // Sometimes stale peer_epoch to test epoch-based Unknown invalidation.
                    e.peer_epoch = if next() % 10 == 0 {
                        epochs[p as usize].saturating_sub(1)
                    } else {
                        epochs[p as usize]
                    };
                    entries.push(e);
                }
                let pkt = EdgeLsaPacket {
                    origin,
                    ttl: 4,
                    boot_epoch: epochs[orig_u as usize],
                    lsa_seq: seqs[orig_u as usize],
                    caps: 0,
                    frag_idx: 0,
                    frag_cnt: 1,
                    entries,
                };
                if lsa_db.accept(pkt, now_ns) {
                    // Opus W3 P1-1 regression check: every 7th accept skips calling `apply_origin`
                    // immediately (simulating a missed/unapplied mutation), then the next `apply_origin`
                    // or `rebuild_if_changed` MUST detect the gen gap and resync without drifting!
                    if step % 7 != 3 {
                        inc_view.apply_origin(me, origin, &local_entries, &lsa_db);
                        view_synced = true;
                    } else {
                        view_synced = false;
                        continue;
                    }
                }
            } else if op == 7 {
                // Expire + evict_silent + generation-guarded rebuild_if_changed.
                let gen_before = lsa_db.gen();
                lsa_db.expire(now_ns);
                let _ = lsa_db.evict_silent(now_ns);
                let rebuilt = inc_view.rebuild_if_changed(me, &local_entries, &lsa_db);
                if view_synced && lsa_db.gen() == gen_before {
                    assert!(!rebuilt, "step {step}: unchanged gen must skip rebuild");
                }
                view_synced = true;
            } else {
                // Mutate local_entries (including IFACE_DOWN toggle) and rebuild_if_changed.
                let idx = (next() as usize) % local_entries.len();
                local_entries[idx].flags = if local_entries[idx].flags == 0 {
                    LSA_FLAG_IFACE_DOWN
                } else {
                    0
                };
                assert!(inc_view.rebuild_if_changed(me, &local_entries, &lsa_db));
                view_synced = true;
                assert!(
                    !inc_view.rebuild_if_changed(me, &local_entries, &lsa_db),
                    "second call without mutation must be a no-op"
                );
            }

            ref_view.rebuild(me, &local_entries, &lsa_db);
            for &a in &all_nodes {
                for &b in &all_nodes {
                    assert_eq!(
                        inc_view.health(a, b),
                        ref_view.health(a, b),
                        "step {step} cell ({a}->{b}) mismatch"
                    );
                }
            }
            let sample_orig = NodeId::new(2 + (step % (n_nodes as u64 - 1)) as u16).unwrap();
            let sample_from = NodeId::new(2 + ((step + 1) % (n_nodes as u64 - 1)) as u16).unwrap();
            let d_inc = select_relay_peers(
                policy,
                &inc_view,
                me,
                sample_orig,
                sample_from,
                100,
                RelayClass::Telemetry,
                &adjs,
            );
            let d_ref = select_relay_peers(
                policy,
                &ref_view,
                me,
                sample_orig,
                sample_from,
                100,
                RelayClass::Telemetry,
                &adjs,
            );
            assert_eq!(d_inc, d_ref, "step {step}: select_relay_peers diverged");
        }
    }

    #[test]
    fn relay_memo_equals_recompute() {
        let n_nodes = 16usize;
        let me = NodeId::new(1).unwrap();
        let all_nodes: Vec<NodeId> = (1..=n_nodes as u16)
            .map(|id| NodeId::new(id).unwrap())
            .collect();
        let adjs: Vec<AdjConfig> = (2..=n_nodes as u16).map(mk_adj).collect();
        let policy = RelayPolicy {
            mode: RelayMode::Demand,
            rho: 2,
        };
        let mut lsa_db = LsaDb::new(30);
        let mut local_entries: Vec<EdgeLsaEntry> = (2..=n_nodes as u16)
            .map(|id| mk_lsa_entry(id, 0, 0))
            .collect();
        let mut view = RelayView::default();
        let mut rng = 0xfeed_face_0512_u64;
        let mut next = || {
            rng = splitmix64(rng);
            rng
        };

        let mut seqs = vec![0u64; n_nodes + 1];
        let mut epochs = vec![100u64; n_nodes + 1];
        let mut now_ns = 1_000_000_000i64;
        let mut hits = 0u64;
        let mut misses = 0u64;
        let mut bypasses = 0u64;

        view.rebuild(me, &local_entries, &lsa_db);

        for step in 0..10_000u64 {
            now_ns += 500_000_000;
            // Mutate ~2% of steps so each RelayView generation serves many steady-state lookups
            // (and hold steady across steps 1000..2200 to exercise 512-entry LRU saturation + eviction).
            let in_lru_burst = (1_000..2_200).contains(&step);
            let op = if in_lru_burst { 99 } else { next() % 150 };
            if op < 2 {
                // Accept a fresh LSA and apply incrementally.
                let origin_id = 2 + (next() as usize % (n_nodes - 1));
                let origin = NodeId::new(origin_id as u16).unwrap();
                seqs[origin_id] += 1;
                if next() % 40 == 0 {
                    epochs[origin_id] += 1;
                    seqs[origin_id] = 1;
                }
                let mut entries = Vec::new();
                for &peer in &all_nodes {
                    if peer == origin {
                        continue;
                    }
                    let roll = next() % 10;
                    let flags = if roll == 0 {
                        LSA_FLAG_LINK_DOWN
                    } else if roll == 1 {
                        LSA_FLAG_IFACE_DOWN
                    } else {
                        0
                    };
                    let loss = if roll == 2 { 150_000 } else { 0 };
                    let mut ent = mk_lsa_entry(peer.get(), flags, loss);
                    ent.peer_epoch = epochs[peer.get() as usize];
                    entries.push(ent);
                }
                let lsa = EdgeLsaPacket {
                    origin,
                    ttl: 4,
                    boot_epoch: epochs[origin_id],
                    lsa_seq: seqs[origin_id],
                    frag_idx: 0,
                    frag_cnt: 0,
                    caps: 0,
                    entries,
                };
                if lsa_db.accept(lsa, now_ns) {
                    view.apply_origin(me, origin, &local_entries, &lsa_db);
                }
            } else if op == 2 {
                // Expire + generation-guarded rebuild_if_changed.
                lsa_db.expire(now_ns);
                let _ = view.rebuild_if_changed(me, &local_entries, &lsa_db);
            } else if op == 3 {
                // Mutate local entries and rebuild_if_changed.
                let idx = (next() as usize) % local_entries.len();
                local_entries[idx].flags ^= LSA_FLAG_IFACE_DOWN;
                let _ = view.rebuild_if_changed(me, &local_entries, &lsa_db);
            }

            let orig = NodeId::new(2 + (next() as usize % (n_nodes - 1)) as u16).unwrap();
            let from = NodeId::new(2 + (next() as usize % (n_nodes - 1)) as u16).unwrap();
            let ep = if in_lru_burst {
                100 + (next() % 8)
            } else {
                100
            };
            let class = match next() % 8 {
                0 => RelayClass::Urgent,
                1 => RelayClass::NatSignal,
                2 | 3 => RelayClass::FlexConsistency,
                _ => RelayClass::Telemetry,
            };

            let (memo_res, hit_opt) =
                select_relay_peers_memo(policy, &mut view, me, orig, from, ep, class, &adjs);
            let ref_res = select_relay_peers(policy, &view, me, orig, from, ep, class, &adjs);
            let memo_expanded: Vec<(usize, RelayDecision)> =
                memo_res.iter().map(|&(i, d)| (usize::from(i), d)).collect();
            assert_eq!(memo_expanded, ref_res, "step {step} memo mismatch");
            assert!(view.memo.len() <= RELAY_MEMO_CAPACITY);

            match class {
                RelayClass::Urgent | RelayClass::NatSignal => {
                    assert_eq!(hit_opt, None, "Urgent/NatSignal must bypass memo");
                    bypasses += 1;
                }
                _ => match hit_opt {
                    Some(true) => hits += 1,
                    Some(false) => misses += 1,
                    None => panic!("expected memo lookup for non-bypass class"),
                },
            }
        }
        assert!(hits > 500, "expected substantial memo hits, got {hits}");
        assert!(
            misses > 100,
            "expected misses across invalidations, got {misses}"
        );
        assert!(
            bypasses > 500,
            "expected Urgent/NatSignal bypasses, got {bypasses}"
        );

        // Gate W3 P2-14: Steady-state periodic EdgeLsa refreshes where health bits do NOT change
        // must keep `view.generation` unchanged so `apply_origin` right before relay lookup HITS!
        let mut steady_hits = 0u64;
        let mut steady_misses = 0u64;
        let healthy_entries = |orig: NodeId| -> Vec<EdgeLsaEntry> {
            all_nodes
                .iter()
                .filter(|&&p| p != orig)
                .map(|&p| {
                    let mut ent = mk_lsa_entry(p.get(), 0, 0);
                    ent.peer_epoch = epochs[p.get() as usize];
                    ent
                })
                .collect()
        };
        // Seed every origin once with healthy entries.
        for origin_id in 2..=n_nodes {
            let orig = NodeId::new(origin_id as u16).unwrap();
            seqs[origin_id] += 1;
            now_ns += 10_000_000;
            let lsa = EdgeLsaPacket {
                origin: orig,
                ttl: 4,
                boot_epoch: epochs[origin_id],
                lsa_seq: seqs[origin_id],
                frag_idx: 0,
                frag_cnt: 0,
                caps: 0,
                entries: healthy_entries(orig),
            };
            assert!(lsa_db.accept(lsa, now_ns));
            view.apply_origin(me, orig, &local_entries, &lsa_db);
        }
        // Now run 200 steady refresh rounds: every accepted EdgeLsa calls `apply_origin` right
        // before `select_relay_peers_memo` (matching `rx.rs` exact order).
        for round in 0..20u64 {
            for origin_id in 2..=n_nodes {
                let orig = NodeId::new(origin_id as u16).unwrap();
                let from = orig;
                seqs[origin_id] += 1;
                now_ns += 10_000_000;
                let lsa = EdgeLsaPacket {
                    origin: orig,
                    ttl: 4,
                    boot_epoch: epochs[origin_id],
                    lsa_seq: seqs[origin_id],
                    frag_idx: 0,
                    frag_cnt: 0,
                    caps: 0,
                    entries: healthy_entries(orig),
                };
                assert!(lsa_db.accept(lsa, now_ns));
                view.apply_origin(me, orig, &local_entries, &lsa_db);
                let (res, hit_opt) = select_relay_peers_memo(
                    policy,
                    &mut view,
                    me,
                    orig,
                    from,
                    epochs[origin_id],
                    RelayClass::Telemetry,
                    &adjs,
                );
                let expected = select_relay_peers(
                    policy,
                    &view,
                    me,
                    orig,
                    from,
                    epochs[origin_id],
                    RelayClass::Telemetry,
                    &adjs,
                );
                let res_expanded: Vec<(usize, RelayDecision)> =
                    res.iter().map(|&(i, d)| (usize::from(i), d)).collect();
                assert_eq!(res_expanded, expected);
                if round > 0 {
                    if hit_opt == Some(true) {
                        steady_hits += 1;
                    } else {
                        steady_misses += 1;
                    }
                }
            }
        }
        assert_eq!(
            steady_misses, 0,
            "steady refreshes must not invalidate memo"
        );
        assert!(
            steady_hits >= 250,
            "expected >= 250 steady hits, got {steady_hits}"
        );
    }
}
