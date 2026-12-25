// SPDX-License-Identifier: MIT OR Apache-2.0
//! Multi-transport adjacency measurement tracking, reference splicing, capability-gated
//! `MsgType 9 (EdgeTransport)` flood DB, damped 2PC `TransportSelector`, clock-free deltas,
//! asymmetry divergence, monotonic min-MTU accounting, and cross-transport residual bandwidth
//! aggregation (v0.4.0 PR 1 + PR 2).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use veer_common::{
    encode_edge_transport_with_key, AdjConfig, AgentConfig, EdgeKey, EdgeTransportEntry,
    EdgeTransportMetric, EdgeTransportPacket, FloodDb, NodeId, TransportId, TransportMode,
    EDGE_TX_FLAG_DOWN, EDGE_TX_FLAG_IS_REF, EDGE_TX_FLAG_MTU_VERIFIED, LSA_CAP_MULTI_TRANSPORT,
    MAX_EDGE_TRANSPORT_ENTRIES,
};
use veer_probe::lsa::LsaDb;
use veer_probe::metrics::TransportMetricSnapshot;
use veer_probe::mtu::MtuState;
use veer_probe::stats::{EdgeSnapshot, IncomingEdgeStats};

pub(crate) const DEFAULT_MAX_TRANSPORT_SWITCHES_PER_HOUR: usize = 12;
pub(crate) const MISMATCH_RECOVERY_CLEAN_PROBES: u32 = 20;
pub(crate) const PRIMARY_UNSPLICE_STABLE_TICKS: u8 = 2;
/// DF-safe wire byte budget per `MsgType 9 (EdgeTransport)` UDP frame (`< 1280 B` IPv6 min MTU).
pub(crate) const MAX_EDGE_TRANSPORT_WIRE_BYTES: usize = 1200;

/// Computes exact clock-free asymmetry divergence `target^ref - target^k` in milliseconds:
///
/// `[(d_ab^ref - d_ba^ref) - (d_ab^k - d_ba^k)] / 2`
/// `= [(indep_rtt^k - indep_rtt^ref) - 2 * (r_ab^k - r_ab^ref)] / 2`
///
/// Both node clock offsets cancel algebraically with zero cross-node sync required.
pub(crate) fn compute_asymmetry_divergence_ms(
    ref_raw_ns: i64,
    tx_raw_ns: i64,
    ref_indep_rtt_ns: Option<i64>,
    tx_indep_rtt_ns: Option<i64>,
) -> Option<f64> {
    let ref_rtt = ref_indep_rtt_ns?;
    let tx_rtt = tx_indep_rtt_ns?;
    let rtt_diff = (tx_rtt as i128) - (ref_rtt as i128);
    let raw_diff = (tx_raw_ns as i128) - (ref_raw_ns as i128);
    Some(((rtt_diff - 2 * raw_diff) as f64) / 2_000_000.0)
}

/// Computes cross-transport residual incoming capacity for an adjacency:
/// `min(shared_capacity - sum_k rx_k, cap_active - rx_active)` clamped to `>= 0`.
pub(crate) fn residual_capacity_mbps(
    adj: &AdjConfig,
    active_tx: TransportId,
    iface_rx_mbps: &BTreeMap<String, f64>,
) -> f64 {
    let resolved = adj.resolved_transports();
    let total_rx: f64 = resolved
        .iter()
        .map(|t| iface_rx_mbps.get(&t.iface).copied().unwrap_or(0.0))
        .sum();
    let shared_res = (adj.capacity_mbps - total_rx).max(0.0);
    let active_res = resolved
        .iter()
        .find(|t| t.id == active_tx)
        .map(|t| {
            let rx = iface_rx_mbps.get(&t.iface).copied().unwrap_or(0.0);
            (t.capacity_mbps - rx).max(0.0)
        })
        .unwrap_or(shared_res);
    shared_res.min(active_res).max(0.0)
}

/// Active-transport overlay applied to `TopologyGraph` (CSPF input) on top of the
/// reference-isolated `GaugeSolution` (never mutates `GaugeSolution` itself).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct EdgeTransportAdjustment {
    pub(crate) delta_ms: f64,
    pub(crate) jitter_ms: f64,
    pub(crate) loss_short: f64,
    pub(crate) loss_long: f64,
}

/// Result of resolving the gauge reference snapshot for an adjacency, including optional
/// constant-delta reference splicing when transport 1 (primary) fails while a backup lives.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedRefSnapshot {
    pub(crate) snapshot: EdgeSnapshot,
    pub(crate) last_tick_delta_ns: Option<i64>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) ref_tx: TransportId,
    pub(crate) splice_event: Option<(TransportId, TransportId, f64)>,
}

/// Tracks per-transport smoothed clock-free deltas, reference splicing, verified MTU history,
/// and wire mismatch guards.
#[derive(Debug, Default)]
pub(crate) struct TransportMeasurementTracker {
    pub(crate) delta_ewma_ms: BTreeMap<(NodeId, TransportId), f64>,
    pub(crate) peer_reported_active_tx: BTreeMap<NodeId, u8>,
    pub(crate) mismatch_peers: BTreeSet<NodeId>,
    pub(crate) mismatch_clean_probes: BTreeMap<NodeId, u32>,
    /// Last DF-verified effective MTU per `(peer, transport)`. Persisted across single-transport
    /// flaps so logical edge MTU does not oscillate upward when a narrower transport drops.
    pub(crate) ever_verified_mtu: BTreeMap<(NodeId, TransportId), u16>,
    /// Active reference transport & constant offset shift `(ref_tx, shift_ns)` per peer.
    /// `shift_ns = 0` when using primary; `-last_delta_ns` when spliced onto a backup transport.
    pub(crate) ref_splice: BTreeMap<NodeId, (TransportId, i64)>,
    pub(crate) primary_recovery_ticks: BTreeMap<NodeId, u8>,
    pub(crate) reference_splice_total: u64,
}

impl TransportMeasurementTracker {
    pub(crate) fn record_probe_active_tx(&mut self, peer_id: NodeId, active_tx_id: u8) {
        if (veer_common::PRIMARY_TRANSPORT_ID..=veer_common::MAX_TRANSPORT_ID)
            .contains(&active_tx_id)
        {
            self.peer_reported_active_tx.insert(peer_id, active_tx_id);
        }
    }

    pub(crate) fn record_mismatch(&mut self, peer_id: NodeId) {
        self.mismatch_peers.insert(peer_id);
        self.mismatch_clean_probes.remove(&peer_id);
    }

    /// Clears `mismatch_peers` automatically after `MISMATCH_RECOVERY_CLEAN_PROBES` consecutive
    /// authenticated probes with matching transport IDs (no daemon restart required).
    pub(crate) fn record_clean_probe(&mut self, peer_id: NodeId) {
        if !self.mismatch_peers.contains(&peer_id) {
            return;
        }
        let streak = self.mismatch_clean_probes.entry(peer_id).or_insert(0);
        *streak = streak.saturating_add(1);
        if *streak >= MISMATCH_RECOVERY_CLEAN_PROBES {
            self.mismatch_peers.remove(&peer_id);
            self.mismatch_clean_probes.remove(&peer_id);
        }
    }

    pub(crate) fn active_ref_tx(&self, peer_id: NodeId) -> TransportId {
        self.ref_splice
            .get(&peer_id)
            .map(|&(tx, _)| tx)
            .unwrap_or(TransportId::PRIMARY)
    }

    pub(crate) fn peer_incoming_active_tx(&self, peer_id: NodeId) -> TransportId {
        self.peer_reported_active_tx
            .get(&peer_id)
            .copied()
            .and_then(|id| TransportId::new(id).ok())
            .unwrap_or(TransportId::PRIMARY)
    }

    pub(crate) fn update_delta_ms(
        &mut self,
        peer_id: NodeId,
        tx_id: TransportId,
        ref_raw_ns: i64,
        tx_raw_ns: i64,
        alpha: f64,
    ) -> f64 {
        let sample_ms = ((tx_raw_ns as i128) - (ref_raw_ns as i128)) as f64 / 1_000_000.0;
        let a = alpha.clamp(0.01, 1.0);
        let entry = self
            .delta_ewma_ms
            .entry((peer_id, tx_id))
            .or_insert(sample_ms);
        *entry = a * sample_ms + (1.0 - a) * *entry;
        *entry
    }

    /// Non-mutating read of the current reference snapshot for fast-path compute, preserving
    /// `splice_event` delivery on the 1 s control loop.
    pub(crate) fn peek_reference_snapshot(
        &self,
        adj: &AdjConfig,
        incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
        down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
        now_ns: i64,
        ttl_ns: i64,
    ) -> Option<ResolvedRefSnapshot> {
        let cur_ref = self.ref_splice.get(&adj.peer_id).copied();
        if let Some((ref_tx, shift_ns)) = cur_ref {
            let key = (adj.peer_id, ref_tx);
            if !down_tx_ifaces.contains(&key) {
                if let Some(st) = incoming.get(&key) {
                    if let Some(mut sn) = st
                        .snapshot(now_ns)
                        .filter(|s| now_ns.saturating_sub(s.last_rx_ns) <= ttl_ns && !s.link_down)
                    {
                        if shift_ns != 0 {
                            sn.raw_offset_ns = sn.raw_offset_ns.saturating_add(shift_ns);
                            sn.baseline_offset_ns = sn.baseline_offset_ns.saturating_add(shift_ns);
                            sn.p95_offset_ns = sn.p95_offset_ns.saturating_add(shift_ns);
                        }
                        return Some(ResolvedRefSnapshot {
                            snapshot: sn,
                            last_tick_delta_ns: st.last_tick_delta_ns,
                            ref_tx,
                            splice_event: None,
                        });
                    }
                }
            }
        }
        let pri_key = (adj.peer_id, TransportId::PRIMARY);
        let pri_st = incoming.get(&pri_key);
        let pri_sn = pri_st
            .and_then(|s| s.snapshot(now_ns))
            .filter(|sn| now_ns.saturating_sub(sn.last_rx_ns) <= ttl_ns);
        pri_sn
            .map(|sn| ResolvedRefSnapshot {
                snapshot: sn,
                last_tick_delta_ns: pri_st.and_then(|s| s.last_tick_delta_ns),
                ref_tx: TransportId::PRIMARY,
                splice_event: None,
            })
            .or_else(|| self.silent_reference(adj, incoming, down_tx_ifaces, now_ns, ttl_ns))
    }

    /// Last measurement of the secondary transport that serves as reference, although it is silent.
    /// Used when the primary has none (it was never heard, or not for `ttl_ns`): without it the peer
    /// would be missing from the LSA instead of being reported as down.
    fn silent_reference(
        &self,
        adj: &AdjConfig,
        incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
        down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
        now_ns: i64,
        ttl_ns: i64,
    ) -> Option<ResolvedRefSnapshot> {
        let &(ref_tx, shift_ns) = self.ref_splice.get(&adj.peer_id)?;
        let key = (adj.peer_id, ref_tx);
        if ref_tx.is_primary() || down_tx_ifaces.contains(&key) {
            return None;
        }
        let st = incoming.get(&key)?;
        let mut sn = st
            .snapshot(now_ns)
            .filter(|s| now_ns.saturating_sub(s.last_rx_ns) <= ttl_ns)?;
        sn.raw_offset_ns = sn.raw_offset_ns.saturating_add(shift_ns);
        sn.baseline_offset_ns = sn.baseline_offset_ns.saturating_add(shift_ns);
        sn.p95_offset_ns = sn.p95_offset_ns.saturating_add(shift_ns);
        Some(ResolvedRefSnapshot {
            snapshot: sn,
            last_tick_delta_ns: st.last_tick_delta_ns,
            ref_tx,
            splice_event: None,
        })
    }

    /// Resolves the gauge-isolated reference observation for `adj`.
    ///
    /// - Normally returns primary transport 1 (`shift = 0`).
    /// - If primary is down/stale and a secondary transport `k` is alive, splices reference
    ///   onto `k` shifted by `-last_delta_ns(k vs primary)` so global gauge input remains
    ///   continuous without clock-offset jumps.
    /// - When primary recovers after being spliced, waits `PRIMARY_UNSPLICE_STABLE_TICKS`
    ///   healthy ticks while the spliced backup remains live so post-recovery EWMA settles cleanly.
    pub(crate) fn resolve_reference_snapshot(
        &mut self,
        adj: &AdjConfig,
        incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
        down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
        now_ns: i64,
        ttl_ns: i64,
    ) -> Option<ResolvedRefSnapshot> {
        let pri_key = (adj.peer_id, TransportId::PRIMARY);
        let pri_st = incoming.get(&pri_key);
        let pri_sn = pri_st
            .and_then(|s| s.snapshot(now_ns))
            .filter(|sn| now_ns.saturating_sub(sn.last_rx_ns) <= ttl_ns);
        let pri_alive =
            !down_tx_ifaces.contains(&pri_key) && pri_sn.as_ref().is_some_and(|sn| !sn.link_down);

        // If currently spliced onto a live backup and primary just recovered, keep spliced
        // for PRIMARY_UNSPLICE_STABLE_TICKS so primary's EWMA stabilizes first.
        if pri_alive && adj.has_extra_transports() {
            if let Some((cur_tx, cur_shift)) = self.ref_splice.get(&adj.peer_id).copied() {
                if cur_tx != TransportId::PRIMARY {
                    let sec_key = (adj.peer_id, cur_tx);
                    let sec_live = !down_tx_ifaces.contains(&sec_key)
                        && incoming
                            .get(&sec_key)
                            .and_then(|s| s.snapshot(now_ns))
                            .is_some_and(|s| {
                                now_ns.saturating_sub(s.last_rx_ns) <= ttl_ns && !s.link_down
                            });
                    let ticks = self.primary_recovery_ticks.entry(adj.peer_id).or_insert(0);
                    *ticks = ticks.saturating_add(1);
                    if sec_live && *ticks < PRIMARY_UNSPLICE_STABLE_TICKS {
                        if let Some(st) = incoming.get(&sec_key) {
                            if let Some(mut sn) = st.snapshot(now_ns) {
                                sn.raw_offset_ns = sn.raw_offset_ns.saturating_add(cur_shift);
                                sn.baseline_offset_ns =
                                    sn.baseline_offset_ns.saturating_add(cur_shift);
                                sn.p95_offset_ns = sn.p95_offset_ns.saturating_add(cur_shift);
                                return Some(ResolvedRefSnapshot {
                                    snapshot: sn,
                                    last_tick_delta_ns: st.last_tick_delta_ns,
                                    ref_tx: cur_tx,
                                    splice_event: None,
                                });
                            }
                        }
                    }
                }
            }
        } else {
            self.primary_recovery_ticks.remove(&adj.peer_id);
        }

        if let Some(sn) = pri_sn.clone() {
            if pri_alive || !adj.has_extra_transports() {
                self.primary_recovery_ticks.remove(&adj.peer_id);
                let prev = self
                    .ref_splice
                    .insert(adj.peer_id, (TransportId::PRIMARY, 0));
                let splice_event = prev.and_then(|(old_tx, _)| {
                    if old_tx != TransportId::PRIMARY {
                        self.reference_splice_total += 1;
                        Some((old_tx, TransportId::PRIMARY, 0.0))
                    } else {
                        None
                    }
                });
                return Some(ResolvedRefSnapshot {
                    snapshot: sn,
                    last_tick_delta_ns: pri_st.and_then(|s| s.last_tick_delta_ns),
                    ref_tx: TransportId::PRIMARY,
                    splice_event,
                });
            }
        }

        if !adj.has_extra_transports() {
            return None;
        }

        // Primary is down or stale: pick a live secondary transport for reference splicing,
        // preferring one that already has a measured delta_ewma_ms against primary.
        let mut live_secondaries = Vec::new();
        for tx in adj.resolved_transports() {
            if tx.id.is_primary() {
                continue;
            }
            let key = (adj.peer_id, tx.id);
            if down_tx_ifaces.contains(&key) {
                continue;
            }
            let Some(st) = incoming.get(&key) else {
                continue;
            };
            let Some(sn) = st
                .snapshot(now_ns)
                .filter(|s| now_ns.saturating_sub(s.last_rx_ns) <= ttl_ns && !s.link_down)
            else {
                continue;
            };
            let has_delta = self.delta_ewma_ms.contains_key(&key);
            live_secondaries.push((has_delta, tx.id, key, st.last_tick_delta_ns, sn));
        }
        // Prefer secondary with measured delta, then lowest TransportId.
        live_secondaries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        if let Some((_, tx_id, key, last_td, mut sn)) = live_secondaries.into_iter().next() {
            let prev_ref = self.ref_splice.get(&adj.peer_id).copied();
            let shift_ns = match prev_ref {
                Some((cur_tx, cur_shift)) if cur_tx == tx_id => cur_shift,
                _ => {
                    let delta_ms = self.delta_ewma_ms.get(&key).copied().unwrap_or(0.0);
                    -((delta_ms * 1_000_000.0).round() as i64)
                }
            };
            let splice_event = match prev_ref {
                Some((old_tx, _)) if old_tx == tx_id => None,
                Some((old_tx, _)) => {
                    self.reference_splice_total += 1;
                    Some((old_tx, tx_id, shift_ns as f64 / 1_000_000.0))
                }
                None => {
                    self.reference_splice_total += 1;
                    Some((TransportId::PRIMARY, tx_id, shift_ns as f64 / 1_000_000.0))
                }
            };
            self.ref_splice.insert(adj.peer_id, (tx_id, shift_ns));
            sn.raw_offset_ns = sn.raw_offset_ns.saturating_add(shift_ns);
            sn.baseline_offset_ns = sn.baseline_offset_ns.saturating_add(shift_ns);
            sn.p95_offset_ns = sn.p95_offset_ns.saturating_add(shift_ns);
            return Some(ResolvedRefSnapshot {
                snapshot: sn,
                last_tick_delta_ns: last_td,
                ref_tx: tx_id,
                splice_event,
            });
        }

        // All secondary transports also unavailable: return stale/down primary snapshot if any.
        pri_sn
            .map(|sn| ResolvedRefSnapshot {
                snapshot: sn,
                last_tick_delta_ns: pri_st.and_then(|s| s.last_tick_delta_ns),
                ref_tx: TransportId::PRIMARY,
                splice_event: None,
            })
            .or_else(|| self.silent_reference(adj, incoming, down_tx_ifaces, now_ns, ttl_ns))
    }

    /// Computes logical edge `(effective_mtu, mtu_verified)` for an adjacency.
    /// Gates on whether the primary transport has *ever* been DF-verified (`ever_verified_mtu`)
    /// so losing the primary during a multi-transport failover never cascades logical MTU to 1280.
    pub(crate) fn effective_logical_mtu(
        &mut self,
        adj: &AdjConfig,
        mtu_states: &BTreeMap<(NodeId, TransportId), MtuState>,
    ) -> (u16, bool) {
        let Some(primary) = mtu_states.get(&(adj.peer_id, TransportId::PRIMARY)) else {
            return (1280, false);
        };
        if !adj.has_extra_transports() {
            return (primary.effective_mtu, primary.verified);
        }
        let mut any_verified = false;
        let mut min_mtu = u16::MAX;
        for tx in adj.resolved_transports() {
            let key = (adj.peer_id, tx.id);
            if let Some(st) = mtu_states.get(&key) {
                if st.verified {
                    self.ever_verified_mtu.insert(key, st.effective_mtu);
                }
            }
            if let Some(&v_mtu) = self.ever_verified_mtu.get(&key) {
                any_verified = true;
                min_mtu = min_mtu.min(v_mtu);
            }
        }
        let primary_ever_verified = self
            .ever_verified_mtu
            .contains_key(&(adj.peer_id, TransportId::PRIMARY));
        if !primary_ever_verified || !any_verified {
            return (1280, false);
        }
        (min_mtu.max(1280), true)
    }

    /// Refreshes per-transport deltas and builds API/Prometheus snapshots for all
    /// adjacencies that configure extra transports (`[[probe.adjacencies.transports]]`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn update_and_build_snapshots(
        &mut self,
        adjs: &[AdjConfig],
        incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
        mtu_states: &BTreeMap<(NodeId, TransportId), MtuState>,
        down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
        iface_rx_mbps: &BTreeMap<String, f64>,
        active_outbound: &BTreeMap<NodeId, TransportId>,
        alpha: f64,
        now_ns: i64,
        ttl_ns: i64,
    ) -> Vec<TransportMetricSnapshot> {
        let mut out = Vec::new();
        for adj in adjs {
            if !adj.has_extra_transports() {
                continue;
            }
            // A down primary keeps its last offset, so the secondary deltas hold rather than
            // track that frozen value.
            let ref_sn = incoming
                .get(&(adj.peer_id, TransportId::PRIMARY))
                .filter(|_| !down_tx_ifaces.contains(&(adj.peer_id, TransportId::PRIMARY)))
                .and_then(|s| s.snapshot(now_ns))
                .filter(|sn| !sn.link_down && now_ns.saturating_sub(sn.last_rx_ns) <= ttl_ns);
            let cur_ref_id = self
                .ref_splice
                .get(&adj.peer_id)
                .map(|&(id, _)| id)
                .unwrap_or(TransportId::PRIMARY);
            let active_id = active_outbound
                .get(&adj.peer_id)
                .copied()
                .unwrap_or(TransportId::PRIMARY);
            let peer_reported = self
                .peer_reported_active_tx
                .get(&adj.peer_id)
                .copied()
                .unwrap_or(0);
            let mismatch_fallback = self.mismatch_peers.contains(&adj.peer_id);

            for tx in adj.resolved_transports() {
                let key = (adj.peer_id, tx.id);
                let sn = incoming
                    .get(&key)
                    .and_then(|s| s.snapshot(now_ns))
                    .filter(|sn| now_ns.saturating_sub(sn.last_rx_ns) <= ttl_ns);
                let is_ref = tx.id == cur_ref_id;
                let (delta_ms, div_ms) = match (tx.id.is_primary(), &ref_sn, &sn) {
                    (true, _, Some(_)) => (Some(0.0), Some(0.0)),
                    (false, Some(r), Some(s)) => {
                        let d = self.update_delta_ms(
                            adj.peer_id,
                            tx.id,
                            r.raw_offset_ns,
                            s.raw_offset_ns,
                            alpha,
                        );
                        let div = compute_asymmetry_divergence_ms(
                            r.raw_offset_ns,
                            s.raw_offset_ns,
                            r.indep_rtt_ns,
                            s.indep_rtt_ns,
                        );
                        (Some(d), div)
                    }
                    _ => (self.delta_ewma_ms.get(&key).copied(), None),
                };
                let mtu_st = mtu_states.get(&key);
                let iface_down = down_tx_ifaces.contains(&key);
                let link_down = iface_down || sn.as_ref().is_none_or(|s| s.link_down);
                out.push(TransportMetricSnapshot {
                    peer_id: adj.peer_id.get(),
                    peer_name: adj.peer_name.clone(),
                    transport_id: tx.id.get(),
                    transport_name: tx.name,
                    iface: tx.iface.clone(),
                    underlay: tx.underlay.as_str().to_string(),
                    is_reference: is_ref,
                    active_outbound: active_id == tx.id,
                    delta_ms_vs_ref: delta_ms,
                    jitter_ms: sn.as_ref().map(|s| s.jitter_ms).unwrap_or(0.0),
                    loss_short: sn.as_ref().map(|s| s.loss_short).unwrap_or(1.0),
                    loss_long: sn.as_ref().map(|s| s.loss_long).unwrap_or(1.0),
                    indep_rtt_ms: sn
                        .as_ref()
                        .and_then(|s| s.indep_rtt_ns)
                        .map(|ns| ns as f64 / 1_000_000.0),
                    asymmetry_divergence_ms: div_ms,
                    effective_mtu: mtu_st.map(|m| m.effective_mtu).unwrap_or(1280),
                    mtu_verified: mtu_st.is_some_and(|m| m.verified),
                    rx_mbps: iface_rx_mbps.get(&tx.iface).copied().unwrap_or(0.0),
                    link_down,
                    iface_down,
                    peer_reported_active_tx: peer_reported,
                    mismatch_fallback,
                });
            }
        }
        out
    }

    /// Builds `MsgType 9 (EdgeTransportEntry)` records for all local multi-transport adjacencies.
    pub(crate) fn build_local_edge_transport_entries(
        &self,
        adjs: &[AdjConfig],
        incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
        mtu_states: &BTreeMap<(NodeId, TransportId), MtuState>,
        down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
        now_ns: i64,
        ttl_ns: i64,
    ) -> Vec<EdgeTransportEntry> {
        let mut entries = Vec::new();
        for adj in adjs {
            if !adj.has_extra_transports() {
                continue;
            }
            let cur_ref_id = self
                .ref_splice
                .get(&adj.peer_id)
                .map(|&(id, _)| id)
                .unwrap_or(TransportId::PRIMARY);
            let active_tx_echo = self
                .peer_reported_active_tx
                .get(&adj.peer_id)
                .copied()
                .unwrap_or(0)
                .min(veer_common::MAX_TRANSPORT_ID);
            let mut metrics = Vec::new();
            for tx in adj.resolved_transports() {
                let key = (adj.peer_id, tx.id);
                let sn = incoming
                    .get(&key)
                    .and_then(|s| s.snapshot(now_ns))
                    .filter(|s| now_ns.saturating_sub(s.last_rx_ns) <= ttl_ns);
                let iface_down = down_tx_ifaces.contains(&key);
                let is_down = iface_down || sn.as_ref().is_none_or(|s| s.link_down);
                let mtu_st = mtu_states.get(&key);
                let mut flags = 0u16;
                if is_down {
                    flags |= EDGE_TX_FLAG_DOWN;
                }
                if mtu_st.is_some_and(|m| m.verified) {
                    flags |= EDGE_TX_FLAG_MTU_VERIFIED;
                }
                if tx.id == cur_ref_id {
                    flags |= EDGE_TX_FLAG_IS_REF;
                }
                let delta_ms = if tx.id.is_primary() {
                    0.0
                } else {
                    self.delta_ewma_ms.get(&key).copied().unwrap_or(0.0)
                };
                let delta_ns = (delta_ms * 1_000_000.0).round() as i64;
                metrics.push(EdgeTransportMetric {
                    tx_id: tx.id.get(),
                    flags,
                    delta_ns_vs_ref: delta_ns,
                    jitter_us: sn
                        .as_ref()
                        .map(|s| (s.jitter_ms * 1000.0).round().clamp(0.0, u32::MAX as f64) as u32)
                        .unwrap_or(0),
                    loss_short_ppm: sn
                        .as_ref()
                        .map(|s| {
                            (s.loss_short * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32
                        })
                        .unwrap_or(1_000_000),
                    loss_long_ppm: sn
                        .as_ref()
                        .map(|s| (s.loss_long * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32)
                        .unwrap_or(1_000_000),
                    effective_mtu: mtu_st.map(|m| m.effective_mtu).unwrap_or(1280),
                });
            }
            if !metrics.is_empty() {
                entries.push(EdgeTransportEntry {
                    peer_id: adj.peer_id,
                    active_tx_echo,
                    transports: metrics,
                });
            }
        }
        entries
    }
}

/// Classification of changes between `last_sent_tx_entries` and `local_tx_entries` (v0.5.0 PR 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EdgeTxChangeClass {
    None,
    Delta,
    TxState,
    Topology,
    UrgentDown,
}

impl EdgeTxChangeClass {
    #[inline]
    pub(crate) const fn is_exempt(self) -> bool {
        !matches!(self, Self::None | Self::Delta)
    }
}

/// Peers with a transport that is down in `cur` and was not down in `prev`.
pub(crate) fn newly_down_tx_peers(
    prev: &[EdgeTransportEntry],
    cur: &[EdgeTransportEntry],
) -> Vec<NodeId> {
    let was_down = |peer: NodeId, tx_id: u8| {
        prev.iter()
            .filter(|e| e.peer_id == peer)
            .flat_map(|e| &e.transports)
            .any(|m| m.tx_id == tx_id && (m.flags & EDGE_TX_FLAG_DOWN) != 0)
    };
    cur.iter()
        .filter(|e| {
            e.transports
                .iter()
                .any(|m| (m.flags & EDGE_TX_FLAG_DOWN) != 0 && !was_down(e.peer_id, m.tx_id))
        })
        .map(|e| e.peer_id)
        .collect()
}

/// Capability-gated flood database for `MsgType 9 (EdgeTransport)` summaries.
#[derive(Debug)]
pub(crate) struct EdgeTransportDb {
    db: FloodDb<NodeId, EdgeTransportEntry>,
    out_seq: u64,
}

impl EdgeTransportDb {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(ttl_s: u64) -> Self {
        let caps = veer_common::scale::FloodCapacities::derive(None);
        Self::with_caps(ttl_s, &caps, 0)
    }

    pub(crate) fn with_caps(
        ttl_s: u64,
        caps: &veer_common::scale::FloodCapacities,
        evict_after_s: u64,
    ) -> Self {
        Self {
            db: FloodDb::with_eviction(ttl_s, caps.edge_keys, evict_after_s),
            out_seq: 0,
        }
    }

    pub(crate) fn expire(&mut self, now_raw_ns: i64) {
        self.db.expire(now_raw_ns);
    }

    pub(crate) fn evict_silent(&mut self, now_raw_ns: i64) -> usize {
        self.db.evict_silent(now_raw_ns)
    }

    pub(crate) fn purge_origin(&mut self, origin: NodeId) {
        self.db.purge_origin(origin);
    }

    pub(crate) fn db_ref(&self) -> &FloodDb<NodeId, EdgeTransportEntry> {
        &self.db
    }

    /// Accepts a verified `EdgeTransportPacket`. Returns `true` if at least one entry advanced state.
    #[allow(dead_code)]
    pub(crate) fn accept(&mut self, pkt: &EdgeTransportPacket, now_raw_ns: i64) -> bool {
        self.accept_detailed(pkt, now_raw_ns).is_accepted()
    }

    /// Detailed acceptance returning whether any entry advanced state or why it was rejected.
    pub(crate) fn accept_detailed(
        &mut self,
        pkt: &EdgeTransportPacket,
        now_raw_ns: i64,
    ) -> veer_common::FloodAcceptOutcome {
        let mut any_new = false;
        let mut any_cap = false;
        let mut any_older = false;
        for entry in &pkt.entries {
            match self.db.accept_detailed(
                pkt.origin,
                entry.peer_id,
                pkt.boot_epoch,
                pkt.seq,
                entry.clone(),
                now_raw_ns,
            ) {
                veer_common::FloodAcceptOutcome::Accepted => any_new = true,
                veer_common::FloodAcceptOutcome::CapacityRejected => any_cap = true,
                veer_common::FloodAcceptOutcome::Older => any_older = true,
                veer_common::FloodAcceptOutcome::Duplicate => {}
            }
        }
        if any_new {
            veer_common::FloodAcceptOutcome::Accepted
        } else if any_cap {
            veer_common::FloodAcceptOutcome::CapacityRejected
        } else if any_older {
            veer_common::FloodAcceptOutcome::Older
        } else {
            veer_common::FloodAcceptOutcome::Duplicate
        }
    }

    /// Returns the previously stored transport flags for `(origin, peer, tx_id)`, if live.
    #[allow(dead_code)]
    pub(crate) fn prev_tx_flags(&self, origin: NodeId, peer: NodeId, tx_id: u8) -> Option<u16> {
        self.db
            .get(origin, &peer)?
            .transports
            .iter()
            .find(|t| t.tx_id == tx_id)
            .map(|t| t.flags)
    }

    /// Returns receiver `peer_id`'s latest feedback for our outgoing edge `my_id -> peer_id`.
    pub(crate) fn feedback_for_outgoing(
        &self,
        my_id: NodeId,
        peer_id: NodeId,
    ) -> Option<&EdgeTransportEntry> {
        self.db.get(peer_id, &my_id)
    }

    /// Returns true if receiver `peer_id` explicitly reports our outgoing `tx_id` as down.
    pub(crate) fn is_outgoing_tx_remote_down(
        &self,
        my_id: NodeId,
        peer_id: NodeId,
        tx_id: TransportId,
    ) -> bool {
        self.feedback_for_outgoing(my_id, peer_id)
            .and_then(|e| e.transports.iter().find(|t| t.tx_id == tx_id.get()))
            .is_some_and(|m| (m.flags & EDGE_TX_FLAG_DOWN) != 0)
    }

    /// Classifies material changes between `prev` and `cur` using dequantized loss thresholds
    /// (`LOSS_SHORT_DELTA_PPM = 30_000`, `LOSS_LONG_DELTA_PPM = 5_000`) and urgent exemptions.
    pub(crate) fn classify_change(
        prev: &[EdgeTransportEntry],
        cur: &[EdgeTransportEntry],
    ) -> EdgeTxChangeClass {
        let mut best = EdgeTxChangeClass::None;
        let upgrade = |cur_best: &mut EdgeTxChangeClass, cand: EdgeTxChangeClass| {
            if (cand as u8) > (*cur_best as u8) {
                *cur_best = cand;
            }
        };
        if prev.len() != cur.len() {
            upgrade(&mut best, EdgeTxChangeClass::Topology);
            if cur.iter().any(|e| {
                e.transports
                    .iter()
                    .any(|m| (m.flags & EDGE_TX_FLAG_DOWN) != 0)
            }) {
                return EdgeTxChangeClass::UrgentDown;
            }
            return best;
        }
        for (a, b) in prev.iter().zip(cur.iter()) {
            if a.peer_id != b.peer_id || a.transports.len() != b.transports.len() {
                upgrade(&mut best, EdgeTxChangeClass::Topology);
                continue;
            }
            if a.active_tx_echo != b.active_tx_echo {
                upgrade(&mut best, EdgeTxChangeClass::TxState);
            }
            for (ma, mb) in a.transports.iter().zip(b.transports.iter()) {
                if ma.tx_id != mb.tx_id {
                    upgrade(&mut best, EdgeTxChangeClass::Topology);
                    continue;
                }
                if (ma.flags & EDGE_TX_FLAG_DOWN) == 0 && (mb.flags & EDGE_TX_FLAG_DOWN) != 0 {
                    return EdgeTxChangeClass::UrgentDown;
                }
                if ma.flags != mb.flags
                    || ma.effective_mtu != mb.effective_mtu
                    || ma.loss_short_ppm.abs_diff(mb.loss_short_ppm)
                        >= veer_common::limits::LOSS_SHORT_DELTA_PPM
                    || ma.loss_long_ppm.abs_diff(mb.loss_long_ppm)
                        >= veer_common::limits::LOSS_LONG_DELTA_PPM
                    || ma.delta_ns_vs_ref.abs_diff(mb.delta_ns_vs_ref) >= 1_500_000
                {
                    upgrade(&mut best, EdgeTxChangeClass::Delta);
                }
            }
        }
        best
    }

    /// Returns true when `cur` differs materially from `prev`.
    #[allow(dead_code)]
    pub(crate) fn entries_materially_changed(
        prev: &[EdgeTransportEntry],
        cur: &[EdgeTransportEntry],
    ) -> bool {
        Self::classify_change(prev, cur) != EdgeTxChangeClass::None
    }

    /// Encodes local `EdgeTransportEntry` list into authenticated packets bounded by BOTH
    /// `MAX_EDGE_TRANSPORT_ENTRIES` and `MAX_EDGE_TRANSPORT_WIRE_BYTES` (`<= 1200 B` DF-safe).
    pub(crate) fn build_outbound_packets(
        &mut self,
        origin: NodeId,
        ttl: u8,
        boot_epoch: u64,
        my_auth_key: &[u8; 32],
        entries: &[EdgeTransportEntry],
    ) -> Vec<Vec<u8>> {
        if entries.is_empty() {
            return Vec::new();
        }
        const HEADER_PLUS_TAG: usize =
            veer_common::EDGE_TRANSPORT_HEADER_LEN + veer_common::AUTH_TAG_LEN;
        const METRIC_BYTES: usize = veer_common::EDGE_TRANSPORT_METRIC_LEN;
        let mut out = Vec::new();
        let mut batch: Vec<EdgeTransportEntry> = Vec::new();
        let mut cur_bytes = HEADER_PLUS_TAG;
        for entry in entries {
            let entry_bytes = 4 + entry.transports.len() * METRIC_BYTES;
            if !batch.is_empty()
                && (batch.len() >= MAX_EDGE_TRANSPORT_ENTRIES
                    || cur_bytes + entry_bytes > MAX_EDGE_TRANSPORT_WIRE_BYTES)
            {
                self.out_seq += 1;
                let pkt = EdgeTransportPacket {
                    origin,
                    ttl,
                    boot_epoch,
                    seq: self.out_seq,
                    entries: std::mem::take(&mut batch),
                };
                if let Ok(wire) = encode_edge_transport_with_key(&pkt, my_auth_key) {
                    out.push(wire);
                }
                cur_bytes = HEADER_PLUS_TAG;
            }
            batch.push(entry.clone());
            cur_bytes += entry_bytes;
        }
        if !batch.is_empty() {
            self.out_seq += 1;
            let pkt = EdgeTransportPacket {
                origin,
                ttl,
                boot_epoch,
                seq: self.out_seq,
                entries: batch,
            };
            if let Ok(wire) = encode_edge_transport_with_key(&pkt, my_auth_key) {
                out.push(wire);
            }
        }
        out
    }

    /// Builds CSPF active-transport adjustments for all edges where a multi-transport receiver
    /// reports an active non-reference transport (never mutates `GaugeSolution`).
    pub(crate) fn build_cspf_adjustments(
        &self,
        my_id: NodeId,
        local_entries: &[EdgeTransportEntry],
        local_active_outbound: &BTreeMap<NodeId, TransportId>,
    ) -> BTreeMap<EdgeKey, EdgeTransportAdjustment> {
        let mut out = BTreeMap::new();
        // Remote edges (`peer_id -> origin`) from flooded EdgeTransport entries.
        for (&(origin, sender), entry) in self.db.iter() {
            let active_id = if sender == my_id {
                local_active_outbound
                    .get(&origin)
                    .map(|t| t.get())
                    .unwrap_or(entry.active_tx_echo)
            } else {
                entry.active_tx_echo
            };
            if active_id <= 1 {
                continue;
            }
            if let Some(m) = entry.transports.iter().find(|t| t.tx_id == active_id) {
                if (m.flags & EDGE_TX_FLAG_DOWN) == 0 {
                    out.insert(
                        EdgeKey::new(sender, origin),
                        EdgeTransportAdjustment {
                            delta_ms: m.delta_ns_vs_ref as f64 / 1_000_000.0,
                            jitter_ms: m.jitter_us as f64 / 1000.0,
                            loss_short: m.loss_short_ppm as f64 / 1_000_000.0,
                            loss_long: m.loss_long_ppm as f64 / 1_000_000.0,
                        },
                    );
                }
            }
        }
        // Local incoming edges (`peer_id -> my_id`).
        for entry in local_entries {
            if entry.active_tx_echo <= 1 {
                continue;
            }
            if let Some(m) = entry
                .transports
                .iter()
                .find(|t| t.tx_id == entry.active_tx_echo)
            {
                if (m.flags & EDGE_TX_FLAG_DOWN) == 0 {
                    out.insert(
                        EdgeKey::new(entry.peer_id, my_id),
                        EdgeTransportAdjustment {
                            delta_ms: m.delta_ns_vs_ref as f64 / 1_000_000.0,
                            jitter_ms: m.jitter_us as f64 / 1000.0,
                            loss_short: m.loss_short_ppm as f64 / 1_000_000.0,
                            loss_long: m.loss_long_ppm as f64 / 1_000_000.0,
                        },
                    );
                }
            }
        }
        out
    }

    /// Returns active delta (ms) for our outgoing edge `my_id -> peer_id` for Flex `EdgeAttr` folding.
    pub(crate) fn active_outgoing_delta_ms(
        &self,
        my_id: NodeId,
        peer_id: NodeId,
        active_tx: TransportId,
    ) -> f64 {
        if active_tx.is_primary() {
            return 0.0;
        }
        self.feedback_for_outgoing(my_id, peer_id)
            .and_then(|e| e.transports.iter().find(|t| t.tx_id == active_tx.get()))
            .filter(|m| (m.flags & EDGE_TX_FLAG_DOWN) == 0)
            .map(|m| m.delta_ns_vs_ref as f64 / 1_000_000.0)
            .unwrap_or(0.0)
    }
}

/// Returns whether peer `peer_id` advertises `LSA_CAP_MULTI_TRANSPORT` in its active `EdgeLsa`.
/// Used to gate all `MsgType 9 (EdgeTransport)` TX/forwarding so `v0.3.x` peers never log false
/// `auth_failures`.
pub(crate) fn peer_supports_multi_transport(lsa_db: &LsaDb, peer_id: NodeId) -> bool {
    (lsa_db.origin_caps(peer_id) & LSA_CAP_MULTI_TRANSPORT) != 0
}

#[derive(Debug, Clone)]
pub(crate) struct TransportSelectorConfig {
    pub(crate) abs_hysteresis_ms: f64,
    pub(crate) rtt_pct_hysteresis: f64,
    pub(crate) confirm_ticks: u32,
    pub(crate) min_hold_s: u64,
    pub(crate) max_hold_s: u64,
    pub(crate) decay_s: u64,
    pub(crate) max_switches_per_hour: usize,
}

impl TransportSelectorConfig {
    pub(crate) fn from_agent_config(cfg: &AgentConfig) -> Self {
        Self {
            abs_hysteresis_ms: cfg.hysteresis_abs_ms,
            rtt_pct_hysteresis: cfg.hysteresis_rtt_pct,
            confirm_ticks: cfg.confirm_ticks,
            min_hold_s: cfg.min_hold_s,
            max_hold_s: cfg.max_hold_s,
            decay_s: cfg.decay_s,
            max_switches_per_hour: DEFAULT_MAX_TRANSPORT_SWITCHES_PER_HOUR,
        }
    }
}

/// Candidate input for one outbound transport evaluated by `TransportSelector`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TransportCandidateInput {
    pub(crate) id: TransportId,
    pub(crate) delta_ms_vs_ref: f64,
    pub(crate) jitter_ms: f64,
    pub(crate) loss_short: f64,
    pub(crate) bias_ms: f64,
    pub(crate) local_down: bool,
    pub(crate) remote_down: bool,
    pub(crate) mtu_verified: bool,
}

impl TransportCandidateInput {
    /// Clock-free Color-10-shaped relative cost:
    /// `delta_ms + 0.25 * jitter_ms + (loss_short * 100) * 10 ms + bias_ms`.
    pub(crate) fn score_ms(&self) -> f64 {
        self.delta_ms_vs_ref
            + 0.25 * self.jitter_ms
            + (self.loss_short * 100.0) * 10.0
            + self.bias_ms
    }

    pub(crate) fn is_healthy(&self) -> bool {
        !self.local_down && !self.remote_down
    }

    pub(crate) fn is_eligible(&self) -> bool {
        self.is_healthy() && (self.mtu_verified || self.id.is_primary())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TransportProposal {
    NoChange,
    Switch {
        from: TransportId,
        to: TransportId,
        reason: &'static str,
        is_failover: bool,
        improvement_ms: f64,
    },
}

/// Per-peer 2PC damped outbound transport selector.
#[derive(Debug, Clone)]
pub(crate) struct PeerTransportSelector {
    cfg: TransportSelectorConfig,
    pub(crate) committed: TransportId,
    /// Target, confirm streak and the last second counted into it.
    pending: Option<(TransportId, u32, u64)>,
    last_switch_s: Option<u64>,
    current_hold_s: u64,
    last_decay_s: u64,
    switch_timestamps_s: VecDeque<u64>,
    pub(crate) total_switches: u64,
    pub(crate) last_reason: &'static str,
}

impl PeerTransportSelector {
    pub(crate) fn new(cfg: TransportSelectorConfig) -> Self {
        let min_h = cfg.min_hold_s;
        Self {
            cfg,
            committed: TransportId::PRIMARY,
            pending: None,
            last_switch_s: None,
            current_hold_s: min_h,
            last_decay_s: 0,
            switch_timestamps_s: VecDeque::new(),
            total_switches: 0,
            last_reason: "initial",
        }
    }

    /// Evaluates candidates and proposes a switch without mutating `committed` (2PC contract).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn propose(
        &mut self,
        now_s: u64,
        mode: TransportMode,
        ref_delay_ms: f64,
        mismatch_fallback: bool,
        plr_frozen: bool,
        candidates: &[TransportCandidateInput],
    ) -> TransportProposal {
        if mode == TransportMode::PrimaryOnly || mismatch_fallback {
            self.pending = None;
            if self.committed != TransportId::PRIMARY {
                return TransportProposal::Switch {
                    from: self.committed,
                    to: TransportId::PRIMARY,
                    reason: if mismatch_fallback {
                        "transport_mismatch_fallback"
                    } else {
                        "primary_only_mode"
                    },
                    is_failover: true,
                    improvement_ms: 0.0,
                };
            }
            return TransportProposal::NoChange;
        }
        if candidates.is_empty() {
            self.pending = None;
            return TransportProposal::NoChange;
        }

        // Decay hold-down stepwise while quiet.
        if self.last_decay_s == 0 {
            self.last_decay_s = now_s;
        } else if now_s.saturating_sub(self.last_decay_s) >= self.cfg.decay_s {
            self.current_hold_s = (self.current_hold_s / 2).max(self.cfg.min_hold_s);
            self.last_decay_s = now_s;
        }

        // Prune rolling 1-hour switch budget window.
        let cutoff = now_s.saturating_sub(3600);
        while self
            .switch_timestamps_s
            .front()
            .is_some_and(|&ts| ts < cutoff)
        {
            self.switch_timestamps_s.pop_front();
        }

        let active = candidates.iter().find(|c| c.id == self.committed);
        let best_eligible = candidates
            .iter()
            .filter(|c| c.is_eligible())
            .min_by(|a, b| {
                a.score_ms()
                    .total_cmp(&b.score_ms())
                    .then_with(|| a.id.cmp(&b.id))
            });

        let Some(best) = best_eligible else {
            self.pending = None;
            return TransportProposal::NoChange;
        };

        let active_dead = active.is_none_or(|a| !a.is_healthy());
        let loss_failover_target = active
            .and_then(|a| {
                (a.loss_short >= 0.05).then(|| {
                    candidates
                        .iter()
                        .filter(|c| {
                            c.id != a.id && c.is_eligible() && c.loss_short <= a.loss_short * 0.5
                        })
                        .min_by(|x, y| {
                            x.score_ms()
                                .total_cmp(&y.score_ms())
                                .then_with(|| x.id.cmp(&y.id))
                        })
                })
            })
            .flatten();

        // Fast failover path: an explicit local/remote down event ALWAYS bypasses PLR hold,
        // hold-down, budget, and confirm ticks (Opus P1-7). Loss is deliberately excluded here.
        // Loss is a noisy measurement and must use the damped path below, otherwise two lossy
        // transports can alternate indefinitely while each one is briefly the better candidate.
        if active_dead && best.id != self.committed {
            self.pending = None;
            let imp = active
                .map(|a| a.score_ms() - best.score_ms())
                .unwrap_or(0.0);
            return TransportProposal::Switch {
                from: self.committed,
                to: best.id,
                reason: "transport_failover",
                is_failover: true,
                improvement_ms: imp,
            };
        }

        // PLR hold suppresses non-failover optimization and return-to-primary switches only.
        if plr_frozen {
            self.pending = None;
            return TransportProposal::NoChange;
        }

        if mode == TransportMode::Failover {
            // Damped like every loss-driven change: away from a severely lossy transport, and back to
            // the primary once it is healthy and MTU-verified (Opus P1-5).
            let primary_ready = candidates
                .iter()
                .find(|c| c.id == TransportId::PRIMARY)
                .is_some_and(|c| c.is_healthy() && c.mtu_verified && c.loss_short < 0.025);
            let target = if let Some(backup) = loss_failover_target {
                Some((backup.id, "transport_degraded_failover"))
            } else if self.committed != TransportId::PRIMARY && primary_ready {
                Some((TransportId::PRIMARY, "transport_return_primary"))
            } else {
                None
            };
            let Some((to, reason)) = target else {
                self.pending = None;
                return TransportProposal::NoChange;
            };
            if let Some(last_s) = self.last_switch_s {
                if now_s.saturating_sub(last_s) < self.current_hold_s {
                    self.pending = None;
                    return TransportProposal::NoChange;
                }
            }
            if self.switch_timestamps_s.len() >= self.cfg.max_switches_per_hour {
                self.pending = None;
                return TransportProposal::NoChange;
            }
            let streak = self.confirm_streak(to, now_s);
            if streak >= self.cfg.confirm_ticks {
                self.pending = None;
                return TransportProposal::Switch {
                    from: self.committed,
                    to,
                    reason,
                    is_failover: false,
                    improvement_ms: 0.0,
                };
            }
            self.pending = Some((to, streak, now_s));
            return TransportProposal::NoChange;
        }

        // Performance optimization path (PerDirection only): hold-down + hourly budget + confirm ticks.
        if best.id == self.committed {
            self.pending = None;
            return TransportProposal::NoChange;
        }
        let Some(act) = active else {
            self.pending = None;
            return TransportProposal::NoChange;
        };
        if let Some(last_s) = self.last_switch_s {
            if now_s.saturating_sub(last_s) < self.current_hold_s {
                self.pending = None;
                return TransportProposal::NoChange;
            }
        }
        if self.switch_timestamps_s.len() >= self.cfg.max_switches_per_hour {
            self.pending = None;
            return TransportProposal::NoChange;
        }

        let improvement = act.score_ms() - best.score_ms();
        let threshold = self
            .cfg
            .abs_hysteresis_ms
            .max(self.cfg.rtt_pct_hysteresis * ref_delay_ms.max(1.0));
        if improvement < threshold {
            self.pending = None;
            return TransportProposal::NoChange;
        }

        let streak = self.confirm_streak(best.id, now_s);
        if streak >= self.cfg.confirm_ticks {
            self.pending = None;
            TransportProposal::Switch {
                from: self.committed,
                to: best.id,
                reason: if loss_failover_target.is_some_and(|target| target.id == best.id) {
                    "transport_degraded_optimize"
                } else {
                    "transport_optimize"
                },
                is_failover: false,
                improvement_ms: improvement,
            }
        } else {
            self.pending = Some((best.id, streak, now_s));
            TransportProposal::NoChange
        }
    }

    /// Confirm ticks count seconds: event-driven evaluations within one second add nothing.
    fn confirm_streak(&self, to: TransportId, now_s: u64) -> u32 {
        match self.pending {
            Some((pid, cnt, last_s)) if pid == to => cnt.saturating_add(u32::from(last_s != now_s)),
            _ => 1,
        }
    }

    /// Commits a switch strictly after 2PC dataplane verification succeeds (or in shadow planner).
    pub(crate) fn commit_switch(
        &mut self,
        now_s: u64,
        to: TransportId,
        is_failover: bool,
        reason: &'static str,
    ) {
        if let Some(prev_s) = self.last_switch_s {
            if !is_failover && now_s.saturating_sub(prev_s) < self.current_hold_s.saturating_mul(2)
            {
                self.current_hold_s = self
                    .current_hold_s
                    .saturating_mul(2)
                    .min(self.cfg.max_hold_s);
            }
        } else {
            self.current_hold_s = self.cfg.min_hold_s;
        }
        self.committed = to;
        self.pending = None;
        self.last_switch_s = Some(now_s);
        self.last_decay_s = now_s;
        self.switch_timestamps_s.push_back(now_s);
        let cap = self.cfg.max_switches_per_hour.max(64);
        while self.switch_timestamps_s.len() > cap {
            self.switch_timestamps_s.pop_front();
        }
        self.total_switches += 1;
        self.last_reason = reason;
    }
}

/// Builds `TransportCandidateInput`s for outbound peer `adj` using receiver `EdgeTransportDb`
/// feedback combined with local interface/silent/MTU state.
/// How long another transport must have delivered probes before one never heard counts as down.
const UNHEARD_AFTER_MS: u64 = 2_000;

pub(crate) fn build_outbound_candidates(
    my_id: NodeId,
    adj: &AdjConfig,
    edge_tx_db: &EdgeTransportDb,
    incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
    mtu_states: &BTreeMap<(NodeId, TransportId), MtuState>,
    down_tx_ifaces: &BTreeSet<(NodeId, TransportId)>,
) -> Vec<TransportCandidateInput> {
    let feedback = edge_tx_db.feedback_for_outgoing(my_id, adj.peer_id);
    let transports = adj.resolved_transports();
    let well_heard = transports.iter().any(|o| {
        incoming.get(&(adj.peer_id, o.id)).is_some_and(|s| {
            let probes = UNHEARD_AFTER_MS.div_ceil(s.effective_probe_interval_ms().max(1));
            !s.link_down && s.rx_count >= probes.max(3)
        })
    });
    let mut out = Vec::with_capacity(transports.len());
    for tx in transports {
        let key = (adj.peer_id, tx.id);
        let local_iface_down = down_tx_ifaces.contains(&key);
        // A secondary never heard, while another transport of this peer has delivered 2 s worth of
        // probes or more: dead since before this process started (kept across a restart). The
        // primary is left to the peer's report.
        let never_heard =
            !tx.id.is_primary() && well_heard && incoming.get(&key).is_none_or(|s| s.rx_count == 0);
        let local_silent = never_heard || incoming.get(&key).is_some_and(|s| s.link_down);
        let local_mtu_ok = mtu_states.get(&key).is_some_and(|m| m.verified);
        let fb = feedback.and_then(|e| e.transports.iter().find(|m| m.tx_id == tx.id.get()));
        let (delta_ms, jitter_ms, loss_short, remote_down, remote_mtu_ok) = match fb {
            Some(m) => (
                m.delta_ns_vs_ref as f64 / 1_000_000.0,
                m.jitter_us as f64 / 1000.0,
                m.loss_short_ppm as f64 / 1_000_000.0,
                (m.flags & EDGE_TX_FLAG_DOWN) != 0,
                (m.flags & EDGE_TX_FLAG_MTU_VERIFIED) != 0,
            ),
            // No feedback at all means the peer has not reported yet. It is not evidence that a
            // restored transport is down. Eligibility still fails closed on the secondary until
            // local MTU verification and measurements are available. Feedback that leaves a
            // secondary out says the peer does not have it.
            None => (
                0.0,
                0.0,
                0.0,
                feedback.is_some() && !tx.id.is_primary(),
                tx.id.is_primary(),
            ),
        };
        out.push(TransportCandidateInput {
            id: tx.id,
            delta_ms_vs_ref: delta_ms,
            jitter_ms,
            loss_short,
            bias_ms: tx.bias_ms,
            local_down: local_iface_down || local_silent,
            remote_down,
            mtu_verified: local_mtu_ok && remote_mtu_ok,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_common::{EdgeLsaPacket, NatRole, TransportConfig, UnderlayFamily};

    fn mk_dual_adj() -> AdjConfig {
        AdjConfig {
            peer_id: NodeId::new(2).unwrap(),
            peer_name: "sjc".to_string(),
            iface: "wg-sjc-4".to_string(),
            local_addr: "10.98.12.1".parse().unwrap(),
            remote_addr: "10.98.12.2".parse().unwrap(),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 300.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: None,
            peer_nat_role: NatRole::Disabled,
            transport_mode: TransportMode::PerDirection,
            underlay: UnderlayFamily::Ipv4,
            bias_ms: 0.0,
            transports: vec![TransportConfig {
                id: TransportId::new(2).unwrap(),
                name: "v6".to_string(),
                iface: "wg-sjc-6".to_string(),
                local_addr: "10.98.212.1".parse().unwrap(),
                remote_addr: "10.98.212.2".parse().unwrap(),
                remote_port: 52010,
                configured_mtu: 1400,
                local_addr6: None,
                remote_addr6: None,
                underlay: UnderlayFamily::Ipv6,
                bias_ms: 0.0,
                capacity_mbps: Some(200.0),
                wg_public_key: None,
                peer_nat_role: None,
            }],
        }
    }

    fn mk_sel_cfg() -> TransportSelectorConfig {
        TransportSelectorConfig {
            abs_hysteresis_ms: 3.0,
            rtt_pct_hysteresis: 0.10,
            confirm_ticks: 3,
            min_hold_s: 30,
            max_hold_s: 600,
            decay_s: 300,
            max_switches_per_hour: 4,
        }
    }

    #[test]
    fn missing_transport_feedback_is_not_remote_down_evidence() {
        let adj = mk_dual_adj();
        let db = EdgeTransportDb::new(10);
        let candidates = build_outbound_candidates(
            NodeId::new(1).unwrap(),
            &adj,
            &db,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        assert_eq!(candidates.len(), 2);
        assert!(!candidates[1].remote_down);
        assert!(
            !candidates[1].is_eligible(),
            "unmeasured secondary remains fail-closed"
        );
    }

    /// A secondary kept across a restart that is dead: nothing is ever heard on it, so no silence
    /// timeout can fire. It counts as down once the primary has delivered 2 s worth of probes.
    #[test]
    fn a_transport_never_heard_since_start_counts_as_down() {
        let adj = mk_dual_adj();
        let (me, peer, t2) = (
            NodeId::new(1).unwrap(),
            adj.peer_id,
            TransportId::new(2).unwrap(),
        );
        let down = |incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
                    db: &EdgeTransportDb| {
            let c = build_outbound_candidates(
                me,
                &adj,
                db,
                incoming,
                &BTreeMap::new(),
                &BTreeSet::new(),
            );
            (
                c[0].local_down || c[0].remote_down,
                c[1].local_down,
                c[1].remote_down,
            )
        };
        let empty = EdgeTransportDb::new(10);
        let mut incoming = BTreeMap::new();
        let mut pri = IncomingEdgeStats::new(0.5, 100);
        for i in 1..=19u64 {
            let tx = i as i64 * 100_000_000;
            pri.record_probe(1, i, tx, tx + 20_000_000, 1, 0, 0, 0);
        }
        incoming.insert((peer, TransportId::PRIMARY), pri.clone());
        assert_eq!(
            down(&incoming, &empty),
            (false, false, false),
            "19 probes are too few"
        );
        pri.record_probe(1, 20, 2_000_000_000, 2_020_000_000, 1, 0, 0, 0);
        incoming.insert((peer, TransportId::PRIMARY), pri.clone());
        assert_eq!(down(&incoming, &empty), (false, true, false));
        // Heard once: from then on the silence timeout judges it.
        let mut sec = IncomingEdgeStats::new(0.5, 100);
        sec.record_probe(1, 1, 2_000_000_000, 2_015_000_000, 1, 0, 0, 0);
        incoming.insert((peer, t2), sec);
        assert_eq!(down(&incoming, &empty), (false, false, false));
        // The primary is never judged by this rule, however long only the secondary is heard.
        let mut only_sec = BTreeMap::new();
        only_sec.insert((peer, t2), pri);
        assert_eq!(down(&only_sec, &empty), (false, false, false));
        // Feedback that lists the primary only: the peer does not have the secondary.
        let mut db = EdgeTransportDb::new(10);
        let metric = EdgeTransportMetric {
            tx_id: 1,
            flags: EDGE_TX_FLAG_MTU_VERIFIED,
            delta_ns_vs_ref: 0,
            jitter_us: 100,
            loss_short_ppm: 0,
            loss_long_ppm: 0,
            effective_mtu: 1400,
        };
        assert!(db.accept(
            &EdgeTransportPacket {
                origin: peer,
                ttl: 8,
                boot_epoch: 1,
                seq: 1,
                entries: vec![EdgeTransportEntry {
                    peer_id: me,
                    active_tx_echo: 1,
                    transports: vec![metric],
                }],
            },
            1,
        ));
        assert_eq!(down(&only_sec, &db), (false, false, true));
    }

    #[test]
    fn clock_offset_cancels_in_delta_and_asymmetry_divergence() {
        for &clock_offset_ms in &[-50_000i64, -123, 0, 777, 9_876_543] {
            let theta_ns = clock_offset_ms * 1_000_000;
            let r_ab_ref = 20_000_000 + theta_ns;
            let r_ab_v6 = 15_000_000 + theta_ns;
            let mut trk = TransportMeasurementTracker::default();
            let d = trk.update_delta_ms(
                NodeId::new(2).unwrap(),
                TransportId::new(2).unwrap(),
                r_ab_ref,
                r_ab_v6,
                1.0,
            );
            assert!((d - (-5.0)).abs() < 1e-6, "delta={d}");
            let div = compute_asymmetry_divergence_ms(
                r_ab_ref,
                r_ab_v6,
                Some(40_000_000),
                Some(40_000_000),
            )
            .unwrap();
            assert!((div - 5.0).abs() < 1e-6, "div={div}");
        }
    }

    #[test]
    fn property_selector_ranking_is_invariant_to_clock_offset_and_500ppm_drift() {
        // 50 pseudo-random (theta, drift_ppm <= 500) scenarios:
        // True delays: v4 = 25 ms, v6 = 18 ms (delta = -7 ms), stagger dt = 50 ms.
        // Max drift residual at 500 ppm * 50 ms = 0.025 ms << 3.0 ms hysteresis.
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let mut seed = 0x5EED_1234_u64;
        for _ in 0..50 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let theta_ns = ((seed >> 16) as i64) - (1i64 << 47);
            let drift_ppm = ((seed & 0x3FF) as i64 % 1001) - 500; // [-500, +500] ppm
            let stagger_s = 0.050;
            let drift_ns = ((drift_ppm as f64) * 1e-6 * stagger_s * 1e9).round() as i64;

            let r_v4 = 25_000_000 + theta_ns;
            let r_v6 = 18_000_000 + theta_ns + drift_ns;
            let mut trk = TransportMeasurementTracker::default();
            let delta = trk.update_delta_ms(NodeId::new(2).unwrap(), t2, r_v4, r_v6, 1.0);

            let cands = [
                TransportCandidateInput {
                    id: t1,
                    delta_ms_vs_ref: 0.0,
                    jitter_ms: 0.2,
                    loss_short: 0.0,
                    bias_ms: 0.0,
                    local_down: false,
                    remote_down: false,
                    mtu_verified: true,
                },
                TransportCandidateInput {
                    id: t2,
                    delta_ms_vs_ref: delta,
                    jitter_ms: 0.2,
                    loss_short: 0.0,
                    bias_ms: 0.0,
                    local_down: false,
                    remote_down: false,
                    mtu_verified: true,
                },
            ];
            let mut sel = PeerTransportSelector::new(mk_sel_cfg());
            assert_eq!(
                sel.propose(10, TransportMode::PerDirection, 25.0, false, false, &cands),
                TransportProposal::NoChange
            );
            assert_eq!(
                sel.propose(11, TransportMode::PerDirection, 25.0, false, false, &cands),
                TransportProposal::NoChange
            );
            match sel.propose(12, TransportMode::PerDirection, 25.0, false, false, &cands) {
                TransportProposal::Switch {
                    to, is_failover, ..
                } => {
                    assert_eq!(to, t2);
                    assert!(!is_failover);
                }
                other => panic!("expected switch to t2, got {other:?}"),
            }
        }
    }

    #[test]
    fn reference_splicing_preserves_continuous_gauge_offset_on_primary_failure() {
        let adj = mk_dual_adj();
        let pid = adj.peer_id;
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let theta_ns = 123_456_000_000i64; // +123.456 s clock offset
        let mut incoming = BTreeMap::new();
        let mut s1 = IncomingEdgeStats::new(0.5, 100);
        let mut s2 = IncomingEdgeStats::new(0.5, 100);
        let base_t = 10_000_000_000i64;
        // Feed primary (20 ms + theta) and secondary (15 ms + theta) -> delta = -5 ms.
        for i in 1u64..=5 {
            let tx = base_t + (i as i64) * 100_000_000;
            s1.record_probe(1, i, tx, tx + 20_000_000 + theta_ns, 1, 0, 0, 0);
            s2.record_probe(1, i, tx, tx + 15_000_000 + theta_ns, 1, 0, 0, 0);
        }
        let now_ns = base_t + 600_000_000;
        s1.tick_1s(now_ns);
        s2.tick_1s(now_ns);
        incoming.insert((pid, t1), s1);
        incoming.insert((pid, t2), s2);

        let mut trk = TransportMeasurementTracker::default();
        let sn1 = incoming[&(pid, t1)].snapshot(now_ns).unwrap();
        let sn2 = incoming[&(pid, t2)].snapshot(now_ns).unwrap();
        let delta = trk.update_delta_ms(pid, t2, sn1.raw_offset_ns, sn2.raw_offset_ns, 1.0);
        assert!((delta - (-5.0)).abs() < 1e-6);

        let down_empty = BTreeSet::new();
        let r0 = trk
            .resolve_reference_snapshot(&adj, &incoming, &down_empty, now_ns, 10_000_000_000)
            .unwrap();
        assert_eq!(r0.ref_tx, t1);
        assert_eq!(r0.snapshot.raw_offset_ns, 20_000_000 + theta_ns);

        // Now primary carrier fails -> splice onto t2 with +5 ms shift so gauge offset stays 20 ms + theta!
        let down_pri = BTreeSet::from([(pid, t1)]);
        let r1 = trk
            .resolve_reference_snapshot(&adj, &incoming, &down_pri, now_ns, 10_000_000_000)
            .unwrap();
        assert_eq!(r1.ref_tx, t2);
        assert!(r1.splice_event.is_some());
        assert_eq!(trk.reference_splice_total, 1);
        assert_eq!(r1.snapshot.raw_offset_ns, 20_000_000 + theta_ns);

        // Primary recovers -> waits PRIMARY_UNSPLICE_STABLE_TICKS so EWMA settles before unsplicing.
        let r2_settle = trk
            .resolve_reference_snapshot(&adj, &incoming, &down_empty, now_ns, 10_000_000_000)
            .unwrap();
        assert_eq!(r2_settle.ref_tx, t2);
        assert!(r2_settle.splice_event.is_none());
        let r2 = trk
            .resolve_reference_snapshot(&adj, &incoming, &down_empty, now_ns, 10_000_000_000)
            .unwrap();
        assert_eq!(r2.ref_tx, t1);
        assert!(r2.splice_event.is_some());
        assert_eq!(trk.reference_splice_total, 2);
    }

    #[test]
    fn a_silent_reference_stays_visible_when_the_primary_was_never_heard() {
        let adj = mk_dual_adj();
        let (pid, t2) = (adj.peer_id, TransportId::new(2).unwrap());
        let at = 10_000_000_000i64;
        let mut s2 = IncomingEdgeStats::new(0.5, 100);
        s2.record_probe(1, 1, at, at + 15_000_000, 1, 0, 0, 0);
        s2.tick_1s(at + 20_000_000);
        let mut incoming = BTreeMap::from([
            (
                (pid, TransportId::PRIMARY),
                IncomingEdgeStats::new(0.5, 100),
            ),
            ((pid, t2), s2),
        ]);
        let mut trk = TransportMeasurementTracker::default();
        let (up, ttl) = (BTreeSet::new(), 10_000_000_000);
        let r = trk
            .resolve_reference_snapshot(&adj, &incoming, &up, at + 20_000_000, ttl)
            .unwrap();
        assert_eq!((r.ref_tx, r.snapshot.link_down), (t2, false));

        let now = at + 500_000_000;
        assert!(incoming
            .get_mut(&(pid, t2))
            .unwrap()
            .check_silent_timeout(now, 350_000_000));
        for r in [
            trk.peek_reference_snapshot(&adj, &incoming, &up, now, ttl),
            trk.resolve_reference_snapshot(&adj, &incoming, &up, now, ttl),
        ] {
            let r = r.expect("the peer must be reported as down, not left out");
            assert_eq!((r.ref_tx, r.snapshot.link_down), (t2, true));
            assert_eq!(r.snapshot.raw_offset_ns, 15_000_000);
            assert!(r.splice_event.is_none());
        }
        // As before: gone once the measurement expired or the interface is down.
        let late = now + ttl;
        assert!(trk
            .resolve_reference_snapshot(&adj, &incoming, &up, late, ttl)
            .is_none());
        let down = BTreeSet::from([(pid, t2)]);
        assert!(trk
            .peek_reference_snapshot(&adj, &incoming, &down, now, ttl)
            .is_none());
    }

    #[test]
    fn selector_damping_hourly_budget_fast_failover_and_mismatch_fallback() {
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let mut cfg = mk_sel_cfg();
        cfg.confirm_ticks = 1;
        cfg.min_hold_s = 10;
        cfg.max_switches_per_hour = 2;
        let mut sel = PeerTransportSelector::new(cfg);

        let v6_faster = [
            TransportCandidateInput {
                id: t1,
                delta_ms_vs_ref: 0.0,
                jitter_ms: 0.0,
                loss_short: 0.0,
                bias_ms: 0.0,
                local_down: false,
                remote_down: false,
                mtu_verified: true,
            },
            TransportCandidateInput {
                id: t2,
                delta_ms_vs_ref: -6.0,
                jitter_ms: 0.0,
                loss_short: 0.0,
                bias_ms: 0.0,
                local_down: false,
                remote_down: false,
                mtu_verified: true,
            },
        ];
        // Switch 1 at t=100 (t1 -> t2)
        let p1 = sel.propose(
            100,
            TransportMode::PerDirection,
            20.0,
            false,
            false,
            &v6_faster,
        );
        assert!(matches!(p1, TransportProposal::Switch { to, .. } if to == t2));
        sel.commit_switch(100, t2, false, "transport_optimize");

        // During hold (t=105), performance switch back to t1 is blocked
        let v4_faster = [
            v6_faster[0],
            TransportCandidateInput {
                delta_ms_vs_ref: 6.0,
                ..v6_faster[1]
            },
        ];
        assert_eq!(
            sel.propose(
                105,
                TransportMode::PerDirection,
                20.0,
                false,
                false,
                &v4_faster
            ),
            TransportProposal::NoChange
        );

        // After hold expires (t=111), switch 2 commits and hold doubles to 20s
        let p2 = sel.propose(
            111,
            TransportMode::PerDirection,
            20.0,
            false,
            false,
            &v4_faster,
        );
        assert!(matches!(p2, TransportProposal::Switch { to, .. } if to == t1));
        sel.commit_switch(111, t1, false, "transport_optimize");

        // Hourly budget (2/2 exhausted) blocks 3rd performance switch even after hold expires
        assert_eq!(
            sel.propose(
                200,
                TransportMode::PerDirection,
                20.0,
                false,
                false,
                &v6_faster
            ),
            TransportProposal::NoChange
        );

        // Fast failover STILL bypasses both hold and hourly budget when active dies!
        let pri_dead = [
            TransportCandidateInput {
                local_down: true,
                ..v6_faster[0]
            },
            v6_faster[1],
        ];
        let pf = sel.propose(
            201,
            TransportMode::PerDirection,
            20.0,
            false,
            false,
            &pri_dead,
        );
        assert!(matches!(pf, TransportProposal::Switch { to, is_failover: true, .. } if to == t2));
        sel.commit_switch(201, t2, true, "transport_failover");

        // Wire mismatch forces fail-closed fallback to PRIMARY!
        let pm = sel.propose(
            202,
            TransportMode::PerDirection,
            20.0,
            true,
            false,
            &v6_faster,
        );
        assert!(matches!(pm, TransportProposal::Switch { to, is_failover: true, .. } if to == t1));
    }

    #[test]
    fn selector_loss_degradation_uses_damping_instead_of_flapping() {
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let mut cfg = mk_sel_cfg();
        cfg.confirm_ticks = 2;
        cfg.min_hold_s = 30;
        cfg.max_switches_per_hour = 1;
        let mut sel = PeerTransportSelector::new(cfg);
        let t2_better = [
            TransportCandidateInput {
                id: t1,
                delta_ms_vs_ref: 0.0,
                jitter_ms: 0.0,
                loss_short: 0.10,
                bias_ms: 0.0,
                local_down: false,
                remote_down: false,
                mtu_verified: true,
            },
            TransportCandidateInput {
                id: t2,
                delta_ms_vs_ref: -20.0,
                jitter_ms: 0.0,
                loss_short: 0.0,
                bias_ms: 0.0,
                local_down: false,
                remote_down: false,
                mtu_verified: true,
            },
        ];
        // Severe loss is a candidate for a damped switch, not an immediate failover.
        assert_eq!(
            sel.propose(
                100,
                TransportMode::PerDirection,
                20.0,
                false,
                false,
                &t2_better
            ),
            TransportProposal::NoChange
        );
        let first = sel.propose(
            101,
            TransportMode::PerDirection,
            20.0,
            false,
            false,
            &t2_better,
        );
        assert_eq!(
            first,
            TransportProposal::Switch {
                from: t1,
                to: t2,
                reason: "transport_degraded_optimize",
                is_failover: false,
                improvement_ms: 120.0,
            }
        );
        sel.commit_switch(101, t2, false, "transport_degraded_optimize");

        let t1_better = [
            t2_better[0],
            TransportCandidateInput {
                loss_short: 0.10,
                ..t2_better[1]
            },
        ];
        // The reverse loss spike cannot bounce back through the hold-down or the one-switch budget.
        assert_eq!(
            sel.propose(
                102,
                TransportMode::PerDirection,
                20.0,
                false,
                false,
                &t1_better
            ),
            TransportProposal::NoChange
        );
    }

    /// `failover` mode leaves a primary that is up but loses packets, behind the same damping as every
    /// loss-driven change, and returns once it is clean.
    #[test]
    fn failover_mode_leaves_a_lossy_primary_with_damping() {
        let (t1, t2) = (TransportId::PRIMARY, TransportId::new(2).unwrap());
        let mut cfg = mk_sel_cfg();
        (cfg.confirm_ticks, cfg.min_hold_s, cfg.max_switches_per_hour) = (2, 30, 12);
        let mut sel = PeerTransportSelector::new(cfg);
        let input = |id, loss_short| TransportCandidateInput {
            id,
            delta_ms_vs_ref: if id == t1 { 0.0 } else { 20.0 },
            jitter_ms: 0.0,
            loss_short,
            bias_ms: 0.0,
            local_down: false,
            remote_down: false,
            mtu_verified: true,
        };
        let step = |sel: &mut PeerTransportSelector, t: u64, l1: f64, l2: f64| {
            let p = sel.propose(
                t,
                TransportMode::Failover,
                20.0,
                false,
                false,
                &[input(t1, l1), input(t2, l2)],
            );
            match p {
                TransportProposal::Switch {
                    to,
                    reason,
                    is_failover,
                    ..
                } => {
                    sel.commit_switch(t, to, is_failover, reason);
                    Some((to, reason))
                }
                _ => None,
            }
        };
        // Light loss, or a secondary that is no better: stay.
        for t in 100..110 {
            assert_eq!(step(&mut sel, t, 0.04, 0.0), None);
            assert_eq!(step(&mut sel, t, 0.30, 0.20), None);
        }
        assert_eq!(step(&mut sel, 110, 0.30, 0.0), None, "one tick is no proof");
        assert_eq!(
            step(&mut sel, 111, 0.30, 0.0),
            Some((t2, "transport_degraded_failover"))
        );
        // Not back while the primary is lossy, nor inside the hold-down.
        for t in 112..200 {
            assert_eq!(step(&mut sel, t, 0.10, 0.0), None, "at {t}");
        }
        assert_eq!(step(&mut sel, 200, 0.0, 0.0), None);
        assert_eq!(
            step(&mut sel, 201, 0.0, 0.0),
            Some((t1, "transport_return_primary"))
        );
        assert_eq!(step(&mut sel, 202, 0.30, 0.0), None);
        assert_eq!(step(&mut sel, 203, 0.30, 0.0), None, "hold-down");
    }

    fn cand(id: TransportId, delta_ms: f64, down: bool) -> TransportCandidateInput {
        TransportCandidateInput {
            id,
            delta_ms_vs_ref: delta_ms,
            jitter_ms: 0.0,
            loss_short: 0.0,
            bias_ms: 0.0,
            local_down: down,
            remote_down: false,
            mtu_verified: true,
        }
    }

    /// Event-driven evaluations may call `propose` many times within one second, so the confirm
    /// streak counts seconds, not calls.
    #[test]
    fn selector_confirm_streak_advances_once_per_second() {
        let (t1, t2) = (TransportId::PRIMARY, TransportId::new(2).unwrap());
        for (mode, start) in [
            (TransportMode::PerDirection, t1),
            (TransportMode::Failover, t2),
        ] {
            let mut sel = PeerTransportSelector::new(mk_sel_cfg());
            sel.committed = start;
            let other = if start == t1 { t2 } else { t1 };
            let cands = [
                cand(t1, 0.0, false),
                cand(t2, if start == t1 { -20.0 } else { 0.0 }, false),
            ];
            let step = |sel: &mut PeerTransportSelector, t| {
                sel.propose(t, mode, 20.0, false, false, &cands)
            };
            for _ in 0..3 {
                assert_eq!(step(&mut sel, 100), TransportProposal::NoChange);
            }
            for _ in 0..3 {
                assert_eq!(step(&mut sel, 101), TransportProposal::NoChange);
            }
            assert!(matches!(
                step(&mut sel, 102),
                TransportProposal::Switch { to, .. } if to == other
            ));
        }
    }

    #[test]
    fn selector_plr_hold_refuses_return_to_primary_but_not_failover() {
        let (t1, t2) = (TransportId::PRIMARY, TransportId::new(2).unwrap());
        let mut sel = PeerTransportSelector::new(mk_sel_cfg());
        sel.committed = t2;
        let healthy = [cand(t1, 0.0, false), cand(t2, 0.0, false)];
        for t in 100..110 {
            assert_eq!(
                sel.propose(t, TransportMode::Failover, 20.0, false, true, &healthy),
                TransportProposal::NoChange
            );
        }
        let dead = [cand(t1, 0.0, false), cand(t2, 0.0, true)];
        assert!(matches!(
            sel.propose(110, TransportMode::Failover, 20.0, false, true, &dead),
            TransportProposal::Switch { to, is_failover: true, .. } if to == t1
        ));
    }

    /// A silent primary keeps reporting its last offset, so the secondary's delta must hold
    /// rather than drift away against that frozen value.
    #[test]
    fn secondary_delta_holds_while_the_primary_is_down() {
        let adj = mk_dual_adj();
        let pid = adj.peer_id;
        let t2 = TransportId::new(2).unwrap();
        let at = 1_000_000_000_i64;
        let ttl = 10_000_000_000_i64;
        let stat = |offset: i64, rx: i64| {
            let mut s = IncomingEdgeStats::new(0.5, 100);
            s.record_probe(1, 1, rx - offset, rx, 1, 0, 0, 0);
            s.tick_1s(rx);
            s
        };
        let mut incoming = BTreeMap::from([
            ((pid, TransportId::PRIMARY), stat(5_000_000, at)),
            ((pid, t2), stat(15_000_000, at)),
        ]);
        let mut trk = TransportMeasurementTracker::default();
        let empty = BTreeSet::new();
        let delta = |trk: &mut TransportMeasurementTracker,
                     incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
                     down: &BTreeSet<(NodeId, TransportId)>,
                     now: i64| {
            trk.update_and_build_snapshots(
                std::slice::from_ref(&adj),
                incoming,
                &BTreeMap::new(),
                down,
                &BTreeMap::new(),
                &BTreeMap::new(),
                1.0,
                now,
                ttl,
            )
            .into_iter()
            .find(|s| s.transport_id == t2.get())
            .and_then(|s| s.delta_ms_vs_ref)
        };
        assert_eq!(delta(&mut trk, &incoming, &empty, at + 1), Some(10.0));

        // The primary goes silent and the reference splices to the secondary.
        let now = at + 500_000_000;
        assert!(incoming
            .get_mut(&(pid, TransportId::PRIMARY))
            .unwrap()
            .check_silent_timeout(now, 350_000_000));
        incoming.insert((pid, t2), stat(40_000_000, now));
        trk.resolve_reference_snapshot(&adj, &incoming, &empty, now, ttl);
        assert_eq!(delta(&mut trk, &incoming, &empty, now), Some(10.0));

        // The same holds for a local interface down on the primary.
        incoming.insert((pid, TransportId::PRIMARY), stat(5_000_000, now));
        let if_down = BTreeSet::from([(pid, TransportId::PRIMARY)]);
        assert_eq!(delta(&mut trk, &incoming, &if_down, now), Some(10.0));
        assert_eq!(delta(&mut trk, &incoming, &empty, now), Some(35.0));
    }

    #[test]
    fn newly_down_transports_name_their_peer_once() {
        let entry = |peer: u16, flags: u16| EdgeTransportEntry {
            peer_id: NodeId::new(peer).unwrap(),
            active_tx_echo: 1,
            transports: vec![EdgeTransportMetric {
                tx_id: 2,
                flags,
                effective_mtu: 1400,
                loss_short_ppm: 0,
                loss_long_ppm: 0,
                delta_ns_vs_ref: 0,
                jitter_us: 0,
            }],
        };
        let up = [entry(2, 0), entry(3, EDGE_TX_FLAG_DOWN)];
        let down = [entry(2, EDGE_TX_FLAG_DOWN), entry(3, EDGE_TX_FLAG_DOWN)];
        assert_eq!(
            newly_down_tx_peers(&up, &down),
            vec![NodeId::new(2).unwrap()]
        );
        assert!(newly_down_tx_peers(&down, &down).is_empty());
        assert!(newly_down_tx_peers(&down, &up).is_empty());
    }

    #[test]
    fn failover_mode_chooses_a_loss_safe_backup_even_when_it_is_slower() {
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let mut cfg = mk_sel_cfg();
        cfg.confirm_ticks = 2;
        let mut sel = PeerTransportSelector::new(cfg);
        let candidates = [
            TransportCandidateInput {
                id: t1,
                delta_ms_vs_ref: 0.0,
                jitter_ms: 0.0,
                loss_short: 0.06,
                bias_ms: 0.0,
                local_down: false,
                remote_down: false,
                mtu_verified: true,
            },
            TransportCandidateInput {
                id: t2,
                delta_ms_vs_ref: 80.0,
                jitter_ms: 0.0,
                loss_short: 0.0,
                bias_ms: 0.0,
                local_down: false,
                remote_down: false,
                mtu_verified: true,
            },
        ];
        assert_eq!(
            sel.propose(
                100,
                TransportMode::Failover,
                20.0,
                false,
                false,
                &candidates
            ),
            TransportProposal::NoChange
        );
        assert!(matches!(
            sel.propose(101, TransportMode::Failover, 20.0, false, false, &candidates),
            TransportProposal::Switch {
                to,
                reason: "transport_degraded_failover",
                ..
            } if to == t2
        ));
    }

    #[test]
    fn mixed_version_capability_gate_blocks_v03_peers() {
        let mut lsa_db = LsaDb::new(10);
        let n2 = NodeId::new(2).unwrap();
        let n3 = NodeId::new(3).unwrap();
        // Peer 2 is v0.3 (no LSA_CAP_MULTI_TRANSPORT), Peer 3 is v0.4.
        lsa_db.accept(
            EdgeLsaPacket {
                origin: n2,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: veer_common::LSA_CAP_FLEX_ALGO | veer_common::LSA_CAP_WG_NAT,
                entries: vec![],
            },
            0,
        );
        lsa_db.accept(
            EdgeLsaPacket {
                origin: n3,
                ttl: 4,
                boot_epoch: 1,
                lsa_seq: 1,
                frag_idx: 0,
                frag_cnt: 0,
                caps: veer_common::LSA_CAP_FLEX_ALGO
                    | veer_common::LSA_CAP_WG_NAT
                    | LSA_CAP_MULTI_TRANSPORT,
                entries: vec![],
            },
            0,
        );
        assert!(!peer_supports_multi_transport(&lsa_db, n2));
        assert!(peer_supports_multi_transport(&lsa_db, n3));
    }

    #[test]
    fn monotonic_min_mtu_excludes_unverified_and_prevents_flap_oscillation() {
        let adj = mk_dual_adj();
        let pid = adj.peer_id;
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let mut mtus = BTreeMap::new();
        mtus.insert((pid, t1), MtuState::new(1420));
        mtus.insert((pid, t2), MtuState::new(1400));

        let mut trk = TransportMeasurementTracker::default();
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1280, false));

        mtus.get_mut(&(pid, t1)).unwrap().verified = true;
        mtus.get_mut(&(pid, t1)).unwrap().effective_mtu = 1420;
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1420, true));

        mtus.get_mut(&(pid, t2)).unwrap().verified = true;
        mtus.get_mut(&(pid, t2)).unwrap().effective_mtu = 1400;
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1400, true));

        mtus.get_mut(&(pid, t2)).unwrap().verified = false;
        mtus.get_mut(&(pid, t2)).unwrap().effective_mtu = 1280;
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1400, true));

        // P1-1: Losing primary transport MUST NOT drop logical MTU to 1280/unverified once verified.
        mtus.get_mut(&(pid, t1)).unwrap().verified = false;
        mtus.get_mut(&(pid, t1)).unwrap().effective_mtu = 1280;
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1400, true));
    }

    #[test]
    fn failover_mode_returns_to_primary_after_hold_and_plr_allows_dead_failover() {
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let healthy = [
            TransportCandidateInput {
                id: t1,
                delta_ms_vs_ref: 0.0,
                jitter_ms: 0.2,
                loss_short: 0.0,
                bias_ms: 0.0,
                local_down: false,
                remote_down: false,
                mtu_verified: true,
            },
            TransportCandidateInput {
                id: t2,
                delta_ms_vs_ref: -15.0,
                jitter_ms: 0.2,
                loss_short: 0.0,
                bias_ms: 0.0,
                local_down: false,
                remote_down: false,
                mtu_verified: true,
            },
        ];
        let pri_dead = [
            TransportCandidateInput {
                local_down: true,
                ..healthy[0]
            },
            healthy[1],
        ];
        let mut sel = PeerTransportSelector::new(mk_sel_cfg());

        // Failover mode stays on primary even when tx2 is 15 ms faster.
        for t in 10..15 {
            assert_eq!(
                sel.propose(t, TransportMode::Failover, 20.0, false, false, &healthy),
                TransportProposal::NoChange
            );
        }

        // P1-7: Even with plr_frozen=true, active_dead failover MUST proceed immediately.
        let fo = sel.propose(20, TransportMode::Failover, 20.0, false, true, &pri_dead);
        assert!(matches!(fo, TransportProposal::Switch { to, is_failover: true, .. } if to == t2));
        sel.commit_switch(20, t2, true, "transport_failover");

        // Primary recovers, but hold-down (30s) suppresses immediate return.
        assert_eq!(
            sel.propose(40, TransportMode::Failover, 20.0, false, false, &healthy),
            TransportProposal::NoChange
        );
        // After hold-down (t=50), plr_frozen suppresses non-failover return.
        assert_eq!(
            sel.propose(50, TransportMode::Failover, 20.0, false, true, &healthy),
            TransportProposal::NoChange
        );
        // Without plr_frozen, lossy primary (>= 2.5% loss) must NOT trigger bounce-back.
        let lossy_primary = [
            TransportCandidateInput {
                loss_short: 0.06,
                ..healthy[0]
            },
            healthy[1],
        ];
        for t in 51..55 {
            assert_eq!(
                sel.propose(
                    t,
                    TransportMode::Failover,
                    20.0,
                    false,
                    false,
                    &lossy_primary
                ),
                TransportProposal::NoChange
            );
        }
        // Clean primary (< 2.5% loss) requires confirm_ticks=3 then returns to PRIMARY.
        assert_eq!(
            sel.propose(56, TransportMode::Failover, 20.0, false, false, &healthy),
            TransportProposal::NoChange
        );
        assert_eq!(
            sel.propose(57, TransportMode::Failover, 20.0, false, false, &healthy),
            TransportProposal::NoChange
        );
        let ret = sel.propose(58, TransportMode::Failover, 20.0, false, false, &healthy);
        assert!(matches!(
            ret,
            TransportProposal::Switch { to, is_failover: false, reason: "transport_return_primary", .. }
            if to == t1
        ));

        // Mismatch auto-recovery after MISMATCH_RECOVERY_CLEAN_PROBES clean probes.
        let mut trk = TransportMeasurementTracker::default();
        let pid = NodeId::new(2).unwrap();
        trk.record_mismatch(pid);
        assert!(trk.mismatch_peers.contains(&pid));
        for _ in 0..(MISMATCH_RECOVERY_CLEAN_PROBES - 1) {
            trk.record_clean_probe(pid);
            assert!(trk.mismatch_peers.contains(&pid));
        }
        trk.record_clean_probe(pid);
        assert!(!trk.mismatch_peers.contains(&pid));

        // MsgType 9 byte-budget chunking keeps every packet <= 1200 B even for 16x4 entries.
        let mut db = EdgeTransportDb::new(10);
        let entries: Vec<EdgeTransportEntry> = (2u16..=17)
            .map(|id| EdgeTransportEntry {
                peer_id: NodeId::new(id).unwrap(),
                active_tx_echo: 1,
                transports: (1u8..=4)
                    .map(|tx_id| EdgeTransportMetric {
                        tx_id,
                        flags: 0,
                        delta_ns_vs_ref: 0,
                        jitter_us: 100,
                        loss_short_ppm: 0,
                        loss_long_ppm: 0,
                        effective_mtu: 1400,
                    })
                    .collect(),
            })
            .collect();
        let pkts = db.build_outbound_packets(NodeId::new(1).unwrap(), 8, 1, &[7u8; 32], &entries);
        assert!(
            pkts.len() >= 2,
            "16x4 entries must split into >=2 DF-safe packets"
        );
        assert!(pkts
            .iter()
            .all(|p| p.len() <= MAX_EDGE_TRANSPORT_WIRE_BYTES));
    }

    #[test]
    fn residual_capacity_sums_across_transports_and_respects_active_cap() {
        let adj = mk_dual_adj();
        let mut rx = BTreeMap::new();
        rx.insert("wg-sjc-4".to_string(), 100.0);
        rx.insert("wg-sjc-6".to_string(), 80.0);
        assert!(
            (residual_capacity_mbps(&adj, TransportId::new(2).unwrap(), &rx) - 120.0).abs() < 1e-6
        );
        rx.insert("wg-sjc-6".to_string(), 150.0);
        assert!(
            (residual_capacity_mbps(&adj, TransportId::new(2).unwrap(), &rx) - 50.0).abs() < 1e-6
        );
        rx.insert("wg-sjc-4".to_string(), 10.0);
        rx.insert("wg-sjc-6".to_string(), 170.0);
        assert!(
            (residual_capacity_mbps(&adj, TransportId::new(2).unwrap(), &rx) - 30.0).abs() < 1e-6
        );
    }

    #[test]
    fn edge_transport_db_accepts_34_node_full_mesh() {
        let caps = veer_common::scale::FloodCapacities::derive(None);
        let mut db = EdgeTransportDb::with_caps(10, &caps, 3600);
        for o in 2u16..=34u16 {
            let origin = NodeId::new(o).unwrap();
            let mut entries = Vec::new();
            for p in 1u16..=34u16 {
                if p == o {
                    continue;
                }
                entries.push(EdgeTransportEntry {
                    peer_id: NodeId::new(p).unwrap(),
                    active_tx_echo: 1,
                    transports: vec![
                        EdgeTransportMetric {
                            tx_id: 1,
                            flags: EDGE_TX_FLAG_IS_REF | EDGE_TX_FLAG_MTU_VERIFIED,
                            effective_mtu: 1420,
                            loss_short_ppm: 0,
                            loss_long_ppm: 0,
                            delta_ns_vs_ref: 0,
                            jitter_us: 100,
                        },
                        EdgeTransportMetric {
                            tx_id: 2,
                            flags: EDGE_TX_FLAG_MTU_VERIFIED,
                            effective_mtu: 1400,
                            loss_short_ppm: 0,
                            loss_long_ppm: 0,
                            delta_ns_vs_ref: -1_000_000,
                            jitter_us: 100,
                        },
                    ],
                });
            }
            let pkt = EdgeTransportPacket {
                origin,
                ttl: 4,
                boot_epoch: 100,
                seq: 1,
                entries,
            };
            assert_eq!(
                db.accept_detailed(&pkt, 1_000_000_000),
                veer_common::FloodAcceptOutcome::Accepted
            );
        }
        assert_eq!(db.db_ref().len(), 33 * 33);
        assert_eq!(db.db_ref().rejects_capacity, 0);
    }
}
