// SPDX-License-Identifier: MIT OR Apache-2.0
//! Multi-transport adjacency measurement tracking, clock-free deltas, asymmetry divergence,
//! monotonic min-MTU accounting, and cross-transport residual bandwidth aggregation (v0.4.0).

use std::collections::{BTreeMap, BTreeSet};
use te_common::{AdjConfig, NodeId, TransportId};
use te_probe::metrics::TransportMetricSnapshot;
use te_probe::mtu::MtuState;
use te_probe::stats::IncomingEdgeStats;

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

/// Tracks per-transport smoothed clock-free deltas, verified MTU history, and wire mismatch guards.
#[derive(Debug, Default)]
pub(crate) struct TransportMeasurementTracker {
    pub(crate) delta_ewma_ms: BTreeMap<(NodeId, TransportId), f64>,
    pub(crate) peer_reported_active_tx: BTreeMap<NodeId, u8>,
    pub(crate) mismatch_peers: BTreeSet<NodeId>,
    /// Last DF-verified effective MTU per `(peer, transport)`. Persisted across single-transport
    /// flaps so logical edge MTU does not oscillate upward when a narrower transport drops.
    pub(crate) ever_verified_mtu: BTreeMap<(NodeId, TransportId), u16>,
}

impl TransportMeasurementTracker {
    pub(crate) fn record_probe_active_tx(&mut self, peer_id: NodeId, active_tx_id: u8) {
        if active_tx_id != 0 {
            self.peer_reported_active_tx.insert(peer_id, active_tx_id);
        }
    }

    pub(crate) fn record_mismatch(&mut self, peer_id: NodeId) {
        self.mismatch_peers.insert(peer_id);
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

    /// Computes logical edge `(effective_mtu, mtu_verified)` for an adjacency.
    ///
    /// - Single-transport adjacencies behave identically to v0.3.
    /// - Multi-transport adjacencies take the minimum verified MTU across all transports that
    ///   have been DF-verified at least once, preventing `RTAX_MTU` cascades during switches.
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
        if !primary.verified || !any_verified {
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
            let ref_sn = incoming
                .get(&(adj.peer_id, TransportId::PRIMARY))
                .and_then(|s| s.snapshot(now_ns))
                .filter(|sn| now_ns.saturating_sub(sn.last_rx_ns) <= ttl_ns);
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
                let is_ref = tx.id.is_primary();
                let (delta_ms, div_ms) = match (is_ref, &ref_sn, &sn) {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use te_common::{NatRole, TransportConfig, TransportMode, UnderlayFamily};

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

    #[test]
    fn clock_offset_cancels_in_delta_and_asymmetry_divergence() {
        // True delays: ref (v4) = 20 ms A->B, 20 ms B->A (RTT 40 ms);
        //              tx2 (v6) = 15 ms A->B, 25 ms B->A (RTT 40 ms).
        // Exact delta(v6 - v4) A->B = -5.0 ms.
        // Exact asymmetry divergence = [(20 - 20) - (15 - 25)] / 2 = +5.0 ms.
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
    fn monotonic_min_mtu_excludes_unverified_and_prevents_flap_oscillation() {
        let adj = mk_dual_adj();
        let pid = adj.peer_id;
        let t1 = TransportId::PRIMARY;
        let t2 = TransportId::new(2).unwrap();
        let mut mtus = BTreeMap::new();
        mtus.insert((pid, t1), MtuState::new(1420));
        mtus.insert((pid, t2), MtuState::new(1400));

        let mut trk = TransportMeasurementTracker::default();
        // Neither verified -> conservative 1280
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1280, false));

        // Primary verifies at 1420, t2 still unverified -> logical MTU is 1420 (not dragged to 1280)
        mtus.get_mut(&(pid, t1)).unwrap().verified = true;
        mtus.get_mut(&(pid, t1)).unwrap().effective_mtu = 1420;
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1420, true));

        // t2 verifies at 1400 -> logical MTU drops cleanly to min(1420, 1400) = 1400
        mtus.get_mut(&(pid, t2)).unwrap().verified = true;
        mtus.get_mut(&(pid, t2)).unwrap().effective_mtu = 1400;
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1400, true));

        // t2 later flaps unverified -> logical MTU stays pinned at 1400 (no RTAX_MTU cascade!)
        mtus.get_mut(&(pid, t2)).unwrap().verified = false;
        mtus.get_mut(&(pid, t2)).unwrap().effective_mtu = 1280;
        assert_eq!(trk.effective_logical_mtu(&adj, &mtus), (1400, true));
    }

    #[test]
    fn residual_capacity_sums_across_transports_and_respects_active_cap() {
        let adj = mk_dual_adj(); // shared=300, tx2=200
        let mut rx = BTreeMap::new();
        rx.insert("wg-sjc-4".to_string(), 100.0);
        rx.insert("wg-sjc-6".to_string(), 80.0);
        // Shared residual = 300 - 180 = 120; active=tx2 residual = 200 - 80 = 120
        assert!((residual_capacity_mbps(&adj, TransportId::new(2).unwrap(), &rx) - 120.0).abs() < 1e-6);

        rx.insert("wg-sjc-6".to_string(), 150.0);
        // Shared residual = 300 - 250 = 50; active=tx2 residual = 200 - 150 = 50
        assert!((residual_capacity_mbps(&adj, TransportId::new(2).unwrap(), &rx) - 50.0).abs() < 1e-6);

        rx.insert("wg-sjc-4".to_string(), 10.0);
        rx.insert("wg-sjc-6".to_string(), 170.0);
        // Shared residual = 300 - 180 = 120; active=tx2 residual = 200 - 170 = 30 -> min = 30
        assert!((residual_capacity_mbps(&adj, TransportId::new(2).unwrap(), &rx) - 30.0).abs() < 1e-6);
    }
}
