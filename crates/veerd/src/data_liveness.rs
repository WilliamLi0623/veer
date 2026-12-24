// SPDX-License-Identifier: MIT OR Apache-2.0
//! Data traffic as evidence that a probe-silent link still delivers.
//!
//! When a peer's access link is saturated its probes are lost for hundreds of milliseconds while
//! data packets keep arriving. Only the receiving node can tell that apart from a cut, by the RX
//! byte counters of the peer's tunnel interfaces. A cut stops both.

use std::collections::{BTreeMap, BTreeSet};

use veer_common::{AdjConfig, NodeId, TransportId};
use veer_probe::netlink_stats::LinkBytesMap;
use veer_probe::stats::IncomingEdgeStats;

/// Growth between two samples (about 100 ms apart) that counts as traffic. Above a WireGuard
/// keepalive or handshake message, below the ACK stream of any bulk transfer.
const MIN_GROWTH_BYTES: u64 = 500;
/// Growth seen longer ago than this says nothing about the present.
const EVIDENCE_TTL_NS: i64 = 250_000_000;

#[derive(Debug, Clone, Copy)]
struct PeerRx {
    bytes: u64,
    ts_ns: i64,
    grew_at_ns: Option<i64>,
}

/// Follows the RX counters of peers whose next probe is overdue.
#[derive(Debug, Default)]
pub(crate) struct DataLiveness {
    peers: BTreeMap<NodeId, PeerRx>,
}

impl DataLiveness {
    /// Feeds the newest counter snapshot and its time; `sample` is only called while a peer is
    /// overdue. Returns `true` in that case: the caller should then request another snapshot.
    ///
    /// Samples count only from 1.3 probe intervals after the peer was last heard: a link cut at any
    /// time after its last probe, but before the next, has gone quiet by then and never shows
    /// growth. With a 100 ms tick two samples still fit before the 350 ms silence threshold.
    pub(crate) fn observe(
        &mut self,
        adjs: &[AdjConfig],
        incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
        sample: impl FnOnce() -> (LinkBytesMap, i64),
        now_ns: i64,
    ) -> bool {
        let mut overdue = Vec::new();
        for adj in adjs {
            let Some((last_rx, overdue_from)) = overdue_from_ns(adj, incoming) else {
                self.peers.remove(&adj.peer_id);
                continue;
            };
            if now_ns < overdue_from {
                // Just heard. A silent peer needs 3 probes to be up again; the first ones prove
                // that it is alive as well as data does.
                self.peers.insert(
                    adj.peer_id,
                    PeerRx { bytes: u64::MAX, ts_ns: overdue_from, grew_at_ns: Some(last_rx) },
                );
                continue;
            }
            overdue.push((adj, overdue_from));
        }
        if overdue.is_empty() {
            return false;
        }
        let (sample, sample_ts_ns) = sample();
        let mut iface_users: BTreeMap<String, usize> = BTreeMap::new();
        for iface in adjs.iter().flat_map(ifaces_of) {
            *iface_users.entry(iface).or_default() += 1;
        }
        for (adj, overdue_from) in overdue {
            if sample_ts_ns < overdue_from {
                continue;
            }
            // An interface shared with another peer cannot be attributed.
            let bytes: Option<u64> = ifaces_of(adj)
                .iter()
                .filter(|i| iface_users.get(*i) == Some(&1))
                .filter_map(|i| sample.get(i).map(|&(rx, _)| rx))
                .reduce(u64::saturating_add);
            let Some(bytes) = bytes else { continue };
            let e = self
                .peers
                .entry(adj.peer_id)
                .or_insert(PeerRx { bytes, ts_ns: sample_ts_ns, grew_at_ns: None });
            if sample_ts_ns > e.ts_ns {
                if bytes.saturating_sub(e.bytes) >= MIN_GROWTH_BYTES {
                    e.grew_at_ns = Some(sample_ts_ns);
                }
                (e.bytes, e.ts_ns) = (bytes, sample_ts_ns);
            }
        }
        true
    }

    /// Peers whose link delivered data or a probe within the last `EVIDENCE_TTL_NS`.
    pub(crate) fn alive(&self, now_ns: i64) -> BTreeSet<NodeId> {
        self.peers
            .iter()
            .filter(|(_, e)| {
                e.grew_at_ns.is_some_and(|t| now_ns.saturating_sub(t) <= EVIDENCE_TTL_NS)
            })
            .map(|(&p, _)| p)
            .collect()
    }
}

fn ifaces_of(adj: &AdjConfig) -> BTreeSet<String> {
    adj.resolved_transports().into_iter().map(|t| t.iface).collect()
}

/// When the peer was last heard and when its next probe became overdue, or `None` if it was never
/// heard or is probed too slowly (over 200 ms) for the counters to be followed.
fn overdue_from_ns(
    adj: &AdjConfig,
    incoming: &BTreeMap<(NodeId, TransportId), IncomingEdgeStats>,
) -> Option<(i64, i64)> {
    let mut last_rx = 0i64;
    let mut interval_ms = u64::MAX;
    for tx in adj.resolved_transports() {
        let Some(st) = incoming.get(&(adj.peer_id, tx.id)) else { continue };
        last_rx = last_rx.max(st.last_packet_rx_raw_ns());
        interval_ms = interval_ms.min(st.effective_probe_interval_ms());
    }
    (last_rx > 0 && interval_ms <= 200)
        .then(|| (last_rx, last_rx.saturating_add(interval_ms as i64 * 1_300_000)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const MS: i64 = 1_000_000;

    fn adj(pid: u16, iface: &str) -> AdjConfig {
        AdjConfig {
            peer_id: NodeId::new(pid).unwrap(),
            peer_name: format!("n{pid}"),
            iface: iface.to_string(),
            local_addr: Ipv4Addr::new(10, 98, pid as u8, 1),
            remote_addr: Ipv4Addr::new(10, 98, pid as u8, 2),
            remote_port: 52010,
            configured_mtu: 1420,
            capacity_mbps: 1000.0,
            affinity_bits: 0,
            srlg_ids: Vec::new(),
            local_addr6: None,
            remote_addr6: None,
            wg_public_key: None,
            peer_nat_role: veer_common::NatRole::Disabled,
            transport_mode: veer_common::TransportMode::PrimaryOnly,
            underlay: veer_common::UnderlayFamily::Ipv4,
            bias_ms: 0.0,
            transports: Vec::new(),
        }
    }

    fn heard(pid: u16, interval_ms: u64, last_rx_ms: i64) -> ((NodeId, TransportId), IncomingEdgeStats) {
        let mut st = IncomingEdgeStats::new(0.3, interval_ms);
        st.record_probe(1, 1, (last_rx_ms - 30) * MS, last_rx_ms * MS, 1, 0, 0, 0);
        ((NodeId::new(pid).unwrap(), TransportId::PRIMARY), st)
    }

    fn bytes(iface: &str, rx: i64) -> LinkBytesMap {
        BTreeMap::from([(iface.to_string(), (rx as u64, 0))])
    }

    /// Runs the daemon's timing: a tick every 100 ms (first at `phase` ms after the last probe),
    /// each requested dump finishing 3 ms later, the verdict 350 ms after the last probe. Data
    /// arrives at 100 B/ms until `cut` ms after the last probe.
    fn verdict(phase: i64, cut: i64) -> bool {
        let t0 = 10_000i64;
        let adjs = [adj(2, "wg2")];
        let incoming = BTreeMap::from([heard(2, 100, t0)]);
        let rx = |t: i64| 5_000_000 + 100 * t.min(cut);
        let mut lv = DataLiveness::default();
        let mut sample = (bytes("wg2", rx(-500)), (t0 - 500) * MS);
        let mut pending: Option<i64> = None;
        for t in 0..=350 {
            if pending == Some(t) {
                sample = (bytes("wg2", rx(t)), (t0 + t) * MS);
                pending = None;
            }
            let tick = t >= phase && (t - phase) % 100 == 0;
            if (tick || t == 350)
                && lv.observe(&adjs, &incoming, || sample.clone(), (t0 + t) * MS)
                && tick
            {
                pending = Some(t + 3);
            }
        }
        !lv.alive((t0 + 350) * MS).is_empty()
    }

    #[test]
    fn verdict_is_ready_at_the_silence_threshold_for_every_tick_phase() {
        for phase in 0..100 {
            assert!(verdict(phase, i64::MAX), "data keeps flowing, tick phase {phase} ms");
            for cut in 0..100 {
                assert!(!verdict(phase, cut), "cut {cut} ms after the last probe, phase {phase} ms");
            }
        }
    }

    #[test]
    fn evidence_expires_and_a_heard_peer_is_forgotten() {
        let adjs = [adj(2, "wg2")];
        let mut incoming = BTreeMap::from([heard(2, 100, 1_000)]);
        let mut lv = DataLiveness::default();
        assert!(!lv.observe(&adjs, &incoming, || (bytes("wg2", 0), 1_100 * MS), 1_100 * MS));
        assert!(lv.observe(&adjs, &incoming, || (bytes("wg2", 0), 1_150 * MS), 1_150 * MS));
        assert!(lv.observe(&adjs, &incoming, || (bytes("wg2", 499), 1_250 * MS), 1_250 * MS));
        assert!(lv.alive(1_251 * MS).is_empty(), "a keepalive or handshake is not traffic");
        lv.observe(&adjs, &incoming, || (bytes("wg2", 9_000), 1_350 * MS), 1_350 * MS);
        assert_eq!(lv.alive(1_600 * MS).len(), 1);
        assert!(lv.alive(1_601 * MS).is_empty());
        lv.observe(&adjs, &incoming, || (bytes("wg2", 10), 1_450 * MS), 1_450 * MS);
        assert!(lv.alive(1_601 * MS).is_empty(), "a recreated interface restarts its counters");
        incoming.extend([heard(2, 100, 1_650)]);
        assert!(!lv.observe(&adjs, &incoming, || (bytes("wg2", 10), 1_660 * MS), 1_660 * MS));
        assert_eq!(lv.alive(1_700 * MS).len(), 1, "the first probe after a silence counts");
        assert!(lv.alive(1_901 * MS).is_empty());
    }

    #[test]
    fn unattributable_or_unusable_counters_are_no_evidence() {
        // Shared interface, slow probing, missing counter, never heard.
        let cases: [(Vec<AdjConfig>, u64, &str, bool); 4] = [
            (vec![adj(2, "gre"), adj(3, "gre")], 100, "gre", true),
            (vec![adj(2, "wg2")], 1000, "wg2", true),
            (vec![adj(2, "wg2")], 100, "other", true),
            (vec![adj(2, "wg2")], 100, "wg2", false),
        ];
        for (adjs, interval, iface, was_heard) in cases {
            let incoming = if was_heard {
                BTreeMap::from([heard(2, interval, 1_000), heard(3, interval, 1_000)])
            } else {
                BTreeMap::new()
            };
            let mut lv = DataLiveness::default();
            for k in 0..20 {
                let t = (1_000 + 100 * k) * MS;
                lv.observe(&adjs, &incoming, || (bytes(iface, 100_000 * k), t), t);
                if k >= 3 {
                    assert!(lv.alive(t).is_empty(), "{iface} interval={interval} heard={was_heard}");
                }
            }
        }
    }
}
